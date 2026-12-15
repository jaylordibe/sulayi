package evals

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/jaylordibe/sulayi/internal/check"
	"github.com/jaylordibe/sulayi/internal/model"
	"github.com/jaylordibe/sulayi/internal/outcome"
)

// putSpec declares a replacing PUT whose request schema marks the id as
// server-managed.
const putSpec = `{
  "openapi": "3.0.3",
  "info": {"title": "owned", "version": "1"},
  "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
  "paths": {
    "/api/orders/{orderId}": {
      "parameters": [
        {"name": "orderId", "in": "path", "required": true, "schema": {"type": "string"}}
      ],
      "get": {"operationId": "getOrder", "security": [{"bearer": []}]},
      "put": {"operationId": "putOrder", "security": [{"bearer": []}],
        "requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {
          "id": {"type": "string", "readOnly": true},
          "customer": {"type": "string"}, "total": {"type": "integer"},
          "status": {"type": "string"}, "note": {"type": "string"}}}}}}}
    }
  }
}`

// replacingStore is an order whose PUT replaces the whole record, as PUT
// means: a field the body leaves out is gone. It refuses a body carrying the
// server-managed id, as strict APIs do.
type replacingStore struct {
	mu     sync.Mutex
	record map[string]any
	// envelope wraps the read as {"data": ..., "meta": ...}.
	envelope bool
	// listRead answers the read with a JSON array, which no snapshot can be
	// taken from.
	listRead bool
	puts     int
}

func (s *replacingStore) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/orders/", func(w http.ResponseWriter, r *http.Request) {
		if callerOf(r) == "" {
			writeJSON(w, 401, map[string]any{"message": "authentication required"})
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			out := map[string]any{"id": theOrder}
			for k, v := range s.record {
				out[k] = v
			}
			switch {
			case s.listRead:
				writeJSON(w, 200, []any{out})
			case s.envelope:
				writeJSON(w, 200, map[string]any{"data": out, "meta": map[string]any{"version": 3}})
			default:
				writeJSON(w, 200, out)
			}
		case http.MethodPut:
			s.puts++
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if _, ok := body["id"]; ok {
				writeJSON(w, 422, map[string]any{"message": "id is read-only"})
				return
			}
			s.record = body
			writeJSON(w, 200, body)
		default:
			writeJSON(w, 405, map[string]any{"message": "method not allowed"})
		}
	})
	mux.HandleFunc("/api/me", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"id": callerOf(r)})
	})
	return mux
}

// D12: a non-owner's PUT that lands replaces the whole record. Writing back
// only the field it set would leave every other field gone and call that a
// restoration; the owner's full prior representation must go back, without
// the fields the schema marks read-only.
func TestD12_ReplacingPutIsRestoredWhole(t *testing.T) {
	store := &replacingStore{record: map[string]any{
		"customer": "alice@example.test", "total": json.Number("4200"), "status": "paid", "note": "gift wrap",
	}}
	res := runOwnershipWithSpec(t, store.handler(), mutationOptions(), putSpec, outcome.Signals{})

	var found bool
	for _, f := range bolaFindings(res) {
		found = found || f.CheckID == check.CrossOwnerWriteID
	}
	if !found {
		t.Fatalf("no cross-owner write finding; ledger: %+v", ownershipRow(t, res, "PUT /api/orders/{orderId}"))
	}
	store.mu.Lock()
	got, _ := json.Marshal(store.record)
	store.mu.Unlock()
	for _, want := range []string{`"status":"paid"`, `"note":"gift wrap"`, `"customer":"alice@example.test"`, `"total":4200`} {
		if !strings.Contains(string(got), want) {
			t.Errorf("after restoration the record is %s; missing %s", got, want)
		}
	}
	if len(res.CleanupIncomplete) != 0 {
		t.Errorf("cleanup reported incomplete although the record was restored: %v", res.CleanupIncomplete)
	}
	row := ownershipRow(t, res, "PUT /api/orders/{orderId}")
	if !strings.Contains(row.Detail, "restored") {
		t.Errorf("the ledger does not say the record was restored: %q", row.Detail)
	}
}

// The read wraps the resource beside other keys. The restoration writes back
// the resource, not the envelope and not nothing.
func TestD12_EnvelopedReadIsRestoredFromTheResource(t *testing.T) {
	store := &replacingStore{envelope: true, record: map[string]any{
		"customer": "alice@example.test", "total": json.Number("4200"), "status": "paid", "note": "gift wrap",
	}}
	res := runOwnershipWithSpec(t, store.handler(), mutationOptions(), putSpec, outcome.Signals{})
	store.mu.Lock()
	got, _ := json.Marshal(store.record)
	store.mu.Unlock()
	for _, want := range []string{`"status":"paid"`, `"note":"gift wrap"`, `"total":4200`} {
		if !strings.Contains(string(got), want) {
			t.Errorf("after restoration the record is %s; missing %s", got, want)
		}
	}
	if len(res.CleanupIncomplete) != 0 {
		t.Errorf("cleanup reported incomplete although the record was restored: %v", res.CleanupIncomplete)
	}
}

// A PUT whose resource cannot be read whole is not sent: it could not be undone.
func TestD12_PutIsNotSentWithoutASnapshot(t *testing.T) {
	store := &replacingStore{listRead: true, record: map[string]any{"status": "paid"}}
	res := runOwnershipWithSpec(t, store.handler(), mutationOptions(), putSpec, outcome.Signals{})
	store.mu.Lock()
	puts := store.puts
	store.mu.Unlock()
	if puts != 0 {
		t.Errorf("%d PUTs were sent although the resource could not be snapshotted", puts)
	}
	row := ownershipRow(t, res, "PUT /api/orders/{orderId}")
	if row.Disposition != model.DispositionBlocked {
		t.Errorf("disposition = %s, want blocked: %s", row.Disposition, row.Detail)
	}
}

// A PUT with no request schema: nothing says which fields a restoration may
// write back, so the write is not sent.
func TestD12_PutWithoutARequestSchemaIsNotSent(t *testing.T) {
	spec := strings.Replace(putSpec, `"requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {
          "id": {"type": "string", "readOnly": true},
          "customer": {"type": "string"}, "total": {"type": "integer"},
          "status": {"type": "string"}, "note": {"type": "string"}}}}}}`, `"responses": {}`, 1)
	if spec == putSpec {
		t.Fatal("the request schema was not removed")
	}
	store := &replacingStore{record: map[string]any{"status": "paid", "note": "gift wrap"}}
	res := runOwnershipWithSpec(t, store.handler(), mutationOptions(), spec, outcome.Signals{})
	store.mu.Lock()
	puts := store.puts
	store.mu.Unlock()
	if puts != 0 {
		t.Errorf("%d PUTs were sent with no schema to restore from", puts)
	}
	if row := ownershipRow(t, res, "PUT /api/orders/{orderId}"); row.Disposition != model.DispositionBlocked {
		t.Errorf("disposition = %s, want blocked: %s", row.Disposition, row.Detail)
	}
}
