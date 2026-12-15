package cli

import (
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// orderPages answers /api/orders/<id>?q= for two orders, reflecting q.
type orderPages struct {
	mu      sync.Mutex
	escape  bool
	reached map[string]int
}

func (a *orderPages) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, ok := strings.CutPrefix(r.URL.Path, "/api/orders/")
		if !ok || (id != "17" && id != "18") {
			http.NotFound(w, r)
			return
		}
		a.mu.Lock()
		a.reached[id]++
		escape := a.escape
		a.mu.Unlock()
		q := r.URL.Query().Get("q")
		if escape {
			q = html.EscapeString(q)
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, "<html><body><h1>Order %s</h1><p>%s</p></body></html>", id, q)
	})
}

// Two recorded ids of one route are one operation, addressed with the id the
// front end sent; its finding keeps that id in its recipe, so verify re-runs
// it without discovery.
func TestObservedRouteIsTemplatedAndStaysVerifiable(t *testing.T) {
	app := &orderPages{reached: map[string]int{}}
	srv := httptest.NewServer(app.handler())
	defer srv.Close()
	dir := t.TempDir()
	t.Chdir(dir)
	har := `{"log":{"entries":[
	 {"request":{"method":"GET","url":"` + srv.URL + `/api/orders/17?q=gift"}},
	 {"request":{"method":"GET","url":"` + srv.URL + `/api/orders/18?q=wrap"}}]}}`
	cfg := "apiVersion: sulayi/v1alpha1\ntarget:\n  baseURL: " + srv.URL + "\n" +
		"discovery:\n  probeWellKnownPaths: false\n  crawl: {enabled: false}\n"
	for name, body := range map[string]string{"app.har": har, "sulayi.yaml": cfg} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_, out, errOut := run(t, "attack", "--har", "app.har")
	doc := latestReport(t)
	var ref string
	for _, f := range findingsBy(doc, "reflected-xss") {
		if f["operationId"] == "GET /api/orders/{id}" {
			ref, _ = f["ref"].(string)
		}
	}
	if ref == "" {
		t.Fatalf("no reflected-xss finding on the templated route\n%s\n%s", out, errOut)
	}
	app.mu.Lock()
	if app.reached["18"] != 0 || app.reached["17"] == 0 {
		t.Errorf("requests by id = %v, want only the first id seen", app.reached)
	}
	app.mu.Unlock()

	if code, vout, verr := run(t, "verify", ref); code != ExitFindings || verdictOf(t, latestReport(t)) != "reproduced" {
		t.Errorf("verify while vulnerable: exit %d\n%s\n%s", code, vout, verr)
	}
	app.mu.Lock()
	app.escape = true
	app.mu.Unlock()
	if code, vout, verr := run(t, "verify", ref); code != ExitOK || verdictOf(t, latestReport(t)) != "fixed" {
		t.Errorf("verify after the fix: exit %d\n%s\n%s", code, vout, verr)
	}
}
