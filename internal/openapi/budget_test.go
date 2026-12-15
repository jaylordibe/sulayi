package openapi

import (
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jaylordibe/sulayi/internal/model"
)

// Each document below multiplies work through references the schema memo
// does not cover, while staying under the document size and operation limits.
// Each must be refused or bounded quickly, within a fixed allocation.
func TestReferenceAmplificationIsBounded(t *testing.T) {
	const maxAlloc = 512 << 20
	cases := map[string]string{
		"path-item references": amplifyPathItems(),
		"request body media":   amplifyRequestBody(),
		"allOf of one schema":  amplifyAllOf(),
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			runtime.GC()
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			start := time.Now()
			res, err := Parse([]byte(doc), "https://x.test", model.Source{})
			elapsed := time.Since(start)
			runtime.ReadMemStats(&after)
			alloc := after.TotalAlloc - before.TotalAlloc
			t.Logf("%d bytes in: err=%v, %d operations, %s, %d MiB allocated", len(doc), err,
				len(res.Operations), elapsed, alloc>>20)
			// The bound is the work budget, with the parse deadline behind it.
			// Wall time depends on the machine and on what else the test run
			// is doing, so it is held only to that deadline.
			if elapsed > parseTimeout+2*time.Second {
				t.Errorf("took %s, past the %s deadline", elapsed, parseTimeout)
			}
			if alloc > maxAlloc {
				t.Errorf("allocated %d MiB", alloc>>20)
			}
			if err == nil {
				t.Errorf("an amplifying document was accepted")
			} else if !strings.Contains(err.Error(), "too expensive") && !strings.Contains(err.Error(), "abandoned") {
				t.Errorf("error = %v, want the expansion or deadline refusal", err)
			}
		})
	}
}

func amplifyPathItems() string {
	var b strings.Builder
	b.WriteString(`{"openapi":"3.0.0","info":{"title":"t","version":"1"},"components":{"x":{"item":{`)
	for m, method := range []string{"get", "put", "post", "delete", "patch", "options", "head", "trace"} {
		if m > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `"%s":{"parameters":[`, method)
		for i := 0; i < 1000; i++ {
			if i > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, `{"name":"p%d","in":"query"}`, i)
		}
		b.WriteString("]}")
	}
	b.WriteString(`}}},"paths":{`)
	for i := 0; i < 600; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `"/p%d":{"$ref":"#/components/x/item"}`, i)
	}
	b.WriteString("}}")
	return b.String()
}

func amplifyRequestBody() string {
	var b strings.Builder
	b.WriteString(`{"openapi":"3.0.0","info":{"title":"t","version":"1"},"components":{"requestBodies":{"B":{"content":{`)
	for i := 0; i < 5000; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `"application/x-%d":{}`, i)
	}
	b.WriteString(`}}}},"paths":{`)
	for i := 0; i < 4800; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `"/p%d":{"post":{"requestBody":{"$ref":"#/components/requestBodies/B"}}}`, i)
	}
	b.WriteString("}}")
	return b.String()
}

// Swagger consumes is capped, so this one is bounded rather than refused; it
// still has to be cheap. It is checked separately below.
func amplifySwaggerConsumes() string {
	var b strings.Builder
	b.WriteString(`{"swagger":"2.0","info":{"title":"t","version":"1"},"consumes":[`)
	for i := 0; i < 5000; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `"application/x-%d"`, i)
	}
	b.WriteString(`],"parameters":{"P":{"name":"b","in":"body","schema":{"type":"object","required":[`)
	for i := 0; i < 400; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `"f%d"`, i)
	}
	b.WriteString(`]}}},"paths":{`)
	for i := 0; i < 4800; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `"/p%d":{"post":{"parameters":[{"$ref":"#/parameters/P"}]}}`, i)
	}
	b.WriteString("}}")
	return b.String()
}

func amplifyAllOf() string {
	var b strings.Builder
	b.WriteString(`{"openapi":"3.0.0","info":{"title":"t","version":"1"},"components":{"schemas":{"Big":{"type":"object","required":[`)
	for i := 0; i < 20000; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `"f%d"`, i)
	}
	b.WriteString(`]},"Fan":{"allOf":[`)
	for i := 0; i < 5000; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"$ref":"#/components/schemas/Big"}`)
	}
	b.WriteString(`]}}},"paths":{"/a":{"post":{"requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Fan"}}}}}}}}`)
	return b.String()
}

func TestAmplificationShapesAreRefusedOrBounded(t *testing.T) {
	// Swagger consumes is capped at maxConsumes, so the document converts —
	// boundedly — instead of being refused.
	start := time.Now()
	res, err := Parse([]byte(amplifySwaggerConsumes()), "https://x.test", model.Source{})
	if err == nil {
		if n := len(res.Operations[0].Body.Content); n > maxConsumes {
			t.Errorf("media types = %d, want at most %d", n, maxConsumes)
		}
	}
	if time.Since(start) > parseTimeout+2*time.Second {
		t.Errorf("took %s", time.Since(start))
	}
}

// The same document parses to the same surface every time, whatever order
// Go's maps iterate in.
func TestParsingIsDeterministic(t *testing.T) {
	doc := `{"openapi":"3.0.0","info":{"title":"t","version":"1"},
	  "components":{"schemas":{
	    "Node":{"type":"object","properties":{"peer":{"$ref":"#/components/schemas/Peer"}}},
	    "Peer":{"type":"object","properties":{"back":{"$ref":"#/components/schemas/Node"},"x":{"type":"string"}}}}},
	  "paths":{
	    "/node":{"post":{"requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Node"}}}}}},
	    "/peer":{"post":{"requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Peer"}}}}}}}}`
	first := parse(t, doc)
	for i := 0; i < 50; i++ {
		if again := parse(t, doc); !reflect.DeepEqual(first.Operations, again.Operations) {
			t.Fatalf("parse %d differs from the first", i)
		}
	}
}
