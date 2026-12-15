package cli

import (
	"strings"
	"testing"
)

// notesSpecWithCreation declares the note creation's request body.
var notesSpecWithCreation = strings.Replace(notesSpec, `"/api/notes":{"post":{}}`,
	`"/api/notes":{"post":{"requestBody":{"required":true,"content":{"application/json":{"schema":{
	  "type":"object","required":["ownerId","title"],
	  "properties":{"ownerId":{"type":"string"},"title":{"type":"string","maxLength":40},"pinned":{"type":"boolean"}}}}}}}}`, 1)

// A record recipe that gives only the field the schema cannot know — the
// owner — has the rest synthesized from the creation's request schema. The
// record is created as each identity, used, and removed, verified.
func TestRecordBodyIsCompletedFromTheRequestSchema(t *testing.T) {
	if notesSpecWithCreation == notesSpec {
		t.Fatal("the creation was not given a schema")
	}
	authzSpec = notesSpecWithCreation
	t.Cleanup(func() { authzSpec = notesSpec })
	app := newNotesApp(true)
	doc, out := runAuthz(t, app, `records:
  - type: note
    create:
      path: /api/notes
      body:
        ownerId: { self: true }
    id: /id
    delete: /api/notes/{id}
`+notesAccess)
	assertCleanedUp(t, app, doc)
	if len(findingsBy(doc, "cross-owner-resource-read")) == 0 {
		t.Errorf("the synthesized records were not used as fixtures\n%s", out)
	}
}

// Without a declared schema, a recipe with too little to send creates nothing,
// and says why; it never sends a guessed body. A body shape seen in a
// recording is not a declared schema.
func TestRecordWithoutBodyOrSchemaIsNotCreated(t *testing.T) {
	app := newNotesApp(true)
	authzHAR = `{"log":{"entries":[{"request":{"method":"POST","url":"%s/api/notes",
	  "postData":{"mimeType":"application/json","text":"{\"title\":\"x\",\"ownerId\":\"u\"}"}}}]}}`
	t.Cleanup(func() { authzHAR = "" })
	doc, _ := runAuthz(t, app, `records:
  - type: note
    create:
      path: /api/notes
    id: /id
    delete: /api/notes/{id}
`+notesAccess)
	rs := records(doc)
	if len(rs) == 0 {
		t.Fatal("no record outcome reported")
	}
	for _, r := range rs {
		p, _ := r["problem"].(string)
		if r["created"] == true || !strings.Contains(p, "nothing to send") {
			t.Errorf("record %v: want not created, saying there is nothing to send", r)
		}
	}
	for _, req := range app.saw(nil) {
		if strings.HasPrefix(req, "POST /api/notes") {
			t.Errorf("a creation was sent with no body to send: %s", req)
		}
	}
}

// A synthesized body the application refuses is no valid baseline: nothing is
// created, and the operator is told which fields to give.
func TestRefusedSynthesizedBodyNamesTheFields(t *testing.T) {
	authzSpec = strings.Replace(notesSpecWithCreation, `"maxLength":40`, `"minLength":41`, 1)
	t.Cleanup(func() { authzSpec = notesSpec })
	app := newNotesApp(true)
	doc, _ := runAuthz(t, app, `records:
  - type: note
    create:
      path: /api/notes
      body:
        ownerId: { self: true }
    id: /id
    delete: /api/notes/{id}
`+notesAccess)
	rs := records(doc)
	if len(rs) == 0 {
		t.Fatal("no record outcome reported")
	}
	for _, r := range rs {
		p, _ := r["problem"].(string)
		if r["created"] == true || !strings.Contains(p, "no valid baseline") || !strings.Contains(p, "title") {
			t.Errorf("record %v: want not created, naming title as synthesized", r)
		}
	}
}
