package report

import (
	"bytes"
	"strings"
	"testing"

	"golang.org/x/net/html"

	"github.com/jaylordibe/sulayi/internal/model"
)

// hostile is text a target controls, shaped to become a link, an image,
// markup, a script or a table break in a rendered report.
const hostile = `<script>alert(1)</script> [x](javascript:alert(1)) ![i](http://evil.test/p.png) | cell ` +
	`https://evil.example/x www.evil.example a@evil.example` +
	"\n# heading `code` <img src=x onerror=alert(1)>"

func hostileDoc() Document {
	res := sampleResult()
	res.Findings[0].Actual = hostile
	res.Findings[0].Title = hostile
	res.Findings = append(res.Findings, model.Finding{
		ID: "nuclei:x:http://h/", CheckID: "nuclei:x", Title: "t", State: model.StateObserved,
		Severity: model.SeverityUnassessed, External: &model.ExternalSource{Engine: "nuclei", Location: hostile},
	})
	return Build(res, "1.0.0")
}

// Nothing a target or engine said can become markup, a link or an image in
// the Markdown report, or break out of a table row.
func TestTheMarkdownReportKeepsTargetTextInert(t *testing.T) {
	var b bytes.Buffer
	if err := WriteMarkdown(&b, hostileDoc()); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, bad := range []string{"<script", "<img", "](javascript", "![i]", "](http", "\n# heading",
		"https://", "www.evil", "a@evil"} {
		if strings.Contains(out, bad) {
			t.Errorf("the Markdown report carries %q", bad)
		}
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "| ") && strings.Contains(line, "cell") &&
			strings.Count(line, " |")-strings.Count(line, `\|`) > 7 {
			t.Errorf("a table row was split: %s", line)
		}
	}
	for _, want := range []string{"## Findings", "## What this run supports", "declared-auth-not-enforced"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
}

// The HTML report is one page with no script and no external resource, and
// target text is escaped.
func TestTheHTMLReportIsSelfContainedAndEscaped(t *testing.T) {
	var b bytes.Buffer
	if err := WriteHTML(&b, hostileDoc()); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	z := html.NewTokenizer(strings.NewReader(out))
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			break
		}
		if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
			continue
		}
		tok := z.Token()
		switch tok.Data {
		case "script", "img", "a", "link", "iframe", "object", "embed", "form", "base":
			t.Errorf("the HTML report has a <%s> element", tok.Data)
		}
		for _, a := range tok.Attr {
			if a.Key == "src" || a.Key == "href" || strings.HasPrefix(a.Key, "on") {
				t.Errorf("the HTML report has a %s attribute on <%s>", a.Key, tok.Data)
			}
		}
	}
	if strings.Contains(out, "@import") || strings.Contains(out, "url(") {
		t.Error("the stylesheet loads something")
	}
	if !strings.Contains(out, "default-src 'none'") || !strings.Contains(out, "&lt;script&gt;") {
		t.Error("the content security policy or the escaping is missing")
	}
}

// A run compared with a baseline says which findings are new.
func TestTheReportsSayWhatIsNew(t *testing.T) {
	res := sampleResult()
	res.BaselineRunID = "20260901T000000Z-00000000"
	res.Findings[0].InBaseline = true
	doc := Build(res, "1.0.0")
	if doc.Run.BaselineRunID == "" || !doc.Findings[0].InBaseline {
		t.Fatalf("baseline not carried: %+v", doc.Run)
	}
	var b bytes.Buffer
	if err := WriteMarkdown(&b, doc); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "| New |") || !strings.Contains(b.String(), "| no |") {
		t.Errorf("the Markdown report does not say what is new:\n%s", b.String())
	}
}
