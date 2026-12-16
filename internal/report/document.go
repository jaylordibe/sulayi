package report

import (
	"bytes"
	_ "embed"
	"fmt"
	"html/template"
	"io"
	"strconv"
	"strings"
)

// The Markdown and HTML reports are two renderings of one outline, built here
// from the JSON document, so they cannot say different things. Everything in
// them that came from a target or an engine is text: neither rendering makes
// a link, an image or markup out of it.

type section struct {
	Title string
	Paras []string
	List  []string
	Table *table
	// Subs are one level down: a finding's own detail.
	Subs []section
}

type table struct {
	Head []string
	Rows [][]string
}

func outline(doc Document) []section {
	var out []section

	run := section{Title: "Run", Table: &table{Head: []string{"", ""}}}
	add := func(k, v string) {
		if v != "" {
			run.Table.Rows = append(run.Table.Rows, []string{k, v})
		}
	}
	add("Run", doc.Run.ID)
	add("Target", doc.Run.Target)
	add("Profile", doc.Run.Profile)
	add("Started", doc.Run.StartedAt.UTC().Format("2006-01-02 15:04:05 UTC"))
	add("Finished", doc.Run.FinishedAt.UTC().Format("2006-01-02 15:04:05 UTC"))
	add("Requests", fmt.Sprintf("%d of %d", doc.Run.Requests, doc.Run.RequestLimit))
	add("Baseline", doc.Run.BaselineRunID)
	add("Produced by", doc.Tool.Name+" "+doc.Tool.Version+", report "+doc.SchemaVersion)
	if doc.Run.StoppedEarly != "" {
		run.Paras = append(run.Paras, "STOPPED EARLY: "+doc.Run.StoppedEarly+
			". This is not a complete assessment.")
	}
	out = append(out, run)

	a := doc.Assurance
	out = append(out, section{
		Title: "What this run supports",
		Paras: nonEmpty(a.Statement, a.SurfaceCompleteness, a.AuthenticatedControl),
		Table: &table{Head: []string{"Executed", "Blocked", "Untested", "Confirmed", "Suspected"},
			Rows: [][]string{{itoa(a.ExecutedChecks), itoa(a.BlockedChecks), itoa(a.UntestedSurface),
				itoa(a.ConfirmedFindings), itoa(a.SuspectedFindings)}}},
	})

	if len(doc.CleanupIncomplete) > 0 {
		out = append(out, section{Title: "Cleanup incomplete",
			Paras: []string{"These fixtures may still be modified. Check each and restore it by hand."},
			List:  doc.CleanupIncomplete})
	}

	findings := section{Title: "Findings"}
	if len(doc.Findings) == 0 {
		findings.Paras = []string{"No findings. Read this with the classes below: a class nothing " +
			"assessed has no findings because nothing looked."}
	} else {
		findings.Table = &table{Head: []string{"Ref", "State", "Severity", "Finding", "Where", "Source", "New"}}
		for _, f := range doc.Findings {
			ref := f.Ref
			if f.Recipe == nil {
				ref = "—"
			}
			findings.Table.Rows = append(findings.Table.Rows,
				[]string{ref, f.State, f.Severity, f.Title, where(f), source(f), newness(doc, f)})
			findings.Subs = append(findings.Subs, findingSection(f))
		}
	}
	out = append(out, findings)

	if len(doc.Engines.Runs) > 0 || len(doc.Engines.Limitations) > 0 {
		eng := section{Title: "External engines", Paras: nonEmpty(doc.Engines.Statement),
			List: doc.Engines.Limitations}
		if len(doc.Engines.Runs) > 0 {
			eng.Table = &table{Head: []string{"Engine", "Status", "Version", "Pinned", "Observations", "Detail"}}
			for _, r := range doc.Engines.Runs {
				eng.Table.Rows = append(eng.Table.Rows, []string{r.Engine, r.Status, r.Version,
					yesNo(r.Pinned), itoa(r.Observations), r.Detail})
			}
		}
		out = append(out, eng)
	}

	if len(doc.Classes) > 0 {
		cl := section{Title: "Weakness classes",
			Paras: []string{"What Sulayi and the registered engines can assess, and what this run did. " +
				"An engine's assessment is recorded as observed: Sulayi has not verified it."},
			Table: &table{Head: []string{"Class", "Status", "Assessed by", "Could assess"}}}
		for _, c := range doc.Classes {
			cl.Table.Rows = append(cl.Table.Rows, []string{c.Class, c.Status,
				strings.Join(c.AssessedBy, ", "), strings.Join(append(append([]string(nil), c.Checks...), c.Engines...), ", ")})
		}
		out = append(out, cl)
	}
	if len(doc.ClassesNotAssessed) > 0 {
		out = append(out, section{Title: "Not assessed, or assessed only in part", List: doc.ClassesNotAssessed})
	}
	if len(doc.ToolFailures) > 0 {
		out = append(out, section{Title: "Tool failures", List: doc.ToolFailures})
	}
	if len(doc.OutOfScopeHosts) > 0 {
		out = append(out, section{Title: "Out-of-scope hosts, not contacted", List: doc.OutOfScopeHosts})
	}
	return out
}

func findingSection(f Finding) section {
	s := section{Title: f.Title + " (" + f.ID + ")"}
	t := &table{Head: []string{"", ""}}
	row := func(k, v string) {
		if v != "" {
			t.Rows = append(t.Rows, []string{k, v})
		}
	}
	row("State", f.State)
	row("Severity", f.Severity)
	row("Confidence", f.Confidence)
	row("CWE", strings.Join(f.CWE, ", "))
	row("OWASP", strings.Join(f.OWASP, ", "))
	row("Where", where(f))
	if e := f.External; e != nil {
		row("Engine", strings.TrimSpace(e.Engine+" "+e.EngineVersion))
		row("Engine rule", strings.TrimSpace(e.RuleID+" "+e.RuleName))
		row("Engine severity", e.Severity)
	}
	row("Expected", f.Expected)
	row("Actual", f.Actual)
	row("Verification", f.Verification.Result)
	row("Related", strings.Join(f.Related, ", "))
	row("Remediation", f.Remediation)
	s.Table = t
	s.List = f.Reproduction
	return s
}

func where(f Finding) string {
	w := f.OperationID
	if w == "" && f.External != nil {
		w = f.External.Location
	}
	if f.IdentityID != "" {
		w += " as " + f.IdentityID
	}
	if f.Parameter != "" {
		w += " (" + f.Parameter + ")"
	}
	return w
}

func source(f Finding) string {
	if f.External != nil {
		return f.External.Engine
	}
	return "sulayi"
}

func newness(doc Document, f Finding) string {
	switch {
	case doc.Run.BaselineRunID == "":
		return ""
	case f.InBaseline:
		return "no"
	default:
		return "yes"
	}
}

func nonEmpty(vals ...string) []string {
	var out []string
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			out = append(out, v)
		}
	}
	return out
}

func itoa(n int) string { return strconv.Itoa(n) }

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// WriteMarkdown renders the report as GitHub-flavoured Markdown.
func WriteMarkdown(w io.Writer, doc Document) error {
	var b strings.Builder
	b.WriteString("# Sulayi assessment " + md(doc.Run.ID) + "\n")
	var write func(s section, level int)
	write = func(s section, level int) {
		b.WriteString("\n" + strings.Repeat("#", level) + " " + md(s.Title) + "\n\n")
		for _, p := range s.Paras {
			b.WriteString(md(p) + "\n\n")
		}
		if t := s.Table; t != nil && len(t.Rows) > 0 {
			b.WriteString("|")
			for _, h := range t.Head {
				b.WriteString(" " + md(h) + " |")
			}
			b.WriteString("\n|")
			for range t.Head {
				b.WriteString("---|")
			}
			b.WriteString("\n")
			for _, r := range t.Rows {
				b.WriteString("|")
				for _, c := range r {
					b.WriteString(" " + md(c) + " |")
				}
				b.WriteString("\n")
			}
			b.WriteString("\n")
		}
		for _, item := range s.List {
			b.WriteString("- " + md(item) + "\n")
		}
		for _, sub := range s.Subs {
			write(sub, level+1)
		}
	}
	for _, s := range outline(doc) {
		write(s, 2)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// mdEscaper makes target-supplied text inert in Markdown: no link, image,
// emphasis, code span, table cell break or raw HTML can be formed from it.
// GitHub-flavoured Markdown also links a bare URL, a "www." name and an email
// address; the entity for ":", "." and "@" breaks each of those without
// changing what a reader sees.
var mdEscaper = strings.NewReplacer(
	`\`, `\\`, "`", "\\`", "*", `\*`, "_", `\_`, "[", `\[`, "]", `\]`, "(", `\(`, ")", `\)`,
	"#", `\#`, "|", `\|`, "!", `\!`, "~", `\~`,
	"<", "&lt;", ">", "&gt;", "&", "&amp;",
	"\r\n", " ", "\n", " ", "\r", " ",
	":", "&#58;", ".", "&#46;", "@", "&#64;",
)

func md(s string) string { return mdEscaper.Replace(s) }

//go:embed report.html.tmpl
var htmlSource string

type level struct {
	S     section
	Level int
}

var htmlTemplate = template.Must(template.New("report").Funcs(template.FuncMap{
	"top": func(s section) level { return level{s, 2} },
	"sub": func(s section) level { return level{s, 3} },
}).Parse(htmlSource))

// WriteHTML renders the report as one self-contained HTML page: no script,
// no external resource, and a content security policy that forbids both.
func WriteHTML(w io.Writer, doc Document) error {
	var buf bytes.Buffer
	if err := htmlTemplate.Execute(&buf, struct {
		Doc      Document
		Sections []section
	}{doc, outline(doc)}); err != nil {
		return err
	}
	_, err := w.Write(buf.Bytes())
	return err
}
