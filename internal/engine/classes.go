package engine

import (
	"net/url"
	"sort"
	"strings"

	"github.com/jaylordibe/sulayi/internal/catalog"
	"github.com/jaylordibe/sulayi/internal/model"
	"github.com/jaylordibe/sulayi/internal/scanner"
)

// ClassStatus is how far a run assessed a class.
type ClassStatus string

const (
	// ClassAssessed means a native check covering the class executed, or an
	// engine completed and claimed it.
	ClassAssessed ClassStatus = "assessed"
	// ClassPartial means something covering the class executed, but the
	// class's catalogue entry says what it does not reach, or its extent
	// depends on what the run declared.
	ClassPartial ClassStatus = "partial"
	// ClassNotAssessed means nothing covering the class ran to completion.
	ClassNotAssessed ClassStatus = "not-assessed"
)

// ClassAccount is one row of the capability matrix.
type ClassAccount struct {
	// Class is the class as the report writes it.
	Class string
	// Checks are the native checks that can assess it; Engines the registered
	// engines that can.
	Checks  []string
	Engines []string
	// AssessedBy names what did, in this run: native check ids, and engines
	// with their version.
	AssessedBy []string
	Status     ClassStatus
}

// accountClasses builds the capability matrix: every catalogued class, then
// every engine capability the catalogue does not name.
func accountClasses(coverage []model.CoverageEntry, eng scanner.Collection) []ClassAccount {
	executed := map[string]bool{}
	for _, e := range coverage {
		if e.Disposition == model.DispositionExecuted {
			executed[e.CheckID] = true
		}
	}
	claimed := map[string][]string{}
	for _, o := range eng.Outcomes {
		if o.Status != scanner.StatusCompleted {
			continue
		}
		for _, c := range o.Covered {
			claimed[string(c)] = append(claimed[string(c)], o.Engine+" "+o.Provenance.Version)
		}
	}
	capable := func(label string) []string {
		out := append([]string(nil), eng.Capable[scanner.Capability(label)]...)
		sort.Strings(out)
		return out
	}

	var out []ClassAccount
	known := map[string]bool{}
	for _, c := range catalog.Classes {
		label := c.Label()
		known[label] = true
		a := ClassAccount{Class: label, Checks: append([]string(nil), c.Checks...), Engines: capable(label),
			Status: ClassNotAssessed}
		native := false
		for _, id := range c.Checks {
			if executed[id] {
				a.AssessedBy = append(a.AssessedBy, id)
				native = true
			}
		}
		by := claimed[label]
		a.AssessedBy = append(a.AssessedBy, by...)
		switch {
		case native && (c.Partial != "" || c.RunQualified):
			a.Status = ClassPartial
		case native || len(by) > 0:
			a.Status = ClassAssessed
		}
		out = append(out, a)
	}
	var extra []string
	for c := range eng.Capable {
		if !known[string(c)] {
			extra = append(extra, string(c))
		}
	}
	sort.Strings(extra)
	for _, label := range extra {
		a := ClassAccount{Class: label, Engines: capable(label), AssessedBy: claimed[label], Status: ClassNotAssessed}
		if len(a.AssessedBy) > 0 {
			a.Status = ClassAssessed
		}
		out = append(out, a)
	}
	return out
}

// relateFindings links imported findings that different engines reported at
// the same place for an overlapping weakness. Nothing about either changes.
func relateFindings(fs []model.Finding) {
	type key struct{ place, cwe string }
	groups := map[key][]int{}
	for i, f := range fs {
		if f.External == nil {
			continue
		}
		place := placeOf(f.External.Location)
		if place == "" {
			continue
		}
		for _, cwe := range f.CWE {
			k := key{place, strings.ToUpper(cwe)}
			groups[k] = append(groups[k], i)
		}
	}
	related := make([]map[string]bool, len(fs))
	for _, idx := range groups {
		for _, i := range idx {
			for _, j := range idx {
				if i == j || fs[i].External.Engine == fs[j].External.Engine {
					continue
				}
				if related[i] == nil {
					related[i] = map[string]bool{}
				}
				related[i][fs[j].ID] = true
			}
		}
	}
	for i, set := range related {
		for id := range set {
			fs[i].Related = append(fs[i].Related, id)
		}
		sort.Strings(fs[i].Related)
	}
}

// placeOf reduces a location to its scheme, host and path: two engines rarely
// spell a query the same way, and a file location is kept as it is.
func placeOf(loc string) string {
	u, err := url.Parse(loc)
	if err != nil || u.Host == "" {
		return strings.TrimSpace(loc)
	}
	p := strings.TrimRight(u.Path, "/")
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host) + p
}
