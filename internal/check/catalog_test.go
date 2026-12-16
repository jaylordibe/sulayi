package check

import (
	"testing"

	"github.com/jaylordibe/sulayi/internal/catalog"
)

// T1: every CWE a check claims names a catalogue class that lists that check,
// so a CWE edited in one place only fails here. That every registered check is
// catalogued at all is tested from the list the CLI builds
// (cli.TestEveryRegisteredCheckIsCatalogued).
func TestEveryCheckIsCatalogued(t *testing.T) {
	metas := []Metadata{
		AuthRequired{}.Metadata(), CrossOwner{}.Metadata(), CrossOwner{}.WriteMetadata(),
		CrossRole{}.Metadata(), SQLInjection{}.Metadata(), ReflectedXSS{}.Metadata(),
		TemplateInjection{}.Metadata(), OpenRedirect{}.Metadata(), StackTrace{}.Metadata(),
		CORSCredentialed{}.Metadata(), TLSMetadata(),
	}
	for _, m := range metas {
		listed := false
		for _, c := range catalog.Classes {
			for _, id := range c.Checks {
				listed = listed || id == m.ID
			}
		}
		if !listed {
			t.Errorf("check %s is in no catalogue class", m.ID)
		}
		for _, cwe := range m.CWE {
			c, ok := catalog.ByID(cwe)
			if !ok {
				t.Errorf("check %s claims %s, which the catalogue does not carry", m.ID, cwe)
				continue
			}
			found := false
			for _, id := range c.Checks {
				found = found || id == m.ID
			}
			if !found {
				t.Errorf("check %s claims %s, whose class does not list it", m.ID, cwe)
			}
		}
	}
	// And the other way: no class names a check that does not exist.
	known := map[string]bool{}
	for _, m := range metas {
		known[m.ID] = true
	}
	for _, c := range catalog.Classes {
		for _, id := range c.Checks {
			if !known[id] {
				t.Errorf("class %q lists unknown check %s", c.Label(), id)
			}
		}
	}
}
