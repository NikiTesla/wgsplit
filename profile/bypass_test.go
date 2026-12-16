package profile

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/NikiTesla/wgsplit/internal/jsonfile"
)

func TestAddPreservesUnsupportedRules(t *testing.T) {
	path := filepath.Join(t.TempDir(), "direct-domains.json")
	original := `{"version":3,"rules":[{"domain":["only.example"]}]}`
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	if err := BypassFile(path).Add("another.example"); err == nil {
		t.Fatal("accepted unsupported rule")
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != original {
		t.Fatal("changed list on rejection")
	}
}

func TestRemoveHostname(t *testing.T) {
	path := filepath.Join(t.TempDir(), "direct-domains.json")
	initial := bypassList{3, []rule{{[]string{"example.org"}}, {[]string{"Example.Org.", "other.example"}}}}
	if err := jsonfile.Write(path, initial); err != nil {
		t.Fatal(err)
	}
	if err := BypassFile(path).Remove("EXAMPLE.ORG."); err != nil {
		t.Fatal(err)
	}
	got, err := readList(path)
	if err != nil || len(got.Rules) != 1 || len(got.Rules[0].Domains) != 1 || got.Rules[0].Domains[0] != "other.example" {
		t.Fatalf("after removal: %+v, %v", got, err)
	}
	if err := BypassFile(path).Remove("example.org"); err == nil {
		t.Fatal("missing hostname reported as removed")
	}
	if err := BypassFile(path).Remove("other.example"); err != nil {
		t.Fatal(err)
	}
	got, err = readList(path)
	if err != nil || got.Rules == nil || len(got.Rules) != 0 {
		t.Fatalf("expected empty list: %+v, %v", got, err)
	}
}

// A hand-edited entry must not produce a second copy of the same host, or add
// and remove stop inverting each other.
func TestAddIsIdempotentAcrossSpelling(t *testing.T) {
	path := filepath.Join(t.TempDir(), "direct-domains.json")
	if err := jsonfile.Write(path, bypassList{3, []rule{{[]string{"Example.Org."}}}}); err != nil {
		t.Fatal(err)
	}
	if err := BypassFile(path).Add("example.org"); err != nil {
		t.Fatal(err)
	}
	got, err := readList(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Rules) != 1 || len(got.Rules[0].Domains) != 1 {
		t.Fatalf("duplicate entry created: %+v", got.Rules)
	}
}

func TestAddCreatesMissingList(t *testing.T) {
	path := filepath.Join(t.TempDir(), "direct-domains.json")
	if err := BypassFile(path).Add("example.org"); err != nil {
		t.Fatal(err)
	}
	got, err := readList(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != listVersion || len(got.Rules) != 1 || got.Rules[0].Domains[0] != "example.org" {
		t.Fatalf("unexpected list %+v", got)
	}
}

func TestHostnameRejectsSingleLabel(t *testing.T) {
	for _, name := range []string{"com", "localhost", "1.2.3.4", ""} {
		if _, err := hostname(name); err == nil {
			t.Errorf("accepted %q", name)
		}
	}
	if got, err := hostname("MyIP.com."); err != nil || got != "myip.com" {
		t.Fatalf("got (%q, %v)", got, err)
	}
}

// Every entry is already a domain_suffix, so a leading "*." only spells that
// out. It is the one way to bypass a whole top-level domain, which a bare
// single label could do by accident.
func TestHostnameWildcard(t *testing.T) {
	for _, tc := range []struct {
		name, want string
	}{
		{name: "*.ch", want: "ch"},
		{name: "*.CH.", want: "ch"},
		{name: "*.example.org", want: "example.org"},
		{name: "*"},
		{name: "*."},
		{name: "*.*.ch"},
		{name: "foo.*.ch"},
		{name: "*ch"},
		{name: "*.1.2.3.4"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := hostname(tc.name)
			if tc.want == "" && err == nil {
				t.Fatalf("accepted as %q", got)
			}
			if tc.want != "" && (err != nil || got != tc.want) {
				t.Fatalf("got (%q, %v), want %q", got, err, tc.want)
			}
		})
	}
}

func TestWildcardRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "direct-domains.json")
	if err := BypassFile(path).Add("*.ch"); err != nil {
		t.Fatal(err)
	}
	if err := BypassFile(path).Add("*.ch"); err != nil {
		t.Fatal(err)
	}
	got, err := readList(path)
	if err != nil || len(got.Rules) != 1 || !slices.Equal(got.Rules[0].Domains, []string{"ch"}) {
		t.Fatalf("after add: %+v, %v", got, err)
	}
	if err := BypassFile(path).Remove("*.CH"); err != nil {
		t.Fatal(err)
	}
	if got, err := readList(path); err != nil || len(got.Rules) != 0 {
		t.Fatalf("after remove: %+v, %v", got, err)
	}
}

// "*.ch" and "ch" name the same suffix, so a hand-written "*.ch" next to "ch"
// is removed together with it rather than left behind unremovable.
func TestRemoveWildcardSpellings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "direct-domains.json")
	if err := jsonfile.Write(path, bypassList{3, []rule{{[]string{"*.ch", "ch", "a.example"}}}}); err != nil {
		t.Fatal(err)
	}
	if err := BypassFile(path).Remove("*.ch"); err != nil {
		t.Fatal(err)
	}
	got, err := readList(path)
	if err != nil || len(got.Rules) != 1 || !slices.Equal(got.Rules[0].Domains, []string{"a.example"}) {
		t.Fatalf("after remove: %+v, %v", got, err)
	}
}

// Older rule-set source versions are valid sing-box input, so they are read and
// normalised rather than rejected.
func TestReadListAcceptsOlderVersions(t *testing.T) {
	dir := t.TempDir()
	for _, version := range []string{"1", "2", "3"} {
		path := filepath.Join(dir, version+".json")
		if err := os.WriteFile(path, []byte(`{"version":`+version+`,"rules":[{"domain_suffix":["a.example"]}]}`), 0600); err != nil {
			t.Fatal(err)
		}
		got, err := readList(path)
		if err != nil {
			t.Fatalf("version %s: %v", version, err)
		}
		if got.Version != listVersion {
			t.Fatalf("version %s not normalised: %d", version, got.Version)
		}
	}
	path := filepath.Join(dir, "future.json")
	if err := os.WriteFile(path, []byte(`{"version":9,"rules":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readList(path); err == nil {
		t.Fatal("accepted an unsupported version")
	}
}

// Regression: hostname validation tightened to reject single labels, but an
// entry an older version accepted must still be removable through the CLI.
func TestRemoveAcceptsEntriesAddDoesNot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "direct-domains.json")
	if err := jsonfile.Write(path, bypassList{3, []rule{{[]string{"com", "a.example"}}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := hostname("com"); err == nil {
		t.Fatal("add should still reject a single-label host")
	}
	if err := BypassFile(path).Remove("COM."); err != nil {
		t.Fatalf("single-label entry not removable: %v", err)
	}
	got, err := readList(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Rules) != 1 || len(got.Rules[0].Domains) != 1 || got.Rules[0].Domains[0] != "a.example" {
		t.Fatalf("unexpected list %+v", got.Rules)
	}
}

func TestBypassRejectsTrailingData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "direct-domains.json")
	const corrupt = `{"version":3,"rules":[]}{"version":3,"rules":[{"domain_suffix":["example.org"]}]}`
	if err := os.WriteFile(path, []byte(corrupt), 0600); err != nil {
		t.Fatal(err)
	}

	list := BypassFile(path)
	if _, err := list.Domains(); err == nil {
		t.Error("accepted a partial list")
	}
	if err := list.Add("another.example"); err == nil {
		t.Error("accepted an edit to a corrupt list")
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != corrupt {
		t.Fatalf("corrupt list was not preserved: %v", err)
	}
}
