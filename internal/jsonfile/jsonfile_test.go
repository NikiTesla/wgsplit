package jsonfile

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// The profile holds the only copy of the private key once the .conf is gone, so
// a rejected config must never replace a working one.
func TestWriteCheckedKeepsOriginalOnFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "uk.json")
	if err := os.WriteFile(path, []byte("ORIGINAL"), 0600); err != nil {
		t.Fatal(err)
	}
	err := WriteChecked(path, map[string]any{"a": 1}, func(string) error { return errors.New("rejected") })
	if err == nil {
		t.Fatal("validation failure not reported")
	}
	got, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(got) != "ORIGINAL" {
		t.Fatalf("destination was modified: %q", got)
	}
	leftovers, globErr := filepath.Glob(filepath.Join(dir, ".wgsplit-*"))
	if globErr != nil {
		t.Fatal(globErr)
	}
	if len(leftovers) != 0 {
		t.Fatalf("temporary files left behind: %v", leftovers)
	}
}
