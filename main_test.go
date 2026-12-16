//go:build darwin

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/NikiTesla/wgsplit/internal/jsonfile"
)

func TestShowProfileAndBypass(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir := filepath.Join(home, ".sing-box")
	profiles := filepath.Join(dir, "profiles")
	if err := os.MkdirAll(profiles, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profiles, "uk.json"), []byte("SECRET"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := jsonfile.Write(filepath.Join(dir, "default.json"), "uk"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "direct-domains.json"), []byte(`{"version":3,"rules":[{"domain_suffix":["myip.com"]},{"domain_suffix":["example.org"]}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := rootCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"show"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	want := "Profiles\n  uk (default)  " + filepath.Join(profiles, "uk.json") + "\nVPN bypass hostnames (including subdomains)\n  myip.com\n  example.org\n"
	if out.String() != want {
		t.Fatalf("unexpected output %q", out.String())
	}
}

func TestGroupedCommands(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	run := func(args ...string) string {
		t.Helper()
		cmd := rootCommand()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetArgs(args)
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	run("bypass", "add", "example.org")
	if got := run("bypass", "list"); got != "example.org\n" {
		t.Fatalf("bypass list: %q", got)
	}
	run("remove", "example.org")
	if got := run("bypass", "list"); got != "" {
		t.Fatalf("legacy remove left %q", got)
	}
	dir := filepath.Join(home, ".sing-box")
	if err := jsonfile.Write(filepath.Join(dir, "profiles", "test.json"), object{}); err != nil {
		t.Fatal(err)
	}
	if err := jsonfile.Write(filepath.Join(dir, "default.json"), "test"); err != nil {
		t.Fatal(err)
	}
	if got := run("profile", "list"); got != "test (default)\n" {
		t.Fatalf("profile list: %q", got)
	}
	if got := run("list"); got != "test\n" {
		t.Fatalf("legacy list: %q", got)
	}
}

func TestValidateSingboxBuild(t *testing.T) {
	const tags = "\nEnvironment: go1.26.10 darwin/arm64\nTags: with_gvisor,with_wireguard,with_utls\nCGO: enabled\n"
	for _, tc := range []struct {
		name    string
		output  string
		wantErr bool
	}{
		{"current", "sing-box version 1.14.4\n" + tags, false},
		{"minimum", "sing-box version 1.13.0\n" + tags, false},
		{"pre-release of minimum", "sing-box version 1.13.0-beta.2\n" + tags, false},
		{"newer major", "sing-box version 2.0.0\n" + tags, false},
		{"older minor", "sing-box version 1.12.9\n" + tags, true},
		{"older major", "sing-box version 0.99.0\n" + tags, true},
		{"without WireGuard", "sing-box version 1.14.4\n\nTags: with_gvisor,with_utls\n", true},
		{"tag as substring", "sing-box version 1.14.4\n\nTags: with_wireguard_legacy\n", true},
		{"no tags line", "sing-box version 1.14.4\n", false},
		{"unknown version", "sing-box version unknown\n" + tags, false},
		{"unrecognised output", "something else", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateSingboxBuild(tc.output); (err != nil) != tc.wantErr {
				t.Fatalf("got %v, want error %v", err, tc.wantErr)
			}
		})
	}
}
