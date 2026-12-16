//go:build darwin

package main

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const (
	privateKeyField   = "PrivateKey"
	publicKeyField    = "PublicKey"
	presharedKeyField = "PresharedKey"
	tunnelTag         = "wg"
	bypassTag         = "bypass"
	localResolver     = "local-dns"
	ruleSetField      = "rule_set"
	actionField       = "action"
	serverField       = "server"
)

const samplePrivateKey = "aGVsbG93b3JsZGhlbGxvd29ybGRoZWxsb3dvcmxkMTI="

func writeConf(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "uk.conf")
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

const phoneConf = "[Interface]\nPrivateKey = " + samplePrivateKey + "\nAddress = 10.8.0.2/32\nDNS = 10.8.0.1\n" +
	"[Peer]\nPublicKey = " + samplePrivateKey + "\nAllowedIPs = 0.0.0.0/0\nEndpoint = 1.2.3.4:51820\n"

func TestExportIOSRejectsInvalidProfile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, tc := range []struct{ name, from, to, want string }{
		{"short private key", "PrivateKey = " + samplePrivateKey, "PrivateKey = AQ==", privateKeyField},
		{"short public key", "PublicKey = " + samplePrivateKey, "PublicKey = AQ==", publicKeyField},
		{"short preshared key", "[Peer]", "[Peer]\nPresharedKey = AQ==", presharedKeyField},
		{"bad base64", "PrivateKey = " + samplePrivateKey, "PrivateKey = invalid!", privateKeyField},
		{"bad MTU", "[Peer]", "MTU = invalid\n[Peer]", "invalid MTU"},
		{"no IPv4 address", "10.8.0.2/32", "fd00::2/128", "IPv4"},
		{"unreachable primary DNS", "10.8.0.1", "fd00::1, 10.8.0.1", "DNS"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := writeConf(t, strings.Replace(phoneConf, tc.from, tc.to, 1))
			path := filepath.Join(home, tc.name+".json")
			cmd := rootCommand()
			cmd.SetArgs([]string{"profile", "export-ios", input, path})
			err := cmd.Execute()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("expected error mentioning %s, got %v", tc.want, err)
			} else if strings.Contains(err.Error(), "AQ==") || strings.Contains(err.Error(), "invalid!") || strings.Contains(err.Error(), samplePrivateKey) {
				t.Error("error contains a key")
			}
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("expected no export, got %v", err)
			}
		})
	}
}

func TestExportIOSMTU(t *testing.T) {
	if _, err := exec.LookPath("sing-box"); err != nil {
		t.Skip("sing-box unavailable")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, tc := range []struct {
		name, mtuLine string
		wantMTU       int
	}{
		{"omitted", "", 1280},
		{"zero", "MTU = 0\n", 1280},
		{"padded zero", "MTU = 000\n", 1280},
		{"explicit", "MTU = 1420\n", 1420},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := writeConf(t, strings.Replace(phoneConf, "[Peer]", tc.mtuLine+"[Peer]", 1))
			path := filepath.Join(home, tc.name+".json")
			cmd := rootCommand()
			cmd.SetArgs([]string{"profile", "export-ios", input, path})
			if err := cmd.Execute(); err != nil {
				t.Fatal(err)
			}

			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var cfg struct{ Endpoints []struct{ MTU int } }
			if err := json.Unmarshal(data, &cfg); err != nil {
				t.Fatal(err)
			}
			if len(cfg.Endpoints) != 1 || cfg.Endpoints[0].MTU != tc.wantMTU {
				t.Errorf("endpoints = %+v, want one with MTU %d", cfg.Endpoints, tc.wantMTU)
			}
		})
	}
}

func TestExportIOS(t *testing.T) {
	if _, err := exec.LookPath("sing-box"); err != nil {
		t.Skip("sing-box unavailable")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	input := writeConf(t, phoneConf)
	run := func(args ...string) error {
		cmd := rootCommand()
		cmd.SetArgs(args)
		return cmd.Execute()
	}
	for _, name := range []string{"empty", "bypass"} {
		if name == "bypass" {
			if err := run("bypass", "add", "example.org"); err != nil {
				t.Fatal(err)
			}
		}
		path := filepath.Join(home, name+".json")
		if err := run("profile", "export-ios", input, path); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatal("expected private export", err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), home) {
			t.Fatal("export contains a local path")
		}

		var cfg struct {
			Route struct {
				Final                 string
				DefaultDomainResolver string   `json:"default_domain_resolver"`
				RuleSet               []object `json:"rule_set"`
				Rules                 []object
			}
			DNS struct {
				Final, Strategy string
				Servers, Rules  []object
			}
		}
		if err := json.Unmarshal(data, &cfg); err != nil {
			t.Fatal(err)
		}
		const primary = "vpn-dns-0"
		if cfg.Route.Final != tunnelTag || cfg.Route.DefaultDomainResolver != primary || cfg.DNS.Final != primary {
			t.Fatalf("unexpected defaults: %+v", cfg)
		}
		wantStrategy := "ipv4_only"
		if name == "bypass" {
			wantStrategy = "prefer_ipv4"
		}
		if cfg.DNS.Strategy != wantStrategy {
			t.Fatalf("unexpected tunnel DNS strategy: %q", cfg.DNS.Strategy)
		}
		wantServers := []object{
			{"type": "udp", "tag": primary, serverField: "10.8.0.1", "detour": tunnelTag},
			{"type": "local", "tag": localResolver},
		}
		if !reflect.DeepEqual(cfg.DNS.Servers, wantServers) {
			t.Fatalf("unexpected DNS servers: %+v", cfg.DNS.Servers)
		}

		wantRoutes := []object{{actionField: "sniff"}, {"protocol": "dns", actionField: "hijack-dns"}}
		var wantSets, wantDNSRules []object
		if name == "bypass" {
			wantSets = []object{{
				"type": "inline", "tag": bypassTag,
				"rules": []any{object{"domain_suffix": []any{"example.org"}}},
			}}
			wantRoutes = append(wantRoutes, object{ruleSetField: []any{bypassTag}, outboundField: directTag})
			wantDNSRules = []object{
				{ruleSetField: []any{bypassTag}, serverField: localResolver},
				{"query_type": "AAAA", actionField: "predefined", "rcode": "NOERROR"},
			}
		}
		if !reflect.DeepEqual(cfg.Route.RuleSet, wantSets) ||
			!reflect.DeepEqual(cfg.Route.Rules, wantRoutes) ||
			!reflect.DeepEqual(cfg.DNS.Rules, wantDNSRules) {
			t.Fatalf("unexpected %s routing: %+v", name, cfg)
		}

		if err := run("profile", "export-ios", input, path); err == nil {
			t.Fatal("overwrote export")
		}
	}
}
