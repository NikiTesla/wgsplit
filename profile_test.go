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

const samplePrivateKey = "aGVsbG93b3JsZGhlbGxvd29ybGRoZWxsb3dvcmxkMTI="

func writeConf(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "uk.conf")
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func fullProfile() map[string]string {
	return map[string]string{
		"Address":       "10.8.0.2/32",
		privateKeyField: samplePrivateKey,
		publicKeyField:  samplePrivateKey,
		"AllowedIPs":    "0.0.0.0/0",
		"Endpoint":      "1.2.3.4:51820",
		"DNS":           "10.8.0.1",
	}
}

func TestParseProfile(t *testing.T) {
	path := writeConf(t, "\ufeff[interface]\n"+
		"privatekey = "+samplePrivateKey+"   # inline comment\n"+
		"Address = 10.8.0.2/32\n"+
		"Address = fd00::2/128\n"+
		"DNS = 10.8.0.1, 10.8.0.2,\n"+
		"MTU = 1420\n"+
		"\n"+
		"[Peer]\n"+
		"PublicKey = "+samplePrivateKey+"\n"+
		"AllowedIPs = 0.0.0.0/0\n"+
		"AllowedIPs = ::/0\n"+
		"Endpoint = 1.2.3.4:51820\n")
	fields, err := parse(path)
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{
		"Address":       "10.8.0.2/32,fd00::2/128",
		"AllowedIPs":    "0.0.0.0/0,::/0",
		"DNS":           "10.8.0.1, 10.8.0.2,",
		mtuField:        "1420",
		privateKeyField: samplePrivateKey,
		"Endpoint":      "1.2.3.4:51820",
	} {
		if fields[key] != want {
			t.Errorf("%s = %q, want %q", key, fields[key], want)
		}
	}
	// A trailing comma must not survive as an empty element.
	if got := items(fields["DNS"]); len(got) != 2 || got[1] != "10.8.0.2" {
		t.Errorf("DNS items = %q", got)
	}
}

func TestParseRejections(t *testing.T) {
	base := "[Interface]\nPrivateKey = " + samplePrivateKey + "\nAddress = 10.8.0.2/32\nDNS = 10.8.0.1\n"
	peer := "[Peer]\nPublicKey = " + samplePrivateKey + "\nAllowedIPs = 0.0.0.0/0\nEndpoint = 1.2.3.4:51820\n"
	for _, tc := range []struct{ name, body, wantSubstring string }{
		{"repeated section", base + peer + "[Interface]\n", "repeated [Interface]"},
		{"key outside section", "PrivateKey = x\n", "comes before any"},
		{"unknown key", "[Interface]\nTable = off\n", `unsupported key "Table"`},
		{"wrong section", "[Interface]\nPublicKey = x\n", "belongs in [Peer]"},
		{"empty value", "[Interface]\nPrivateKey =\n", "has no value"},
		{"no equals", "[Interface]\ngarbage\n", "malformed line"},
		{"unknown section", "[Fish]\n", "unsupported section"},
		{"duplicate scalar", "[Interface]\nMTU = 1\nMTU = 2\n", "duplicate MTU"},
		{"missing dns", "[Interface]\nPrivateKey = k\nAddress = 10.8.0.2/32\n" + peer, "missing DNS"},
	} {
		_, err := parse(writeConf(t, tc.body))
		if err == nil {
			t.Errorf("%s: accepted", tc.name)
			continue
		}
		if !strings.Contains(err.Error(), tc.wantSubstring) {
			t.Errorf("%s: error %q does not mention %q", tc.name, err, tc.wantSubstring)
		}
	}
}

// These are the fields that decide where traffic goes. A change here silently
// alters which packets leave the tunnel, and sing-box check cannot catch it.
func TestConfigRoutingInvariants(t *testing.T) {
	cfg, err := config(fullProfile(), "/tmp/bypass.json")
	if err != nil {
		t.Fatal(err)
	}
	route := cfg["route"].(object)
	if route["final"] != tunnelTag {
		t.Errorf("route.final = %v, want %q", route["final"], tunnelTag)
	}
	rules := route["rules"].([]object)
	last := rules[len(rules)-1]
	if last[outboundField] != directTag {
		t.Errorf("bypass rule outbound = %v, want %q", last[outboundField], directTag)
	}
	if got := last[ruleSetField].([]string); len(got) != 1 || got[0] != bypassTag {
		t.Errorf("bypass rule set = %v", got)
	}
	dns := cfg["dns"].(object)
	servers := dns["servers"].([]object)
	if servers[0]["detour"] != tunnelTag {
		t.Errorf("primary resolver detour = %v, want %q", servers[0]["detour"], tunnelTag)
	}
	if dns["final"] != servers[0]["tag"] || route["default_domain_resolver"] != servers[0]["tag"] {
		t.Errorf("resolver tag mismatch: final=%v default=%v tag=%v", dns["final"], route["default_domain_resolver"], servers[0]["tag"])
	}
	// Bypassed names must resolve outside the tunnel too.
	dnsRules := dns["rules"].([]object)
	if dnsRules[0]["server"] != localResolver {
		t.Errorf("bypass DNS rule server = %v, want %q", dnsRules[0]["server"], localResolver)
	}
}

func TestConfigIPv6Strategy(t *testing.T) {
	cfg, err := config(fullProfile(), "/tmp/bypass.json")
	if err != nil {
		t.Fatal(err)
	}
	dns := cfg["dns"].(object)
	if got := dns[strategyField]; got != "ipv4_only" {
		t.Errorf("IPv4-only profile strategy = %v, want ipv4_only", got)
	}
	if got := dns["rules"].([]object)[0][strategyField]; got != "prefer_ipv4" {
		t.Errorf("bypass strategy = %v, want prefer_ipv4", got)
	}

	dual := fullProfile()
	dual["Address"] = "10.8.0.2/32,fd00::2/128"
	dual["AllowedIPs"] = "0.0.0.0/0,::/0"
	cfg, err = config(dual, "/tmp/bypass.json")
	if err != nil {
		t.Fatal(err)
	}
	dns = cfg["dns"].(object)
	if _, set := dns[strategyField]; set {
		t.Error("dual-stack profile should not restrict DNS to IPv4")
	}
	if _, set := dns["rules"].([]object)[0][strategyField]; set {
		t.Error("dual-stack bypass should keep the default address preference")
	}
}

func TestConfigAddressNormalisation(t *testing.T) {
	bare := fullProfile()
	bare["Address"] = "10.8.0.2"
	cfg, err := config(bare, "/tmp/bypass.json")
	if err != nil {
		t.Fatal(err)
	}
	got := cfg["endpoints"].([]object)[0]["address"].([]string)
	if len(got) != 1 || got[0] != "10.8.0.2/32" {
		t.Errorf("address = %v, want [10.8.0.2/32]", got)
	}
}

func TestConfigFullTunnelDetection(t *testing.T) {
	for _, tc := range []struct {
		allowed string
		accept  bool
	}{
		{"0.0.0.0/0", true},
		{"0.0.0.0/1,128.0.0.0/1", true},
		{"0.0.0.0/0,::/0", true},
		{"::/0", false},
		{"10.0.0.0/8", false},
		{"0.0.0.0/1", false},
		{"not-a-prefix", false},
	} {
		f := fullProfile()
		f["AllowedIPs"] = tc.allowed
		_, err := config(f, "/tmp/bypass.json")
		if tc.accept && err != nil {
			t.Errorf("AllowedIPs %q rejected: %v", tc.allowed, err)
		}
		if !tc.accept && err == nil {
			t.Errorf("AllowedIPs %q accepted", tc.allowed)
		}
	}
}

func TestConfigRejections(t *testing.T) {
	for _, tc := range []struct{ name, key, value string }{
		{"hostname endpoint", "Endpoint", "vpn.example.com:51820"},
		{"endpoint without port", "Endpoint", "1.2.3.4"},
		{"zero port", "Endpoint", "1.2.3.4:0"},
		{"non-ip dns", "DNS", "dns.example.com"},
		{"bad address", "Address", "not-an-address"},
		{"bad mtu", mtuField, "banana"},
		{"bad keepalive", "PersistentKeepalive", "banana"},
	} {
		f := fullProfile()
		f[tc.key] = tc.value
		if _, err := config(f, "/tmp/bypass.json"); err == nil {
			t.Errorf("%s: accepted %s = %q", tc.name, tc.key, tc.value)
		}
	}
}

// The generated document must satisfy the real sing-box schema, not just ours.
func TestGeneratedConfigPassesSingBoxCheck(t *testing.T) {
	binary, err := exec.LookPath("sing-box")
	if err != nil {
		t.Skip("sing-box not installed")
	}
	dir := t.TempDir()
	bypass := filepath.Join(dir, "direct-domains.json")
	if err := writeJSON(bypass, bypassList{listVersion, []rule{{[]string{"myip.com"}}}}); err != nil {
		t.Fatal(err)
	}
	for _, profile := range []map[string]string{fullProfile(), dualStackProfile()} {
		cfg, err := config(profile, bypass)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "profile.json")
		if err := writeJSON(path, cfg); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(binary, "check", "-c", path).CombinedOutput()
		if err != nil {
			pretty, _ := json.MarshalIndent(cfg, "", "  ")
			t.Fatalf("sing-box check rejected the generated config: %v\n%s\n%s", err, out, pretty)
		}
	}
}

func dualStackProfile() map[string]string {
	f := fullProfile()
	f["Address"] = "10.8.0.2/32,fd00::2/128"
	f["AllowedIPs"] = "0.0.0.0/0,::/0"
	f[mtuField] = "1420"
	f["PersistentKeepalive"] = "25"
	f[presharedKeyField] = samplePrivateKey
	return f
}

// Regression: a /1 covers the half its first bit selects, not the half implied
// by the address it is written with, so 0.0.0.0/1 + 10.0.0.0/1 is two copies of
// the lower half and must not pass as a full tunnel.
func TestCoversDefaultIgnoresUnmaskedAddress(t *testing.T) {
	for _, tc := range []struct {
		allowed string
		full    bool
	}{
		{"0.0.0.0/1,128.0.0.0/1", true},
		{"0.0.0.0/1,255.0.0.0/1", true},
		{"0.0.0.0/1,10.0.0.0/1", false},
		{"0.0.0.0/1,1.2.3.4/1", false},
		{"10.0.0.0/1,20.0.0.0/1", false},
	} {
		f := fullProfile()
		f["AllowedIPs"] = tc.allowed
		_, err := config(f, "/tmp/bypass.json")
		if tc.full && err != nil {
			t.Errorf("AllowedIPs %q rejected: %v", tc.allowed, err)
		}
		if !tc.full && err == nil {
			t.Errorf("AllowedIPs %q accepted as a full tunnel", tc.allowed)
		}
	}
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

func TestConfigPrimaryDNS(t *testing.T) {
	for _, tc := range []struct {
		name, address, allowed, dns, wantServer string
	}{
		{"no IPv6 address", "10.8.0.2", "0.0.0.0/0,::/0", "fd00::1", ""},
		{"no matching IPv6 route", "10.8.0.2,fd00::2", "0.0.0.0/0,fd01::/64", "fd00::1", ""},
		{"specific IPv6 route", "10.8.0.2,fd00::2", "0.0.0.0/0,fd00::1/128", "fd00::1", "fd00::1"},
		{"dual stack", "10.8.0.2,fd00::2", "0.0.0.0/0,::/0", "fd00::1", "fd00::1"},
		{"unused secondary", "10.8.0.2", "0.0.0.0/0", "10.8.0.1,fd00::1", "10.8.0.1"},
		{"mapped IPv4", "10.8.0.2", "0.0.0.0/0", "::ffff:10.8.0.1", "10.8.0.1"},
	} {
		f := fullProfile()
		f["Address"], f["AllowedIPs"], f["DNS"] = tc.address, tc.allowed, tc.dns
		cfg, err := config(f, "/tmp/bypass.json")
		if tc.wantServer == "" {
			if err == nil || !strings.Contains(err.Error(), "DNS") {
				t.Errorf("%s: expected DNS error, got %v", tc.name, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := cfg["dns"].(object)["servers"].([]object)[0]["server"]; got != tc.wantServer {
			t.Errorf("%s: got %v, want %s", tc.name, got, tc.wantServer)
		}
	}
}

func TestMacProfileMTU(t *testing.T) {
	for _, tc := range []struct {
		mtu  string
		want any
	}{
		{"", nil},
		{"0", uint64(0)},
		{"1420", uint64(1420)},
	} {
		fields := fullProfile()
		if tc.mtu != "" {
			fields[mtuField] = tc.mtu
		}
		cfg, err := config(fields, "/tmp/bypass.json")
		if err != nil {
			t.Fatal(err)
		}
		if got := cfg["endpoints"].([]object)[0][endpointMTUField]; got != tc.want {
			t.Errorf("MTU %q: got %v, want %v", tc.mtu, got, tc.want)
		}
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
		if cfg.DNS.Strategy != "ipv4_only" {
			t.Fatalf("unexpected tunnel DNS strategy: %q", cfg.DNS.Strategy)
		}
		wantServers := []object{
			{"type": "udp", "tag": primary, "server": "10.8.0.1", "detour": tunnelTag},
			{"type": "local", "tag": localResolver},
		}
		if !reflect.DeepEqual(cfg.DNS.Servers, wantServers) {
			t.Fatalf("unexpected DNS servers: %+v", cfg.DNS.Servers)
		}

		wantRoutes := []object{{"action": "sniff"}, {"protocol": "dns", "action": "hijack-dns"}}
		var wantSets, wantDNSRules []object
		if name == "bypass" {
			wantSets = []object{{
				"type": "inline", "tag": bypassTag,
				"rules": []any{object{"domain_suffix": []any{"example.org"}}},
			}}
			wantRoutes = append(wantRoutes, object{ruleSetField: []any{bypassTag}, outboundField: directTag})
			wantDNSRules = []object{{ruleSetField: []any{bypassTag}, "server": localResolver, strategyField: "prefer_ipv4"}}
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
