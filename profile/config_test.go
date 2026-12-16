package profile

import (
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/NikiTesla/wgsplit/internal/jsonfile"
)

const samplePrivateKey = "aGVsbG93b3JsZGhlbGxvd29ybGRoZWxsb3dvcmxkMTI="

func fullProfile() *WireGuard {
	return &WireGuard{fields: map[string]string{
		addressField:    "10.8.0.2/32",
		privateKeyField: samplePrivateKey,
		publicKeyField:  samplePrivateKey,
		allowedIPsField: "0.0.0.0/0",
		endpointField:   "1.2.3.4:51820",
		dnsField:        "10.8.0.1",
	}}
}

func TestParseProfile(t *testing.T) {
	input := "\ufeff[interface]\n" +
		"privatekey = " + samplePrivateKey + "   # inline comment\n" +
		"Address = 10.8.0.2/32\n" +
		"Address = fd00::2/128\n" +
		"DNS = 10.8.0.1, 10.8.0.2,\n" +
		"MTU = 1420\n" +
		"\n" +
		"[Peer]\n" +
		"PublicKey = " + samplePrivateKey + "\n" +
		"AllowedIPs = 0.0.0.0/0\n" +
		"AllowedIPs = ::/0\n" +
		"Endpoint = 1.2.3.4:51820\n"
	wg, err := Parse(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{
		addressField:    "10.8.0.2/32,fd00::2/128",
		allowedIPsField: "0.0.0.0/0,::/0",
		dnsField:        "10.8.0.1, 10.8.0.2,",
		mtuField:        "1420",
		privateKeyField: samplePrivateKey,
		endpointField:   "1.2.3.4:51820",
	} {
		if wg.fields[key] != want {
			t.Errorf("%s = %q, want %q", key, wg.fields[key], want)
		}
	}
	// A trailing comma must not survive as an empty element.
	if got := wg.DNS(); len(got) != 2 || got[1] != "10.8.0.2" {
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
		_, err := Parse(strings.NewReader(tc.body))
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
	cfg, err := fullProfile().MacConfig("/tmp/bypass.json")
	if err != nil {
		t.Fatal(err)
	}
	route := cfg[routeField].(object)
	if route[finalField] != tunnelTag {
		t.Errorf("route.final = %v, want %q", route[finalField], tunnelTag)
	}
	rules := route[rulesField].([]object)
	last := rules[len(rules)-1]
	if last[outboundField] != directTag {
		t.Errorf("bypass rule outbound = %v, want %q", last[outboundField], directTag)
	}
	if got := last[ruleSetField].([]string); len(got) != 1 || got[0] != bypassTag {
		t.Errorf("bypass rule set = %v", got)
	}
	dns := cfg[dnsConfigField].(object)
	servers := dns[serversField].([]object)
	if servers[0][detourField] != tunnelTag {
		t.Errorf("primary resolver detour = %v, want %q", servers[0][detourField], tunnelTag)
	}
	if dns[finalField] != servers[0][tagField] || route[defaultResolverField] != servers[0][tagField] {
		t.Errorf("resolver tag mismatch: final=%v default=%v tag=%v", dns[finalField], route[defaultResolverField], servers[0][tagField])
	}
	// Bypassed names must resolve outside the tunnel too.
	dnsRules := dns[rulesField].([]object)
	if dnsRules[0][serverField] != localResolver {
		t.Errorf("bypass DNS rule server = %v, want %q", dnsRules[0][serverField], localResolver)
	}
}

func TestConfigIPv6Strategy(t *testing.T) {
	bypassDNS := object{ruleSetField: []string{bypassTag}, serverField: localResolver}
	noAAAA := object{queryTypeField: "AAAA", actionField: "predefined", rcodeField: "NOERROR"}
	partial := fullProfile()
	partial.fields[addressField] += ",fd00::2/128"
	partial.fields[allowedIPsField] += ",fd00::/64"

	for _, tc := range []struct {
		name     string
		wg       *WireGuard
		strategy any
		rules    []object
	}{
		{"IPv4 only", fullProfile(), "prefer_ipv4", []object{bypassDNS, noAAAA}},
		{"partial IPv6", partial, "prefer_ipv4", []object{bypassDNS, noAAAA}},
		{"dual stack", dualStackProfile(), nil, []object{bypassDNS}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mac, err := tc.wg.MacConfig("/tmp/bypass.json")
			if err != nil {
				t.Fatal(err)
			}
			ios, err := tc.wg.IOSConfig([]string{"example.org"})
			if err != nil {
				t.Fatal(err)
			}
			for name, cfg := range map[string]object{"mac": mac, "ios": ios} {
				dns := cfg[dnsConfigField].(object)
				if got := dns[strategyField]; got != tc.strategy {
					t.Errorf("%s strategy = %v, want %v", name, got, tc.strategy)
				}
				if got := dns[rulesField]; !reflect.DeepEqual(got, tc.rules) {
					t.Errorf("%s DNS rules = %v, want %v", name, got, tc.rules)
				}
			}
		})
	}
}

func TestIOSDNSWithoutBypass(t *testing.T) {
	for _, tc := range []struct {
		wg       *WireGuard
		strategy any
	}{
		{fullProfile(), "ipv4_only"},
		{dualStackProfile(), nil},
	} {
		cfg, err := tc.wg.IOSConfig(nil)
		if err != nil {
			t.Fatal(err)
		}
		dns := cfg[dnsConfigField].(object)
		if _, ok := dns[rulesField]; ok {
			t.Error("unexpected DNS rules without bypass")
		}
		if got := dns[strategyField]; got != tc.strategy {
			t.Errorf("strategy = %v, want %v", got, tc.strategy)
		}
	}
}

func TestConfigAddressNormalisation(t *testing.T) {
	bare := fullProfile()
	bare.fields[addressField] = "10.8.0.2"
	cfg, err := bare.MacConfig("/tmp/bypass.json")
	if err != nil {
		t.Fatal(err)
	}
	got := cfg[endpointsField].([]object)[0][configAddressField].([]string)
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
		wg := fullProfile()
		wg.fields[allowedIPsField] = tc.allowed
		_, err := wg.MacConfig("/tmp/bypass.json")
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
		{"hostname endpoint", endpointField, "vpn.example.com:51820"},
		{"endpoint without port", endpointField, "1.2.3.4"},
		{"zero port", endpointField, "1.2.3.4:0"},
		{"non-ip dns", dnsField, "dns.example.com"},
		{"bad address", addressField, "not-an-address"},
		{"bad mtu", mtuField, "banana"},
		{"bad keepalive", keepaliveField, "banana"},
	} {
		wg := fullProfile()
		wg.fields[tc.key] = tc.value
		if _, err := wg.MacConfig("/tmp/bypass.json"); err == nil {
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
	bypass := BypassFile(filepath.Join(dir, "direct-domains.json"))
	if err := bypass.Add("myip.com"); err != nil {
		t.Fatal(err)
	}
	for _, wg := range []*WireGuard{fullProfile(), dualStackProfile()} {
		mac, err := wg.MacConfig(bypass)
		if err != nil {
			t.Fatal(err)
		}
		ios, err := wg.IOSConfig([]string{"myip.com"})
		if err != nil {
			t.Fatal(err)
		}

		for name, cfg := range map[string]object{"mac": mac, "ios": ios} {
			path := filepath.Join(dir, name+".json")
			if err := jsonfile.Write(path, cfg); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command(binary, "check", "-c", path).CombinedOutput(); err != nil {
				t.Fatalf("sing-box check rejected %s: %v\n%s", name, err, out)
			}
		}
	}
}

func dualStackProfile() *WireGuard {
	wg := fullProfile()
	wg.fields[addressField] = "10.8.0.2/32,fd00::2/128"
	wg.fields[allowedIPsField] = "0.0.0.0/0,::/0"
	wg.fields[mtuField] = "1420"
	wg.fields[keepaliveField] = "25"
	wg.fields[presharedKeyField] = samplePrivateKey
	return wg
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
		wg := fullProfile()
		wg.fields[allowedIPsField] = tc.allowed
		_, err := wg.MacConfig("/tmp/bypass.json")
		if tc.full && err != nil {
			t.Errorf("AllowedIPs %q rejected: %v", tc.allowed, err)
		}
		if !tc.full && err == nil {
			t.Errorf("AllowedIPs %q accepted as a full tunnel", tc.allowed)
		}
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
		wg := fullProfile()
		wg.fields[addressField], wg.fields[allowedIPsField], wg.fields[dnsField] = tc.address, tc.allowed, tc.dns
		cfg, err := wg.MacConfig("/tmp/bypass.json")
		if tc.wantServer == "" {
			if err == nil || !strings.Contains(err.Error(), dnsField) {
				t.Errorf("%s: expected DNS error, got %v", tc.name, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := cfg[dnsConfigField].(object)[serversField].([]object)[0][serverField]; got != tc.wantServer {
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
		wg := fullProfile()
		if tc.mtu != "" {
			wg.fields[mtuField] = tc.mtu
		}
		cfg, err := wg.MacConfig("/tmp/bypass.json")
		if err != nil {
			t.Fatal(err)
		}
		if got := cfg[endpointsField].([]object)[0][endpointMTUField]; got != tc.want {
			t.Errorf("MTU %q: got %v, want %v", tc.mtu, got, tc.want)
		}
	}
}
