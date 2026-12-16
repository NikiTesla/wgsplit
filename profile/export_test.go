package profile_test

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/NikiTesla/wgsplit/profile"
)

const sampleKey = "aGVsbG93b3JsZGhlbGxvd29ybGRoZWxsb3dvcmxkMTI="
const phoneConf = "[Interface]\nPrivateKey = " + sampleKey + "\nAddress = 10.8.0.2/32\nDNS = 10.8.0.1\n" +
	"[Peer]\nPublicKey = " + sampleKey + "\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.1:51820\n"

func TestIOSConfigUsesBypassSnapshot(t *testing.T) {
	wg, err := profile.Parse(strings.NewReader(phoneConf))
	if err != nil {
		t.Fatal(err)
	}

	list := profile.BypassFile(filepath.Join(t.TempDir(), "direct-domains.json"))
	if domains, err := list.Domains(); err != nil || len(domains) != 0 {
		t.Fatalf("new list: %v, %v", domains, err)
	}
	if err := list.Add("Example.org."); err != nil {
		t.Fatal(err)
	}
	if err := list.Add("*.ch"); err != nil {
		t.Fatal(err)
	}
	domains, err := list.Domains()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := wg.IOSConfig(domains)
	if err != nil {
		t.Fatal(err)
	}

	domains[0] = "changed.example"
	if err := list.Remove("example.org"); err != nil {
		t.Fatal(err)
	}
	if got, err := list.Domains(); err != nil || !slices.Equal(got, []string{"ch"}) {
		t.Fatalf("after removal: %v, %v", got, err)
	}

	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var exported struct {
		Endpoints []struct{ MTU int }
		Route     struct {
			RuleSet []struct {
				Rules []struct {
					Domains []string `json:"domain_suffix"`
				}
			} `json:"rule_set"`
		}
	}
	if err := json.Unmarshal(data, &exported); err != nil {
		t.Fatal(err)
	}
	if len(exported.Endpoints) != 1 || exported.Endpoints[0].MTU != 1280 {
		t.Fatal("expected iOS default MTU")
	}
	sets := exported.Route.RuleSet
	if len(sets) != 1 || len(sets[0].Rules) != 1 || !slices.Equal(sets[0].Rules[0].Domains, []string{"example.org", "ch"}) {
		t.Fatalf("unexpected bypass rules: %+v", sets)
	}

	mac, err := wg.MacConfig(list)
	if err != nil {
		t.Fatal(err)
	}
	if _, set := mac["endpoints"].([]map[string]any)[0]["mtu"]; set {
		t.Fatal("iOS export changed the Mac MTU")
	}
}
