// Package profile converts WireGuard configurations to sing-box profiles.
package profile

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"
)

// WireGuard holds the parsed fields of a single-peer WireGuard configuration.
type WireGuard struct {
	fields map[string]string
}

const (
	addressField      = "Address"
	dnsField          = "DNS"
	allowedIPsField   = "AllowedIPs"
	endpointField     = "Endpoint"
	keepaliveField    = "PersistentKeepalive"
	privateKeyField   = "PrivateKey"
	publicKeyField    = "PublicKey"
	presharedKeyField = "PresharedKey"
	mtuField          = "MTU"
)

// Keys wg-quick writes that wgsplit understands, and the section each belongs
// to. wireguard-tools matches sections and keys case-insensitively, so the
// lookup is keyed on the lower-cased spelling.
var profileKeys = map[string]struct{ canonical, section string }{
	"privatekey":          {privateKeyField, "Interface"},
	"address":             {addressField, "Interface"},
	"dns":                 {dnsField, "Interface"},
	"mtu":                 {mtuField, "Interface"},
	"publickey":           {publicKeyField, "Peer"},
	"presharedkey":        {presharedKeyField, "Peer"},
	"endpoint":            {endpointField, "Peer"},
	"allowedips":          {allowedIPsField, "Peer"},
	"persistentkeepalive": {keepaliveField, "Peer"},
}

var repeatable = map[string]bool{addressField: true, dnsField: true, allowedIPsField: true}

// Parse reads a wg-quick configuration. Building a profile validates the field values.
func Parse(r io.Reader) (*WireGuard, error) {
	fields := map[string]string{}
	seen := map[string]bool{}
	section := ""
	s := bufio.NewScanner(r)
	for n := 1; s.Scan(); n++ {
		line := s.Text()
		if n == 1 {
			line = strings.TrimPrefix(line, "\ufeff")
		}
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			name := strings.TrimSpace(line[1 : len(line)-1])
			switch {
			case strings.EqualFold(name, "Interface"):
				section = "Interface"
			case strings.EqualFold(name, "Peer"):
				section = "Peer"
			default:
				return nil, fmt.Errorf("unsupported section %q at line %d (expected [Interface] or [Peer])", name, n)
			}
			if seen[section] {
				return nil, fmt.Errorf("repeated [%s] section at line %d (one peer supported)", section, n)
			}
			seen[section] = true
			continue
		}

		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("malformed line %d (expected Key = Value)", n)
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if section == "" {
			return nil, fmt.Errorf("%q at line %d comes before any [Interface] or [Peer] section", k, n)
		}

		key, known := profileKeys[strings.ToLower(k)]
		if !known {
			return nil, fmt.Errorf("unsupported key %q at line %d", k, n)
		}
		if key.section != section {
			return nil, fmt.Errorf("%s belongs in [%s] but appears in [%s] at line %d", key.canonical, key.section, section, n)
		}
		if v == "" {
			return nil, fmt.Errorf("%s at line %d has no value", key.canonical, n)
		}
		if _, dup := fields[key.canonical]; dup {
			if !repeatable[key.canonical] {
				return nil, fmt.Errorf("duplicate %s at line %d", key.canonical, n)
			}
			v = fields[key.canonical] + "," + v
		}
		fields[key.canonical] = v
	}
	if err := s.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return nil, fmt.Errorf("a line exceeds %d bytes", bufio.MaxScanTokenSize)
		}
		return nil, err
	}

	for _, k := range []string{addressField, privateKeyField, publicKeyField, allowedIPsField, endpointField, dnsField} {
		if fields[k] == "" {
			return nil, fmt.Errorf("missing %s in [%s]", k, profileKeys[strings.ToLower(k)].section)
		}
	}
	return &WireGuard{fields: fields}, nil
}

func items(value string) []string {
	var parts []string
	for _, part := range strings.Split(value, ",") {
		if part = strings.TrimSpace(part); part != "" {
			parts = append(parts, part)
		}
	}
	return parts
}

// DNS returns the configured DNS servers in input order.
func (wg *WireGuard) DNS() []string {
	return items(wg.fields[dnsField])
}
