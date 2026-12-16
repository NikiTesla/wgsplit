package profile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/NikiTesla/wgsplit/internal/jsonfile"
)

// BypassFile is the path to a shared sing-box domain rule set.
// Callers must serialize edits to the same file.
type BypassFile string

const listVersion = 3

type rule struct {
	Domains []string `json:"domain_suffix"`
}
type bypassList struct {
	Version int    `json:"version"`
	Rules   []rule `json:"rules"`
}

// Ensure creates an empty rule set if a local profile needs a file to reference.
func (path BypassFile) Ensure() error {
	_, err := os.Stat(string(path))
	if errors.Is(err, os.ErrNotExist) {
		return jsonfile.Write(string(path), bypassList{listVersion, []rule{}})
	}
	return err
}

// Domains returns the current domain suffixes. A missing file means no bypass.
func (path BypassFile) Domains() ([]string, error) {
	list, err := openList(string(path))
	if err != nil || len(list.Rules) == 0 {
		return nil, err
	}
	return list.Rules[0].Domains, nil
}

func readList(path string) (bypassList, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return bypassList{}, err
	}
	var l bypassList
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&l); err != nil {
		return bypassList{}, fmt.Errorf("%s: %w", path, err)
	}
	if len(bytes.TrimSpace(data[decoder.InputOffset():])) != 0 {
		return bypassList{}, fmt.Errorf("%s: unexpected data after bypass list", path)
	}
	if l.Version < 1 || l.Version > listVersion {
		return bypassList{}, fmt.Errorf("%s: unsupported bypass list version %d (expected 1 to %d)", path, l.Version, listVersion)
	}
	// Several domain_suffix rules carry exactly the same meaning as one, and
	// DisallowUnknownFields guarantees no other rule field survived decoding.
	// Collapsing them keeps add and remove working on the same shape.
	var domains []string
	for _, r := range l.Rules {
		domains = append(domains, r.Domains...)
	}
	l.Version = listVersion
	l.Rules = []rule{}
	if len(domains) > 0 {
		l.Rules = []rule{{domains}}
	}
	return l, nil
}

// The list may not exist before the first add or import.
func openList(path string) (bypassList, error) {
	l, err := readList(path)
	if errors.Is(err, os.ErrNotExist) {
		return bypassList{Version: listVersion, Rules: []rule{}}, nil
	}
	return l, err
}

// Every entry is a domain_suffix, so "*.ch" names the same entry as "ch".
func sameHost(a, b string) bool {
	suffix := func(name string) string { return strings.TrimPrefix(normalizeHost(name), "*.") }
	return suffix(a) == suffix(b)
}

var hostLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func normalizeHost(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

func hostname(name string) (string, error) {
	name, isWildcard := strings.CutPrefix(normalizeHost(name), "*.")
	if len(name) > 253 || net.ParseIP(name) != nil {
		return "", errors.New("expected a hostname")
	}
	labels := strings.Split(name, ".")
	if len(labels) < 2 && !isWildcard {
		return "", errors.New("expected a hostname with a domain part, e.g. myip.com; write *.ch to bypass a whole top-level domain")
	}
	for _, label := range labels {
		if !hostLabel.MatchString(label) {
			return "", errors.New("expected a hostname, e.g. myip.com")
		}
	}
	return name, nil
}

// Add bypasses a hostname and its subdomains. Use "*.ch" for a whole TLD.
func (path BypassFile) Add(name string) error {
	name, err := hostname(name)
	if err != nil {
		return err
	}
	l, err := openList(string(path))
	if err != nil {
		return err
	}
	if len(l.Rules) == 0 {
		l.Rules = []rule{{}}
	}
	if slices.ContainsFunc(l.Rules[0].Domains, func(d string) bool { return sameHost(d, name) }) {
		return nil
	}
	l.Rules[0].Domains = append(l.Rules[0].Domains, name)
	return jsonfile.Write(string(path), l)
}

// Remove normalises but does not validate: an entry an older version accepted,
// or one added by hand, must still be removable through the CLI.
func (path BypassFile) Remove(name string) error {
	name = normalizeHost(name)
	l, err := openList(string(path))
	if err != nil {
		return err
	}
	if len(l.Rules) == 0 {
		return fmt.Errorf("%s has no explicit bypass entry", name)
	}
	before := len(l.Rules[0].Domains)
	domains := slices.DeleteFunc(l.Rules[0].Domains, func(d string) bool { return sameHost(d, name) })
	if len(domains) == before {
		return fmt.Errorf("%s has no explicit bypass entry", name)
	}
	l.Rules = []rule{}
	if len(domains) > 0 {
		l.Rules = []rule{{domains}}
	}
	return jsonfile.Write(string(path), l)
}
