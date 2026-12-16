package profile

import (
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

type object = map[string]any

const (
	tunnelTag     = "wg"
	directTag     = "direct"
	bypassTag     = "bypass"
	localResolver = "local-dns"
)

const (
	tagField             = "tag"
	typeField            = "type"
	rulesField           = "rules"
	finalField           = "final"
	serverField          = "server"
	dnsConfigField       = "dns"
	configAddressField   = "address"
	serversField         = "servers"
	endpointsField       = "endpoints"
	detourField          = "detour"
	defaultResolverField = "default_domain_resolver"
	routeField           = "route"
	actionField          = "action"
	endpointMTUField     = "mtu"
	outboundField        = "outbound"
	ruleSetField         = "rule_set"
	strategyField        = "strategy"
	queryTypeField       = "query_type"
	rcodeField           = "rcode"
)

// wg-quick accepts a bare Address; sing-box requires a prefix on every entry.
func interfaceAddresses(value string) (prefixes []string, hasIPv6 bool, err error) {
	var hasIPv4 bool
	for _, entry := range items(value) {
		p, perr := netip.ParsePrefix(entry)
		if perr != nil {
			addr, aerr := netip.ParseAddr(entry)
			if aerr != nil {
				return nil, false, fmt.Errorf("invalid Address %q", entry)
			}
			p = netip.PrefixFrom(addr, addr.BitLen())
		}
		if p.Addr().Is4() {
			hasIPv4 = true
		} else if !p.Addr().Is4In6() {
			hasIPv6 = true
		}
		prefixes = append(prefixes, p.String())
	}
	if len(prefixes) == 0 {
		return nil, false, errors.New("missing Address")
	}
	if !hasIPv4 {
		return nil, false, errors.New("default VPN routing requires an IPv4 Address")
	}
	return prefixes, hasIPv6, nil
}

func peerRoutes(value string) (routes []string, v4, v6 []netip.Prefix, err error) {
	for _, entry := range items(value) {
		p, perr := netip.ParsePrefix(entry)
		if perr != nil {
			return nil, nil, nil, fmt.Errorf("invalid AllowedIPs %q", entry)
		}
		routes = append(routes, p.String())
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	if len(routes) == 0 {
		return nil, nil, nil, errors.New("missing AllowedIPs")
	}
	return routes, v4, v6, nil
}

// A default route is written either as /0 or as the two halves sing-tun itself
// installs (0.0.0.0/1 plus 128.0.0.0/1), which several providers ship.
func coversDefault(prefixes []netip.Prefix) bool {
	lower, upper := false, false
	for _, p := range prefixes {
		switch {
		case p.Bits() == 0:
			return true
		case p.Bits() != 1:
		// Masked, because the half a /1 covers is decided by its first bit and
		// not by the address it happens to be written with: 10.0.0.0/1 is the
		// lower half, the same as 0.0.0.0/1.
		case p.Masked().Addr().IsUnspecified():
			lower = true
		default:
			upper = true
		}
	}
	return lower && upper
}

// MacConfig references a local bypass file so later edits apply to new connections.
func (wg *WireGuard) MacConfig(bypass BypassFile) (map[string]any, error) {
	return buildConfig(wg.fields, object{typeField: "local", tagField: bypassTag, "format": "source", "path": string(bypass)})
}

// IOSConfig embeds the suffixes from BypassFile.Domains in a standalone profile.
// The result contains the private key. The caller must run sing-box check separately.
func (wg *WireGuard) IOSConfig(domains []string) (map[string]any, error) {
	fields := wg.fields
	// Match WireGuard for iOS without changing the MTU of a later Mac export.
	if fields != nil && strings.TrimLeft(fields[mtuField], "0") == "" {
		fields = maps.Clone(fields)
		fields[mtuField] = "1280"
	}

	var bypass object
	if len(domains) > 0 {
		bypass = object{typeField: "inline", tagField: bypassTag, rulesField: []rule{{Domains: slices.Clone(domains)}}}
	}
	return buildConfig(fields, bypass)
}

func buildConfig(fields map[string]string, bypass object) (object, error) {
	for _, field := range []string{privateKeyField, publicKeyField, presharedKeyField} {
		if field == presharedKeyField && fields[field] == "" {
			continue
		}
		key, err := base64.StdEncoding.DecodeString(fields[field])
		if err != nil || len(key) != 32 {
			return nil, fmt.Errorf("%s must be a base64-encoded 32-byte WireGuard key", field)
		}
	}

	host, portText, err := net.SplitHostPort(fields[endpointField])
	if err != nil {
		return nil, errors.New("invalid Endpoint (expected IP:port)")
	}
	if _, err := netip.ParseAddr(host); err != nil {
		return nil, errors.New("endpoint must use an IP address to bootstrap tunnel DNS")
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return nil, errors.New("invalid endpoint port")
	}

	addresses, hasIPv6Address, err := interfaceAddresses(fields[addressField])
	if err != nil {
		return nil, err
	}
	routes, v4Routes, v6Routes, err := peerRoutes(fields[allowedIPsField])
	if err != nil {
		return nil, err
	}
	if !coversDefault(v4Routes) {
		return nil, errors.New("default VPN routing requires an IPv4 full-tunnel peer (AllowedIPs must cover 0.0.0.0/0)")
	}
	tunnelsIPv6 := coversDefault(v6Routes) && hasIPv6Address

	peer := object{
		configAddressField: host,
		"port":             port,
		"public_key":       fields[publicKeyField],
		"allowed_ips":      routes,
	}
	if v := fields[presharedKeyField]; v != "" {
		peer["pre_shared_key"] = v
	}
	if v := fields[keepaliveField]; v != "" {
		n, err := strconv.ParseUint(v, 10, 16)
		if err != nil {
			return nil, errors.New("invalid PersistentKeepalive")
		}
		peer["persistent_keepalive_interval"] = n
	}

	endpoint := object{
		typeField:          "wireguard",
		tagField:           tunnelTag,
		configAddressField: addresses,
		"private_key":      fields[privateKeyField],
		"peers":            []object{peer},
	}
	if v := fields[mtuField]; v != "" {
		n, err := strconv.ParseUint(v, 10, 16)
		if err != nil {
			return nil, errors.New("invalid MTU")
		}
		endpoint[endpointMTUField] = n
	}

	var servers []object
	var tags []string
	for i, ip := range items(fields[dnsField]) {
		addr, err := netip.ParseAddr(ip)
		if err != nil {
			return nil, errors.New("DNS entries must be IP addresses")
		}
		if addr.Is4In6() {
			ip = addr.Unmap().String()
		} else if i == 0 && addr.Is6() {
			if !hasIPv6Address {
				return nil, errors.New("first DNS server requires an IPv6 Address")
			}
			if !slices.ContainsFunc(v6Routes, func(p netip.Prefix) bool { return p.Contains(addr) }) {
				return nil, errors.New("AllowedIPs must cover the first DNS server")
			}
		}

		tag := fmt.Sprintf("vpn-dns-%d", i)
		tags = append(tags, tag)
		servers = append(servers, object{typeField: "udp", tagField: tag, serverField: ip, detourField: tunnelTag})
	}
	if len(tags) == 0 {
		return nil, errors.New("missing DNS")
	}
	// Bypassed hosts must also be resolved outside the tunnel, or a name that
	// only resolves on the local network cannot be reached by bypassing it.
	servers = append(servers, object{typeField: "local", tagField: localResolver})
	dns := object{
		serversField:      servers,
		finalField:        tags[0],
		"reverse_mapping": true,
	}
	if bypass != nil {
		dnsRules := []object{{ruleSetField: []string{bypassTag}, serverField: localResolver}}
		if !tunnelsIPv6 {
			// Let bypassed names resolve both families before answering other AAAA queries locally.
			dns[strategyField] = "prefer_ipv4"
			dnsRules = append(dnsRules, object{queryTypeField: "AAAA", actionField: "predefined", rcodeField: "NOERROR"})
		}
		dns[rulesField] = dnsRules
	} else if !tunnelsIPv6 {
		dns[strategyField] = "ipv4_only"
	}

	// The macOS launcher registers 172.19.0.2, the peer in this /30, as the system resolver.
	tun := object{
		typeField:          "tun",
		tagField:           "tun-in",
		configAddressField: []string{"172.19.0.1/30", "fdfe:dcba:9876::1/126"},
		"auto_route":       true,
	}
	rules := []object{
		{actionField: "sniff"},
		{"protocol": "dns", actionField: "hijack-dns"},
	}
	route := object{
		"auto_detect_interface": true,
		defaultResolverField:    tags[0],
		finalField:              tunnelTag,
	}
	if bypass != nil {
		route[ruleSetField] = []object{bypass}
		rules = append(rules, object{ruleSetField: []string{bypassTag}, outboundField: directTag})
	}
	route[rulesField] = rules
	return object{
		dnsConfigField: dns,
		"inbounds":     []object{tun},
		endpointsField: []object{endpoint},
		"outbounds":    []object{{typeField: directTag, tagField: directTag}},
		routeField:     route,
	}, nil
}
