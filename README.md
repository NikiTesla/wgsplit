# wgsplit

A macOS CLI for using WireGuard as the default sing-box route and sending selected hostnames directly. It uses the installed sing-box binary.

## Install

### 1. Install wgsplit once

On macOS with Go 1.26 or newer, run this from the cloned repository:

```sh
go install .
wgsplit --help
```

If your shell cannot find `wgsplit`, add Go’s install directory to your PATH. For zsh, put these lines in `~/.zshrc` and open a new terminal:

```sh
go_bin="$(go env GOBIN)"
export PATH="${go_bin:-$(go env GOPATH)/bin}:$PATH"
```

### 2. Set up sing-box

```sh
wgsplit setup
```

Setup uses the `sing-box` executable already on your PATH. It must be version 1.13.0 or newer and built with WireGuard support (`with_wireguard`); wgsplit refuses an older or unsupported build. If it is missing, setup uses Go to build sing-box v1.14.4 with WireGuard and gVisor support. Run setup as your regular user with Go’s binary directory on PATH (see step 1). The first build downloads dependencies and may take a few minutes. [Upstream build options](https://sing-box.sagernet.org/installation/build-from-source/)

### 3. Import a profile and connect

Replace the example path with your WireGuard configuration. The first imported profile becomes the default. Disconnect any active WireGuard tunnel for that profile before starting wgsplit.

```sh
wgsplit profile import ~/Downloads/example.conf
wgsplit bypass add example.org
wgsplit start
wgsplit status
```

Adding a bypass is optional. In this example, new connections to `example.org` and its subdomains go directly. Devices on the connected LAN also go directly. Other destinations use the tunnel. To remove the exception or disconnect:

```sh
wgsplit bypass remove example.org
wgsplit stop
```

## Export for iPhone

Use the phone's own standard WireGuard configuration. From the checkout, replace the example paths with your input and a new output file:

```sh
go run . profile export-ios ~/Downloads/phone.conf ~/Downloads/phone.json
```

The export uses the same WireGuard requirements as import and runs `sing-box check`. It embeds the current bypass list for both DNS and routing. Everything else uses WireGuard. The Mac's selected profile and LAN routes are left alone.

If `[Interface]` omits `MTU` or sets it to `0`, `export-ios` uses a WireGuard MTU of 1280 bytes, matching WireGuard for iOS. This can prevent sites from stalling on cellular networks. The export preserves an explicit nonzero MTU. This default applies only to iPhone exports.

The JSON contains the private key. Transfer it privately (for example via AirDrop), import it as a local profile in sing-box on iPhone, disconnect AmneziaVPN and connect with sing-box. After bypass edits, export to a new filename and import again. Existing files are never overwritten.

## Managing profiles and bypass hosts

Import and iPhone export require a single peer, an IPv4 interface address, an IPv4 default route, a numeric endpoint, and DNS server IP addresses. Each WireGuard key must decode from Base64 to 32 bytes. Field and section names are matched case-insensitively, and a default route written as `0.0.0.0/1, 128.0.0.0/1` is accepted alongside `0.0.0.0/0`.

Only the first `DNS` entry is used. If it is IPv6, the interface needs an IPv6 address and `AllowedIPs` must cover that server. For an IPv4-only tunnel, put an IPv4 DNS server first.

Importing a name that already exists fails unless you pass `--force`, so a second `wg0.conf` cannot overwrite the first profile and its private key. The first imported profile becomes the default. Use `wgsplit profile list` to see saved names and `wgsplit profile default NAME` to change the profile for the next start.

Run the CLI as your normal user. Background start and stop use sudo to manage a per-user job in the macOS system launchd domain. You can close the terminal and stop the job from another terminal. The job does not survive a reboot — run `wgsplit start` again afterwards. To switch a running background job to another profile, stop it, select the default, and start again. Use `wgsplit start --foreground` to run the tunnel in the current terminal. `wgsplit start` and `wgsplit start --foreground` both refuse to start a second instance, because every generated profile claims the same tun addresses.

Inspect background output from the launcher and sing-box with:

```sh
wgsplit logs                   # last 100 lines
wgsplit logs --since 30s        # recent timestamped output
wgsplit logs -f                # recent lines, then live output
wgsplit logs -f --since 30s     # combine recent history and live output
```

Ctrl-C stops the log viewer. The job appends to `/var/log/wgsplit.<uid>.log`, which is still available after a stop or startup failure and can grow across runs. After upgrading, restart the background job to timestamp new output. Older lines remain available through `wgsplit logs`.

Both start modes register the TUN DNS address as a temporary macOS resolver. The registration expires when sing-box exits. Restart a running profile after upgrading wgsplit to activate it.

Run `wgsplit profile check` to see the IPv4 TUN address and DNS peer for the selected profile. wgsplit derives the peer from the first IPv4 TUN address. Keep a working profile as it is.

If another VPN captures **only the DNS route**, choose a subnet for your own network:

1. With wgsplit stopped and the other VPN connected, inspect `netstat -rn -f inet` and `ifconfig`. Choose an unused `/30` within `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, or the benchmarking range `198.18.0.0/15`. Check for overlap with LANs, VPN resources, and any proxy's FakeIP pool. If both VPNs claim the same default routes, disconnect one before starting the other.
2. In the selected profile under `~/.sing-box/profiles/`, edit the IPv4 entry in the **TUN inbound**'s `address` list. Use the first host in the chosen `/30`. For a block ending in `.16/30`, for example, the TUN uses `.17/30` and the DNS peer is `.18`. Leave `dns_address` unset for automatic derivation. Run `wgsplit profile check` to confirm the pair.
3. Start wgsplit. It checks for overlap with local interface addresses and waits for the DNS peer's route to use the TUN carrying the configured address. After reconnecting another VPN, check `route -n get -inet DNS_PEER` (substitute the printed IP) and `ifconfig INTERFACE` (use the interface from that route). If the interface no longer carries the configured TUN address, stop wgsplit and resolve the conflict before restarting. wgsplit checks route ownership at startup.

**Re-importing resets the TUN address.** Replacing the profile with `wgsplit profile import --force` restores `172.19.0.1/30` and its DNS peer `172.19.0.2`. If you chose a different subnet, reapply your TUN address and confirm the pair with `wgsplit profile check` before starting the tunnel.

At startup, wgsplit reads the IPv4 and IPv6 subnets on active macOS Wi-Fi and Ethernet interfaces (`en0`, `en1`, and so on). New connections to devices on those subnets go directly through the corresponding interface. For example, on `192.168.1.20/24`, a connection to `192.168.1.36` uses the LAN. Private addresses outside the connected subnets still follow your existing routing rules. IPv6 link-local addresses use interface scopes and are excluded from this bypass.

This applies to existing profiles on the next start. wgsplit writes the LAN rules separately in `~/.sing-box/runtime/lan.json`. Your profile's DNS and explicit routing rules take precedence. Restart wgsplit after switching networks to discover the new subnets.

Profiles under `~/.sing-box/profiles/` contain private keys. The shared bypass list includes each named domain and its subdomains, and bypassed names are resolved outside the tunnel as well as routed outside it. To bypass a whole top-level domain, write it as a wildcard: `wgsplit bypass add '*.ch'` sends every `.ch` name directly and resolves it with the local resolver. A bare `ch` is rejected so a typo cannot bypass a whole domain by accident. `*.example.org` means the same as `example.org`. New connections pick up edits automatically. Use `wgsplit bypass list` to see shared entries, even before importing a profile, and `wgsplit profile check` to validate the default profile.

## IPv6

With an IPv4-only WireGuard tunnel, wgsplit suppresses IPv6 DNS answers (AAAA records) for tunneled destinations. Bypassed domains use the local resolver and can still receive IPv6 answers. This applies to newly imported Mac profiles and new iPhone exports. Existing profiles keep their saved DNS settings.

For Mac profiles and iPhone exports with bypass rules, the local resolver rule runs first. On an IPv4-only tunnel, other AAAA queries receive an empty successful response. HTTPS records still pass through and can contain `ipv6hint` values.

When the interface has an IPv6 `Address` and `AllowedIPs` includes an IPv6 default route (for example, `::/0`), wgsplit leaves the DNS strategy unchanged.

## Security

Generated profiles and the bypass list live under `~/.sing-box/`, which is writable by your user, and `wgsplit start` runs sing-box as root with that config. Any process running as you can therefore change what the root sing-box reads. Treat `~/.sing-box/` as trusted: it offers no protection against local code already running under your account.

## Go package

The [profile package](profile) also works on Linux. It uses the Go standard library and runs no external commands. The CLI and tunnel launcher remain macOS-only.

```go
import (
    "encoding/json"
    "io"

    "github.com/NikiTesla/wgsplit/profile"
)

func exportIOS(conf io.Reader, bypass profile.BypassFile) ([]byte, error) {
    wg, err := profile.Parse(conf)
    if err != nil {
        return nil, err
    }
    domains, err := bypass.Domains()
    if err != nil {
        return nil, err
    }

    cfg, err := wg.IOSConfig(domains)
    if err != nil {
        return nil, err
    }
    return json.MarshalIndent(cfg, "", "  ")
}
```

Use `profile.BypassFile("direct-domains.json")` with `Add`, `Remove` and `Domains`. Create the parent directory first and serialize edits. A missing file means an empty list. Each iOS export embeds a snapshot. Use `wg.MacConfig(bypass)` for a profile that references the local file.

The JSON contains the WireGuard private key. Keep it private and run `sing-box check -c FILE` before distributing it. Avoid logging input, output or raw errors from untrusted files.

## License

wgsplit is distributed under the [MIT license](LICENSE).
