## 0.4.2 — 2026-12-27

- Run AnyConnect, GlobalProtect and OpenVPN without root on a [managed Lima holder](docs/holders.md#namespace-mode-on-lima). One holder can now manage the guest and report each VPN once, even when Tailscale runs alongside the VPNs.
- [Update the CLI and the optional GUI](README.md#update-tunnelholder) before setting `vpn_mode = "namespace"` on a Lima holder. Run `th config check` and `th ssh install` to regenerate the VPN aliases. They use the guest's pinned SSH alias to reach each VPN. Tailscale keeps using the guest's own network.
- A tunnel is no longer reported as `degraded` because a server behind it does not answer. `th status` and `th tunnel status` now show the tunnel's own state and each unreachable server separately, and add `traffic not confirmed` when no server answered. [Check a VPN](docs/tunnels.md#renew-a-vpn-or-restore-a-route)
- In namespace mode, AnyConnect and GlobalProtect tunnels are now tested without relying on your servers. If none answers, TunnelHolder asks the DNS servers that the VPN supplied. An answer confirms the tunnel, and silence from servers that answered at the start marks it `degraded`. Update the holder and renew the VPN once to turn this on. [How it works](docs/tunnels.md#renew-a-vpn-or-restore-a-route)
- A refused connection is reported as `refused`. It shows that the tunnel carries traffic. Update the holder to see it; an older holder still reports `no response`.
- Set `optional = true` on a destination to let `th check` warn without failing when that server is unreachable or refuses the login. [Destination settings](docs/configuration.md#fields-and-defaults)
- `th status --json` adds `traffic` and `destinations` to each tunnel. `state` keeps its values, but a program that treated `degraded` as an unreachable server should now read `destinations`. [JSON fields](docs/json.md)
- Existing configurations keep system mode by default. `th config show` now includes `vpn_mode = "system"` for Lima holders that use the default.

## 0.4.1 — 2026-12-19

- Documentation only. The README now shows the [TunnelHolder GUI](https://github.com/flin2/tunnelholder-gui) and explains how to install and update both the CLI and the optional GUI. It also links to a [LaunchViaTunnel guide](https://github.com/flin2/launch-via-tunnel/blob/main/docs/tunnelholder.md) for using TunnelHolder SSH aliases with selected macOS apps.

## 0.4.0 — 2026-12-18

- Release 0.4.0 uses holder interface version 3. When upgrading from 0.2.x, upgrade every client before running `th holder update NAME` for each configured holder. [Upgrade from 0.2.x to 0.4.0](docs/holders.md#upgrade-from-02x-to-040)
- Use [your own OpenVPN client profile](docs/tunnels.md#openvpn) with OpenVPN 2.6 or newer on the holder. System mode installs routes for configured IPv4 hosts. Namespace mode runs without root on a supported Linux SSH or local holder and keeps those routes private to the VPN.
- OpenVPN accepts typed credentials or a client-side password command, with support for certificate-only profiles and static challenges. By default a client helper answers later password requests. You can choose to keep the password in OpenVPN's memory on the holder while the tunnel runs so reconnects can proceed without the client. [Security and credential handling](SECURITY.md#safety-rules)
- OpenVPN restarts use `th tunnel down NAME --on HOLDER` followed by `th tunnel up NAME --on HOLDER`. This lets the holder resolve changed VPN server addresses and pick up newly configured destination routes.
- Get JSON results from `tunnel up`, `tunnel down`, `holder start`, `holder stop`, `master up`, `master down`, `key lock` and `config path`. See the [JSON command reference](docs/json.md) for report and action fields.
- Use `--no-input` with `tunnel up`, `tunnel down` and `master up` to run without terminal authentication prompts.
- Use [VPN-only hostnames](docs/tunnels.md#vpn-only-hostnames) for configured destinations and `extra_hosts` in system-mode AnyConnect and GlobalProtect. After verifying the routes, the holder adds temporary entries to `/etc/hosts` for names it resolved through VPN DNS. When needed for those lookups, the holder temporarily routes a VPN DNS server's IPv4 address through the new tunnel. The holder uses its usual DNS settings. Update the holder to enable the fallback.
- Cancelling a Lima Tailscale start ends pending waits and enrollment and leaves established connections alone. Update the holder to enable holder-side cancellation.
- After sleep, chrony can now step a managed Lima guest's clock once reliable measurements show an error of more than one second. Provisioning applies the policy when the guest has no existing `makestep` directive.
- When a destination uses a VPN through a managed Lima guest, creating or provisioning that guest prepares `/dev/net/tun` now and at boot. New VPN launches check the device before sign-in.
- Opt in to [automatic IPv4 fallback and recovery](docs/holders.md#automatic-bridge-fallback-and-recovery) for a managed Lima guest with a manual Wi-Fi bridge and VZ NAT.
- Use `th tunnel status --on HOLDER` to inspect a single holder. Status checks holders concurrently with a 10-second SSH connection timeout, a 20-second SSH session timeout and a 10-second destination TCP probe timeout. Only running tunnels get route and TCP checks. Plain `th status` adds recovery suggestions. Scripts can continue to use the existing `th status --json` format. The client improvements work with interface 3 holders. Update the holder to enable concurrent DNS lookups. [Inspect tunnel status](docs/tunnels.md#inspect-tunnel-status)
- If an existing managed Lima guest already reports 0.4.0 and still needs the clock policy, VPN or TUN setup, or bridge service files, run `th holder provision NAME` from an upgraded client. [Update holders after a client upgrade](docs/holders.md#update-holders-after-a-client-upgrade)

## 0.2.1 — 2026-12-11

- Documentation only. The README explains how TunnelHolder reaches several networks, runs a VPN without root, and handles routing and credentials. The SSH guide shows how to use a route from other programs through a SOCKS proxy.

## 0.2.0 — 2026-12-11

- Run AnyConnect or GlobalProtect without root on a Linux SSH or local holder with `vpn_mode = "namespace"`. Generated SSH aliases use a relay into the VPN's private network namespace.
- Upgrade every client that uses a holder before updating that holder, because provisioning it from a client still on 0.1.1 reinstalls the older version. Then run `th holder update NAME` for every holder to bring it to interface version 2. Until then, `th tunnel up TUNNEL`, `th tunnel status`, `th status`, `th check` and `th doctor` can report a `holder-version` problem and suggest `th holder provision NAME`.
- `th config show` now includes `vpn_mode = "system"` for SSH and local holders that use the default.

## 0.1.1 — 2026-12-10

- Install TunnelHolder from PyPI with `uv tool install tunnelholder` or `pipx install tunnelholder`.
- If you installed 0.1.0 from the GitHub archive with uv, switch to PyPI with `uv tool install --force tunnelholder` or use `uv tool install --force 'tunnelholder[macos]'` if you installed the extra.

## 0.1.0 — 2026-12-10

- Start and renew Cisco AnyConnect and Palo Alto GlobalProtect VPNs with client-side sign-in and separate host routes for each tunnel.
- Create and manage Lima holders, or use an existing Linux machine over SSH or a local Linux workstation. Run Tailscale alongside VPNs and manage enrollment on Lima.
- Define holders, tunnels and destinations in one TOML file. Generate direct and ProxyJump SSH aliases, unlock keys for a limited time and manage shared SSH connections.
- Check holder, tunnel and route health, including destination TCP reachability and optional SSH login checks.
