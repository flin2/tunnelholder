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
