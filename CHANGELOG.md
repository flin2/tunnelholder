## 0.1.1 — 2026-12-10

- Install TunnelHolder from PyPI with `uv tool install tunnelholder` or `pipx install tunnelholder`.
- If you installed 0.1.0 from the GitHub archive with uv, switch to PyPI with `uv tool install --force tunnelholder` or use `uv tool install --force 'tunnelholder[macos]'` if you installed the extra.

## 0.1.0 — 2026-12-10

- Start and renew Cisco AnyConnect and Palo Alto GlobalProtect VPNs with client-side sign-in and separate host routes for each tunnel.
- Create and manage Lima holders, or use an existing Linux machine over SSH or a local Linux workstation. Run Tailscale alongside VPNs and manage enrollment on Lima.
- Define holders, tunnels and destinations in one TOML file. Generate direct and ProxyJump SSH aliases, unlock keys for a limited time and manage shared SSH connections.
- Check holder, tunnel and route health, including destination TCP reachability and optional SSH login checks.
