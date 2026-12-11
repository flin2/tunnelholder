# Tunnels

## Start a VPN

Start a named VPN from the client where you work. Install its sign-in helper first if one is needed. On Linux, start from a graphical desktop terminal with `DISPLAY` or `WAYLAND_DISPLAY` set, including when the holder is a separate machine. A VPN needs at least one routed host from its destinations or `extra_hosts`.

For a [namespace-mode holder](holders.md#linux-holder-without-root), follow the [namespace steps below](#start-check-and-stop-in-namespace-mode). In system mode the holder checks prerequisites and resolves routed hosts to IPv4 before sign-in. If the terminal prompts for sudo, enter the holder account's password. A managed Lima holder runs without that prompt. Complete SSO and MFA in the window on your client.

```sh
th tunnel up campus --on vm
```

Run `th tunnel status campus` from the client to see tunnel state. Add `--on vm` to select the holder for a start or stop. Omit it to use the default holder.

After sign-in in system mode, the holder starts OpenConnect with host routes from `vpn-slice` and IPv6 disabled on the VPN. TunnelHolder checks the process, interface, host routes and default route. It tries to repair a missing host route and tears down a new tunnel if it detects unsafe routing. It probes destination TCP ports without credentials. A silent destination can fail its route check while the VPN keeps serving other destinations.

## Start, check and stop in namespace mode

After [preparing the namespace-mode holder](holders.md#configure-provision-and-connect), run this from the client. On Linux, use a graphical desktop terminal for sign-in. The holder checks for OpenConnect, tests namespace and TUN access and resolves the VPN's routed hosts to IPv4 before sign-in. There is no sudo prompt. Complete sign-in and MFA in the client window. Expect `Tunnel 'campus' is up.` or a degraded message naming destination ports that did not respond.

```sh
th tunnel up campus --on office
```

On the client, use `th tunnel status campus`. A healthy tunnel on `office` shows `campus on office: up via th-campus (namespace)`. The device, routes and TCP checks are inside the tunnel's network namespace. Only SSH through the generated aliases uses that network. A shell or job on the holder uses its ordinary network. Routes to `extra_hosts` are reachable only through the relay.

If you rendered aliases to a separate file, use [the connection command for that file](ssh.md#use-aliases-without-installing-them). For installed aliases, check the VPN route and destination port from the client. The `--no-login` option skips the SSH login probe.

```sh
th check cluster-office --no-login
```

When the check passes, open an SSH session from the client. Verify the destination host key and sign in with your destination account if prompted. The alias runs the relay through SSH on an SSH holder, or directly on a local Linux holder.

```sh
ssh cluster-office
```

When finished, close your destination sessions and stop the VPN from the client. Verify that `th tunnel status campus` prints `campus on office: down`.

```sh
th tunnel down campus --on office
```

If you change `vpn_mode` while a tunnel is running, a new start in the other mode is refused, including with `--replace`. For example, the client reports `Tunnel 'campus' is running in system mode on this holder.` Stop it with `th tunnel down campus --on office`, run `th ssh install` to regenerate the alias for the new mode, then start it again.

## Renew a VPN or restore a route

Use these steps after sleep, a network change or an expired VPN session. If the holder's machine restarted, start it first; for a Lima guest, see [After a restart](quick-start.md#after-a-restart). A Linux workstation that is its own holder needs only the VPN start below, as [its restart step](holders.md#linux-workstation-as-its-own-holder) says.

The holder reaches the VPN server over its own network connection, its uplink. A Lima guest's traffic leaves through the Mac's network connection, so its uplink works whenever the Mac is online. For a holder on another machine, a VPN start that fails with `Cannot resolve ... to IPv4 on the holder.`, or a status in which every port shows `no response`, can mean its uplink is down; check it with the [uplink steps](troubleshooting.md#management-ssh-works-after-suspend-but-the-guest-cannot-reach-the-internet).

From the client, inspect the VPN.

```sh
th tunnel status campus
```

The first line reads `campus on vm: up via th-campus`, `campus on vm: degraded via th-campus` or `campus on vm: down` in this example. A healthy namespace-mode VPN appends ` (namespace)` to the `up` line. Lines for the routed hosts and the destination ports follow; each port line ends in `ok` or `no response`. If it prints `vm: unreachable` instead, the client cannot reach the holder; start or reconnect the holder first. For any other state, see [Troubleshooting](troubleshooting.md).

If the VPN is `down`, or `degraded` with a port at `no response`, start it again from the client and complete the new sign-in. The same command starts a VPN that is down and replaces one that is running, so also use it to make a running VPN pick up newly configured hosts.

```sh
th tunnel up campus --on vm --replace
```

Closing the window or pressing Ctrl-C before a valid login result arrives leaves an existing VPN up. After a valid result, TunnelHolder stops the old tunnel and starts the new one. When status shows `up via th-campus` and every port `ok`, the VPN needs no renewal.

Restarting or replacing the VPN ends SSH connections through it. When you are ready to disconnect those sessions, close any shared connection for an installed alias first with `th master down cluster-vm`, substituting its alias. See [Broken pipe after a VPN restart](troubleshooting.md#broken-pipe-after-a-vpn-restart) if a stale connection remains.

Only if the destination sets `key`, check that key from the client. If it prints `Not loaded.`, [unlock it](ssh.md#unlock-a-key).

```sh
th key status lab
```

Only if the destination sets `master = true`, check the shared connection of its first route from the client.

```sh
th master status cluster-vm
```

If it prints `cluster-vm: down`, or prints `up` while `ssh cluster-vm` hangs, close the connection and open a new one from the client. `th master up` alone leaves an open connection as it is, even a dead one, and `th master down` also succeeds when none is open.

```sh
th master down cluster-vm
th master up cluster-vm
```

From the client, check the route.

```sh
th check cluster-vm --no-login
```

The check still requires that first route's shared connection and any configured key to be authorized. To check non-interactive login too, run `th check cluster-vm`. To open an interactive session from the client after the route check passes, run `ssh cluster-vm`.

## Stop a VPN

On the client, stop the VPN when you're finished with it. Then use `th tunnel status campus` to verify its state.

```sh
th tunnel down campus --on vm
```

## Cisco AnyConnect

With [uv installed](../README.md#install-on-your-client), install `openconnect-sso` in your client terminal. This combination uses the embedded sign-in window and the helper's authentication-only mode.

```sh
uv tool install --python 3.11 --with 'setuptools<81' openconnect-sso==0.8.1
```

Once your configuration file exists, `th doctor` checks the client's dependencies, including this helper. The helper's older dependencies work with Python 3.11, and the `setuptools` pin supplies the `pkg_resources` API it imports. In `[tunnel.campus]` set `kind = "anyconnect"` and `server = "vpn.example.edu"` or use the provider's HTTPS URL with a group path. Type the account in the window. The helper supplies the endpoint, login result and certificate fingerprint, which OpenConnect uses when starting the VPN. Some servers fall back to a legacy password form for unrecognized client versions. If your provider requires a particular version, set `client_version` so OpenConnect presents it when connecting.

## Palo Alto GlobalProtect

### Mac client

Install [uv](../README.md#install-on-your-client) first. On the Mac, use the `macos` extra to install the WebKit bindings for TunnelHolder's native sign-in window. Add `--force` to the install command if you are replacing a plain install. `th --version` prints the installed version.

```sh
uv tool install 'tunnelholder[macos]'
th --version
```

### Linux client

On a Debian-family client, install `gp-saml-gui` where available. Its sign-in window uses WebKitGTK. If sudo prompts, enter the client account's password.

```sh
sudo apt install gp-saml-gui
```

### Configure GlobalProtect

Use `kind = "globalprotect"` and a portal or gateway host such as `gp.example.edu` in `[tunnel.lab]`. `entry` defaults to `"portal"`. Set it to `"gateway"` when the gateway requires its own SSO and rejects the portal cookie. Set `client_os` if the portal offers its browser flow only to certain client systems. If set, `user` is the account you expect to see and a different result produces a warning. OpenConnect uses the returned account, host, group and OS to connect.

For an unsafe legacy renegotiation error, `legacy_tls = true` applies process-local TLS compatibility to the login and to OpenConnect when built with OpenSSL. CA and host-name verification stay enabled. See [GlobalProtect TLS or video-driver errors](troubleshooting.md#globalprotect-reports-a-tls-or-video-driver-error).

When the gateway requests a Host Information Profile (HIP) report, look for `WARNING: Server asked us to submit HIP report` in the holder's tunnel log. TunnelHolder sends no HIP report. Many gateways still allow access. A gateway enforcing HIP can limit or cut access, so check reachability after the gateway's reported interval and use a provider-supported client if access requires a report. [OpenConnect HIP warning](https://github.com/openconnect/openconnect/blob/master/gpst.c)

## Tailscale

A tailnet can run beside the VPN interfaces. Each holder enrolls as its own device, with Tailscale DNS, accepted routes, advertised routes, exit nodes and Tailscale SSH disabled for a managed enrollment. Tailnet policy controls which peers the holder can reach. Configured tailnet destinations supply SSH aliases and port probes.

On the client, start the tailnet. In the [full example](../examples/config.toml), the `tailnet` tunnel runs on `vm` and provides `office-vm` for the destination at `100.64.0.10`. If you add a tailnet after creating the VM, run `th holder provision vm` to install Tailscale and its service. `up` starts the service as needed. Open the printed link in a browser signed in to the intended tailnet, then approve the new device in the Tailscale admin console if required.

```sh
th tunnel up tailnet --on vm
th tunnel status tailnet
th check office-vm --no-login
```

On an SSH or local holder, install and manage Tailscale yourself. `th tunnel up tailnet --on office` reports whether it is running and gives an enrollment hint if needed. On a managed Lima guest, `th tunnel down tailnet --on vm` disconnects it while keeping enrollment. On an existing holder, disconnect it there with `sudo tailscale down`.

Tunnel status reports whether the route to a peer is direct, through a peer relay, through a DERP relay (with region when available), or unknown. A working SSH session can use a relay. On the holder, `tailscale status` confirms enrollment and `tailscale ip -4` shows the holder's tailnet IPv4 address. To diagnose a relay, check UDP connectivity on the holder and, where possible, on the peer. A ping may start on a relay before switching to a direct address and UDP port.

From the client, run the holder diagnostics over SSH, then try a fresh connection to the tailnet destination.

```sh
ssh vm tailscale netcheck
ssh vm tailscale ping --c=8 --timeout=3s 100.64.0.10
ssh -S none -o ControlMaster=no -o BatchMode=yes office-vm hostname
```

If the host route and SSH port work but transfers stall, check for machine sleep and compare bounded transfers on the same uplink. See [holder networking](holders.md#nat-and-a-manual-wi-fi-bridge) for VZ NAT and the manual bridge setup.
