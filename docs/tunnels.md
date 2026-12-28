# Tunnels

## Start a VPN

Start a named VPN from the client where you work. A VPN needs at least one routed host from its destinations or `extra_hosts`. For an OpenVPN file, follow [OpenVPN](#openvpn) below. For AnyConnect or GlobalProtect, install the sign-in helper if needed. On Linux those two kinds need a graphical desktop terminal with `DISPLAY` or `WAYLAND_DISPLAY` set, including when the holder is a separate machine.

For a holder configured to use [namespace mode](configuration.md#vpn-mode), follow the [namespace steps below](#start-check-and-stop-in-namespace-mode). In system mode the holder checks prerequisites and tries its normal resolver for routed hostnames before sign-in. The VPN login endpoint must already be reachable. If the terminal prompts for sudo, enter the holder account's password. A managed Lima holder runs without that prompt. Complete SSO and MFA in the window on your client.

```sh
th tunnel up campus --on vm
```

Add `--on vm` to select the holder for a start or stop. Omit it to use the default holder. Use [`--no-input`](json.md#run-without-terminal-input) to suppress terminal authentication prompts for starts and stops while allowing graphical sign-in.

After sign-in for AnyConnect or GlobalProtect in system mode, the holder starts OpenConnect with IPv6 disabled on the VPN and uses `vpn-slice` to set up the interface. TunnelHolder checks the process, interface, host routes and default route. It tries to repair a missing host route and tears down a new tunnel if it detects unsafe routing. It probes destination TCP ports without credentials. A destination whose TCP port does not answer can degrade the tunnel while it keeps serving other destinations.

### VPN-only hostnames

In system mode, AnyConnect and GlobalProtect retry a configured destination hostname or `extra_hosts` name after sign-in if the holder's normal resolver found no IPv4 address. TunnelHolder queries the VPN's IPv4 DNS servers using sockets bound to the new tunnel interface.

When the holder would route traffic to one of those DNS servers through another interface, TunnelHolder can add a temporary route for just that server's IPv4 address through the new tunnel. This lets replies pass Linux strict reverse-path filtering. If a route conflict prevents a temporary route, TunnelHolder tries the next advertised DNS server, if available. TunnelHolder preserves existing conflicting routes and removes temporary routes before verifying destination routes or when a lookup fails. A DNS server that is also a configured destination follows the usual destination routing checks. The holder keeps its usual DNS and reverse-path filtering settings.

After verifying the routes, TunnelHolder adds the IPv4 answers to the holder's `/etc/hosts` for those exact configured names. This makes them available to SSH and other applications for every account on the holder. TunnelHolder checks that the holder's normal resolver sees the expected addresses. It removes its entries when the VPN stops or a failed start rolls back. See [troubleshooting](troubleshooting.md#cannot-resolve-loginexampleedu-using-vpn-dns) if the VPN supplies no usable answer or cleanup fails.

The holder needs the updated package for this fallback. OpenVPN and all namespace-mode VPNs still need IPv4 addresses for their configured hosts before sign-in. [Update or reprovision the holder from the upgraded client](holders.md#update-holders-after-a-client-upgrade)

## Inspect tunnel status

Run `th tunnel status campus --on vm` to inspect the named tunnel on one holder. Omit the name to inspect all applicable tunnels on that holder. Omit `--on` to check across holders. Stopped or missing Lima instances are reported without dialing SSH. Only running tunnels get route and destination TCP checks.

You can inspect a named tailnet on a holder with no tailnet assigned. A holder configured to carry a different tailnet is rejected before any connection.

`th tunnel status` and `th status` check up to eight holders concurrently. Each holder session has a 20-second timeout. SSH to the holder and through generated jumps and SSH relays runs in batch mode with a 10-second connection timeout per hop. Custom proxies keep their own settings. Destination TCP probes have a 10-second connection timeout. Status can reuse an open shared SSH connection and uses a temporary session otherwise. The plain `th status` overview suggests recovery steps when available. Scripts can continue to use the existing `th status --json` format.

The client-side status improvements work with holders on interface version 3. Upgrading from 0.2.x requires updating every client and then each holder. Updating an interface 3 holder also enables concurrent DNS lookups during network checks. [Upgrade or remove](quick-start.md#upgrade-or-remove)

## Start, check and stop in namespace mode

After preparing the [Lima holder](holders.md#namespace-mode-on-lima) or [SSH or local Linux holder](holders.md#linux-holder-without-root), run this from the client. The holder checks for the VPN program, tests namespace and TUN access and resolves the VPN's routed hosts to IPv4 before sign-in. There is no sudo prompt. AnyConnect and GlobalProtect sign in through a client window and need a graphical desktop terminal on Linux. [OpenVPN](#openvpn) uses the client terminal when it needs credentials. Expect `Tunnel 'campus' is up.` If a destination does not answer, the message also names its port.

```sh
th tunnel up campus --on office
```

On the client, use `th tunnel status campus`. A healthy tunnel on `office` shows `campus on office: up via th-campus (namespace)`. The device, routes and TCP checks are inside the tunnel's network namespace. Only SSH through the generated aliases uses that network. A shell or job on the holder uses its ordinary network. Routes to `extra_hosts` are reachable only through the relay.

If you rendered aliases to a separate file, use [the connection command for that file](ssh.md#use-aliases-without-installing-them). For installed aliases, check the VPN route and destination port from the client. The `--no-login` option skips the SSH login probe.

```sh
th check cluster-office --no-login
```

When the check passes, open an SSH session from the client. Verify the destination host key and sign in with your destination account if prompted. The alias runs the relay through SSH on a Lima or SSH holder, or directly on a local Linux holder.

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

The holder reaches the VPN server over its own network connection, its uplink. A Lima guest's traffic leaves through the Mac's network connection, so its uplink works whenever the Mac is online. If the holder loses access to the VPN server or every port shows `no response`, check the holder's uplink. [Restore the holder's network](troubleshooting.md#management-ssh-works-after-suspend-but-the-guest-cannot-reach-the-internet)

From the client, inspect the VPN.

```sh
th tunnel status campus
```

The first line reads `campus on vm: up via th-campus`, `campus on vm: degraded via th-campus` or `campus on vm: down` in this example. A healthy namespace-mode VPN appends ` (namespace)` to the `up` line. For a running VPN, lines for the routed hosts and destination ports follow. Each port line ends in `ok`, `refused` or `no response`. If it prints `vm: unreachable`, start or reconnect the holder first. For any other state, see [Troubleshooting](troubleshooting.md).

The first line describes the tunnel and the port lines describe your servers. A server that is down or has moved does not change the tunnel's state.

- **`up` with a port at `no response` or `refused`:** if another port answers, the tunnel works and the problem is that server. Signing in again will not help.
- **`up`, with `traffic not confirmed`:** no server answered, not even with a refusal, so TunnelHolder cannot tell whether the servers or the VPN are at fault. [Find out which](troubleshooting.md#traffic-not-confirmed).
- **`degraded`:** the VPN runs, but its interface, routes or namespace helper is missing or could not be checked, or the VPN stopped passing traffic.

In namespace mode, AnyConnect and GlobalProtect give TunnelHolder a second opinion. If no server answers within a second, it asks the DNS servers that the VPN supplied at sign-in and adds a `VPN DNS` line. An answer confirms the tunnel, so the problem is your server. If those servers answered when the VPN started and are silent now, the tunnel is `degraded` and needs a renewal. Only the VPN's private namespace gets routes to them, and SSH through the tunnel still reaches only the hosts you configured.

If the VPN is `down` or `degraded`, check for the cause before renewing. For OpenVPN, [recover the password helper or restart the tunnel](#recover-or-restart-openvpn). For AnyConnect and GlobalProtect, the command below starts a VPN that is down and replaces one that is running. Use it also to pick up newly configured hosts.

```sh
th tunnel up campus --on vm --replace
```

Closing the window or pressing Ctrl-C before a valid login result arrives leaves an existing VPN up. After a valid result, TunnelHolder stops the old tunnel and removes its temporary hostname entries before starting the new one. A subsequent DNS or route failure can leave the tunnel down. When status shows `up via th-campus` and every port `ok`, the VPN needs no renewal.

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

## OpenVPN

Use an OpenVPN client profile (`.ovpn`) from your VPN provider's manual setup page or your organization's VPN administrator. Save it on your Mac or Linux client along with any certificates or keys it references. Use a profile you trust. OpenVPN needs no graphical sign-in helper. If it asks for credentials, the prompts appear in the terminal on your client.

If the provider issues separate credentials for manual OpenVPN, have both the service username and the service password before you start. For NordVPN, in Nord Account, go to NordVPN > Advanced settings > Set up NordVPN manually. Open the Service credentials tab, select Verify email and complete verification. Use the username and password shown there, even if you normally sign in with an email address. [NordVPN's illustrated guide to service credentials](https://support.nordvpn.com/hc/en-us/articles/19685514639633-How-to-find-your-service-credentials-for-manual-NordVPN-setup)

### Configure the profile and holder

1. [Install TunnelHolder on your client](../README.md#install-on-your-client). Choose where OpenVPN will run. On a Mac, the example below uses [Lima](holders.md#lima). If needed, [install Homebrew](https://brew.sh/). In your Mac terminal, run `brew install lima` and check that `limactl --version` reports 2.1.2 or newer. If it is older, run `brew upgrade lima` and check again. For a Linux holder you reach over SSH or a Linux desktop acting as its own holder, [install OpenVPN 2.6 or newer on the holder](holders.md#install-openvpn-in-system-mode). For an SSH or local holder without sudo, [check that namespace mode is available](holders.md#check-the-holder) and [find or install OpenVPN without root](holders.md#find-or-install-openvpn).
2. On the client, run `th config init` if you need a configuration file. Open the path it prints in an editor and replace the generated sample with the example below. If you already have a configuration, `th config path` prints its path. Back it up, then add a uniquely named tunnel and destination. Reuse a suitable holder table or add one under a new name, with a distinct management port for each Lima holder. If adding a second holder, set `default_holder` at the top of the file. Set `config` to the profile's absolute path or a path beginning with `~/`. Set the destination `host` and `user` to the SSH server you want to reach and the account on that server. Add `port` if it uses a port other than 22. A host name must resolve to IPv4 on the holder before the VPN is up. If it only resolves inside the VPN, [use its IPv4 address](troubleshooting.md#cannot-resolve-loginexampleedu-to-ipv4-on-the-holder).

   ```toml
   [holder.office]
   kind = "lima"

   [tunnel.vpn]
   kind = "openvpn"
   config = "~/vpn/office.ovpn"

   [destination.server]
   host = "ssh.example.net"
   user = "alice"
   tunnel = "vpn"
   routes = ["office"]
   ```

   The same file is available as the [OpenVPN example](../examples/openvpn.toml). For an existing SSH holder, change its `kind` to `"ssh"` and add `ssh = "alice@holder.example.net"` using your holder's actual SSH target. For your Linux desktop, set the holder's `kind` to `"local"`. Add `vpn_mode = "namespace"` to your holder's table to run the VPN without root. Point the destination's `routes` at your chosen holder and `tunnel` at the new tunnel. In the commands below, substitute your holder and tunnel names for `office` and `vpn`. The destination alias combines the destination and holder names, such as `server-office`.
3. On the client, check the profile and configuration.

   ```sh
   th config check
   ```

   If the profile is refused, [correct the file](troubleshooting.md#openvpn-config) and repeat the check. Install the SSH aliases only after the check reports `Configuration is valid at ...`. If the installer prints an `Include` line to add by hand, [add it before continuing](ssh.md#install-and-check). The example creates the destination alias `server-office`.

   ```sh
   th ssh install
   ```

4. On the Mac, run `th holder create office` for a new Lima guest. Wait for the line beginning `office: TunnelHolder` and ending in `ready.`. For an existing guest or an SSH or local holder, run `th holder provision office` from the client. Then run `th doctor` on the client. Check that the holder shows OpenVPN 2.6 or newer and apply any fixes on the machine named by the output. See [OpenVPN version errors](troubleshooting.md#openvpn-version) if the holder is still using an older executable.

TunnelHolder accepts IPv4 UDP and TCP client profiles, including common TLS, certificate and key options. Referenced certificate and key files are read on the client relative to the profile. TunnelHolder checks the profile again on the holder and gives OpenVPN a rewritten copy. It controls routing, DNS behavior, logging and process settings. The profile cannot run scripts or plugins on the holder. OpenVPN 3, data channel offload, TAP, IPv6 endpoints and destinations, proxies, nested `<connection>` blocks and password files are unsupported. For authentication, use the profile's certificates, a username and password or a static challenge. OpenVPN profiles requiring web sign-in, dynamic challenges, passphrase-protected keys, smart cards or external signing are unsupported. These steps do not apply to WireGuard or provider apps. OpenVPN runs only for configured hosts, so a provider's file does not turn it into a general Internet or DNS proxy. [OpenVPN profile settings](configuration.md#openvpn-file)

### Choose where the password stays

- **Client (default).** With `credentials = "client"`, the holder handles the password during each authentication and keeps no copy between them. A background password helper on the client serves the current tunnel start. It keeps a typed password in memory or fetches it again from `password_command` when needed. Reconnects and renegotiations that need a password wait if the client is asleep or offline. A valid server-issued session token can let OpenVPN reconnect or renegotiate without asking. TunnelHolder caps OpenVPN's log verbosity at 2 for client-managed logins to keep the management username out of the log. The cap for this credential mode leaves holder-managed and certificate-only starts unaffected.
- **Holder.** With `credentials = "holder"`, OpenVPN keeps the password in its memory while the tunnel runs. Reconnects can proceed without the client, and administrators of the holder, including in namespace mode, can read the password in memory. TunnelHolder writes no password to the holder's disk in either mode.
- **Desktop or Lima on your Mac.** Both credential modes keep the password on the same physical computer when you use a local desktop or your own Lima VM. On a desktop with a local holder, the client helper runs on that same Linux machine. With Lima, the client helper runs on the Mac and OpenVPN runs in the guest. `"holder"` removes the need for the helper if you trust OpenVPN's memory on that desktop or in that guest. For a separate SSH holder, `"client"` avoids keeping a password on that machine between authentications.
- **Certificate-only profiles.** A profile with no credential prompts needs no password helper. A profile can contain private key material, which goes to OpenVPN on the holder even when credentials are client-managed. [What TunnelHolder passes to the holder](../SECURITY.md#safety-rules)

For client-managed credentials with an SSH or Lima holder, each password exchange needs a prompt-free SSH login to the holder. The relay uses a dedicated connection with no shared socket and checks for server replies every ten seconds, with a limit of three missed replies. Other SSH sessions keep their usual settings. From your client, check a fresh login using the `ssh` target from the holder table or the generated Lima alias, `office` in the Lima example. This example prints the holder's hostname and returns without asking for input.

```sh
ssh -S none -o ControlMaster=no -o BatchMode=yes -o RemoteCommand=none office hostname
```

If this fails, reauthorize the holder's SSH key in its configured agent or renew the holder login, then run the check again. For example, if the holder key's passphrase is normally handled by your SSH agent, load that key on the client with `ssh-add` and its key path. Use the identity that signs in to the holder. The key for `server-office` signs in to the destination and may be different. A local holder needs no SSH login for the password relay. See [password helper recovery](#recover-or-restart-openvpn) if a login or agent expires later.

### Start and connect

1. On a system-mode holder, OpenVPN installs host routes in the holder's shared routing table. Every account on that holder uses those routes. Choose namespace mode on Linux when the routes need to be private to the account running the VPN. If your system-mode holder prompts for sudo, read [OpenVPN start and sudo](#openvpn-start-and-sudo) before starting.
2. In your client terminal, start OpenVPN. A profile with `auth-user-pass` asks for a username and a hidden password unless you configure the tunnel's `user` and `password_command`. Supply a separate one-time code when the profile has a `static-challenge`. Answer only in the terminal where you ran the command. If system mode asks for sudo, use the holder account's password. Expect `Tunnel 'vpn' is up.` If a destination does not answer, the message also names its port. For a refusal, see [OpenVPN troubleshooting](troubleshooting.md#openvpn).

   ```sh
   th tunnel up vpn --on office
   ```

3. From the client, check the route and SSH port.

   ```sh
   th check server-office --no-login
   ```

   If a check fails, run `th tunnel status vpn`, follow the suggested fix and repeat the check. Open the destination session only after both checks pass. Verify the destination's host key against a trusted source if asked and sign in with the destination's SSH account.

   ```sh
   ssh server-office
   ```

4. When finished, close the destination session and stop the tunnel from the client. Verify that status reports `vpn on office: down`.

   ```sh
   th tunnel down vpn --on office
   th tunnel status vpn
   ```

OpenVPN's transport passes through a relay in namespace mode. In a local 200 MB test on one machine, an OpenVPN UDP profile transferred at about 60 MB/s, an OpenVPN TCP profile at 22 MB/s and OpenConnect in namespace mode at 180 to 200 MB/s. The test did not isolate the relay's share of the cost. When your provider offers both transports, try UDP first.

### Use a password command or a one-time code

An optional `password_command` retrieves the password from a password manager on the client. Use a command that already has an entry for the service and prints the password on its first output line. TunnelHolder runs the arguments directly and does not invoke a shell. Use only commands you trust with the password. When used by the background helper, the command must work without prompting, so make sure its store is unlocked and accessible to the client session. Keep the password itself out of the TOML and command arguments.

Add one of these lines to `[tunnel.vpn]`, using the name of your existing entry. On macOS the example looks up a generic password by service name. On Linux `pass` uses an entry path and `secret-tool` looks up a Secret Service entry by attribute. Rerun `th config check` after editing, then start the tunnel. If retrieval fails, [check the password command](troubleshooting.md#password-command).

```toml fragment
password_command = ["security", "find-generic-password", "-s", "office-vpn", "-w"]
```

```toml fragment
password_command = ["pass", "show", "vpn/office"]
```

```toml fragment
password_command = ["secret-tool", "lookup", "service", "office-vpn"]
```

With `user` and a working `password_command`, a profile without a challenge can supply both credentials without prompting. A configured username and password command cannot answer the one-time-code prompt. Each username and password is limited to 127 UTF-8 bytes. With a six-digit static challenge, the combined password has room for an 84-byte password in `scrv1` form or 121 bytes in `concat` form.

### Recover or restart OpenVPN

On the client, run `th tunnel status vpn`. For a running tunnel with client-managed credentials, the `password helper:` line shows this client's helper state.

- `connected` means the helper can serve the current start. If status shows `retrying` on an SSH or Lima holder, [verify a fresh holder login](#choose-where-the-password-stays) and restore the client network or SSH authorization. The helper retries with pauses that increase to a minute. Check status again once access works. Recovery time depends on the connection and server. With a local holder, the relay runs locally.
- `stopped` on a running tunnel can follow a client reboot. On the client, run `th tunnel up vpn --on office` and give the requested credentials. Look for `Password helper started for 'vpn'.` This attaches a helper to that start without interrupting OpenVPN.
- `waiting for a code` means you can run the same `th tunnel up vpn --on office` in your client terminal and enter a fresh code. Enter a code once, on one client in one terminal. A second code given for the same question may be sent later after expiry. A refusal can end the VPN with `AUTH_FAILED`, and you then start it again. A slow password command answer can carry over to the immediate repeat of one unanswered question. If the replacement relay stays quiet, the next question runs the command afresh. TunnelHolder never automatically replays a code whose delivery is uncertain.
- With holder-managed credentials there is no helper. If a reconnect needs a password and the saved one-time code has expired, use a new start and a fresh code. If the server accepts a valid session token, no new code is needed.

For a tunnel that is already down, run `th tunnel up vpn --on office`. To restart a running OpenVPN tunnel, close your destination sessions first. Down ends them and removes its routes. In system mode this changes routing for everyone on the holder. The usual routes may carry the traffic until the tunnel is back, including if OpenVPN briefly removes and recreates its interface during a reconnect. OpenVPN checks credentials after launch, so `--replace` is refused for a running tunnel. Use the commands below when the profile or routed hosts change. Both modes resolve the VPN servers to IPv4 at start. Restart if the server's address changes, since a reconnect uses the addresses already resolved. In namespace mode with UDP, also stop and restart the tunnel if the holder's IP address changes, for example when it switches networks.

```sh
th tunnel down vpn --on office
th tunnel status vpn
```

After status shows `vpn on office: down`, run `th tunnel up vpn --on office` and check the route again. If the tunnel does not stop, see [OpenVPN start and sudo](#openvpn-start-and-sudo).

### OpenVPN start and sudo

System mode needs the holder's sudo authorization to cover noninteractive commands from launch through verification and any rollback. The start validates sudo once and checks it again just before launch, with no periodic refresh. The wait budget is 11 seconds for each distinct resolved IPv4 address, port and protocol combination, plus 60 seconds. With 32 combinations that is 412 seconds of waiting alone. Allow for launch, verification and rollback in addition. If the holder policy does not cover that time, use [namespace mode](holders.md#linux-holder-without-root) or ask the holder administrator about a supported setup.

Holder changes run one at a time. Let a pending start finish before issuing another change. A stop issued during a start can time out on the client after 180 seconds while waiting for it. If start fails and cleanup reports a problem, run `th tunnel status vpn` from the client, then `th tunnel down vpn --on office`. If sudo prompts during the stop, reauthenticate with the holder account's password in that terminal. Run `th tunnel status vpn` again and check for `vpn on office: down`. If the stop still cannot get permission or reports that the interface remains, have the holder administrator check the process and routes named in the error before trying another start.

A system start also refuses a conflicting host route and preserves an existing /32 route. If you need both routes, use a different destination address, a separate holder or namespace mode. If a TunnelHolder tunnel owns the route and you can stop it, stop that tunnel and check the route before starting the new one. [Existing route conflicts](troubleshooting.md#route-conflict)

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
