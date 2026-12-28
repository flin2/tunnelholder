# Troubleshooting

Run `th status` from the client to see the state of your holders, tunnels and SSH routes. Run `th doctor` when you suspect a missing dependency, and apply each fix on the machine its output names.

## "PATH: configuration file is missing"

A client session with a different absolute `XDG_CONFIG_HOME`, such as a remote desktop session, can look for a different `tunnelholder/config.toml`. Set `TUNNELHOLDER_CONFIG` in that session to the full path of your existing `config.toml`, or link the `tunnelholder` directory under that session's `XDG_CONFIG_HOME` to your usual configuration directory. Run `th config check` on the client to verify the path.

## VPN start messages

### "Run this command from a client with a desktop."

On a Linux client, open a graphical terminal with `DISPLAY` or `WAYLAND_DISPLAY` set and [start the VPN again](tunnels.md#start-a-vpn). This applies to AnyConnect and GlobalProtect on Linux, including clients using a separate holder. OpenVPN uses the terminal without a display.

### "Cannot ask holder 'office' (exit 255)."

On the client, test the management SSH target with the hostname command from [Existing Linux holder](holders.md#prepare-the-holder). If the holder is a Lima guest, check `th holder status vm` and start it if it is stopped. Retry the VPN from the client once management access works.

### "Lima holder 'vm' has no usable /dev/net/tun for VPNs."

If no destination uses a VPN on this guest, [add a destination](configuration.md#add-a-destination) with the VPN's name in `tunnel` and the guest's name in `routes` first. A tunnel's `extra_hosts` alone do not trigger VPN setup.

Run `th holder provision vm` from the Mac with your holder's name, then retry the VPN start. Provisioning prepares the guest's TUN device and loads its kernel module at boot. A new VPN launch checks the device before asking for credentials or opening the sign-in window.

### "VPN tunnel 'campus' routes no hosts through 'vm'."

On the client, set a destination to use `tunnel = "campus"` and `routes = ["vm"]`, or add the intended host to the tunnel's `extra_hosts`. Run `th config check` and retry the VPN start.

### "Cannot resolve 'login.example.edu' to IPv4 on the holder."

Check the spelling in the destination's `host` or the tunnel's `extra_hosts`. OpenVPN and namespace-mode VPNs need each name to resolve to IPv4 on the holder before sign-in. For system-mode AnyConnect and GlobalProtect, check that the holder has the build that supports [VPN-only hostnames](tunnels.md#vpn-only-hostnames). The VPN login endpoint must already be reachable.

Check the holder's normal resolver with `getent ahostsv4 login.example.edu` where available. For a Lima guest named `vm`, use `ssh vm` to open a guest shell. You can check DNS directly with `dig +short login.example.edu A`. A direct DNS lookup bypasses any entry in `/etc/hosts`.

If the holder needs an IPv4 address, ask your administrator for it and put it in the client's configuration as the destination's `host` or `extra_hosts` entry. Run `th config check` on the client. If you installed the aliases, run `th ssh install` again. If you use a separate file, [render it again](ssh.md#use-aliases-without-installing-them). Retry the VPN start.

### "Cannot resolve 'login.example.edu' using VPN DNS."

This can occur after a successful system-mode AnyConnect or GlobalProtect sign-in. Read the reason in the message. If the VPN supplies no IPv4 DNS server, its server times out or it has no usable IPv4 answer, confirm the exact configured name with your VPN administrator. Use the numeric IPv4 steps above if the administrator can supply the address.

A timeout can have several causes. On Linux, strict reverse-path filtering can drop VPN DNS replies if the holder routes traffic to the server through another interface. An updated holder uses temporary routes where possible to let those replies through. [VPN-only hostnames](tunnels.md#vpn-only-hostnames)

If the error names a conflicting route or hosts-file entry, check which tunnel or service uses that address or name before retrying. [Check for a conflicting host route](#interface-th-campus-already-exists-without-a-matching-record-for-campus-or-loginexampleedu-1920210-already-routes-through-th-lab)

If a replacement reports that the previous tunnel was stopped, check its current status before reconnecting. If a cleanup error appears or the normal resolver still returns a VPN-only name after stop, [check the holder for stale entries](#temporary-vpn-hostname-entries-remain-after-stop).

### "Interface 'th-campus' already exists without a matching record for 'campus'." or "login.example.edu (192.0.2.10) already routes through 'th-lab'."

Check which VPN owns the interface and host route. On the client, run `th tunnel status campus` and `th tunnel status lab`. If you intended to use both tunnels, give them distinct interfaces and separate their routed hosts. Edit the destination assignments or `extra_hosts`, run `th config check` and [renew the affected running tunnel](tunnels.md#renew-a-vpn-or-restore-a-route) before starting the other one. For an OpenVPN host route, see [route conflicts](#route-conflict). If TunnelHolder cannot identify the existing interface, inspect it on the holder before changing routes.

### "Sudo failed. Nothing was changed." or "The holder did not become ready for login."

If the terminal asks for a password, use the holder account's password. If you finished signing in and then saw the sudo error, the holder's sudo authorization may have expired during login. For OpenVPN, see [the required authorization window and cleanup steps](tunnels.md#openvpn-start-and-sudo). Retry from the client and complete sign-in within the authorization window. If readiness still fails, run `th doctor` on the client and check any preceding message.

On an existing holder in system mode, open a shell under the management account and confirm that sudo can validate that account.

```sh
sudo -v
```

On a managed Lima guest, sudo is passwordless. From the Mac, confirm management access with `th holder status vm`, then run `th holder provision vm` if its VPN tools need repair. Retry the start from the client after the holder is ready.

### "The login helper failed or the login window was closed."

On the client, run `th doctor` if the sign-in window never opened. For GlobalProtect on your Mac, check that you [installed the macos extra](tunnels.md#palo-alto-globalprotect). For graphical Linux, check the sign-in helper for your provider, then retry.

### "The login window was closed." or "Tunnel start interrupted."

Run `th tunnel status campus` on the client. For AnyConnect or GlobalProtect, cancelling before submitting a valid login result leaves a previously running tunnel up. To try again, [start or renew the VPN](tunnels.md#renew-a-vpn-or-restore-a-route) and finish sign-in before closing the window.

### "Timed out waiting for the login result.", "Timed out sending the login result." or "Could not send the login result."

On the client, check that the holder is still reachable with `th holder status vm`. Retry the VPN start once the holder is reachable, and complete sign-in when the window opens. If the result still times out, check the sign-in helper with `th doctor`.

### "OpenConnect failed to start 'campus'.", "OpenConnect for 'campus' exited." or "Cannot start 'campus'."

Read the log at the path in the message on the holder. It is normally `~/.local/state/tunnelholder/tunnels/campus.log`. On the client, run `th doctor` to check the VPN tools. If the holder shell cannot find OpenConnect after installation, check `/usr/sbin/openconnect --version` on the holder. TunnelHolder also checks standard system directories.

If the log shows TLS succeeded but the route script exited in system mode, check that `vpn-slice` and `dig` are available on the holder. For namespace mode, check [the namespace helper entry](#the-namespace-helper-for-campus-did-not-start-see-log). Once repaired, start the VPN from the client and check the destination route.

### "Cannot install route for" or "The default route uses tunnel interface"

Review the failing address or interface in the message and check the holder's ordinary uplink. TunnelHolder attempts to stop the new VPN after a routing failure. Verify the default route on the holder, then resolve any overlapping hosts or conflicting holder routes before retrying from the client.

```sh
ip -4 route show default
```

If a system-mode AnyConnect or GlobalProtect start reports `Cannot safely install the VPN gateway route.`, check for other active VPNs. A VPN that exited without disconnecting may have left a host route to its gateway on the holder's uplink. A tunnel stop can clear its temporary hostname entries while leaving a route of unknown ownership in place. Ask the holder administrator to inspect the exact gateway route before retrying.

### "has a process identity mismatch", "Could not stop" or "remains without a matching tunnel process"

On the holder, inspect the process, interface or record named in the message before changing anything. On the client, use `th tunnel status campus` to see what TunnelHolder can verify. If replacement reports that the previous tunnel was stopped, check the current state before trying to connect again.

### Temporary VPN hostname entries remain after stop

A crash or failed cleanup can leave stale entries on the holder. From the client, check `th tunnel status campus --on vm` and retry `th tunnel down campus --on vm` for the affected holder and tunnel. On the holder, check whether its normal resolver still returns the address and whether a TunnelHolder entry for that name remains in `/etc/hosts`. If stop still reports a cleanup failure or the entry remains for a tunnel that is down, give the administrator the exact cleanup error and entry to inspect before retrying the start.

## Namespace-mode VPN and relay

A failed capability test reports `Namespace mode is unavailable on this holder: REASON (DETAIL).` during VPN start, or `HOLDER cannot use namespace mode: REASON (DETAIL).` in `th doctor`. Its problem code is `namespace-unavailable`. Use the reason printed before the detail to choose the fix.

### `userns-denied`

The holder could not create the user and network namespaces or set their user and group mappings, or the capability test timed out. Ask an administrator to allow unprivileged user namespaces (user.max_user_namespaces above 0; on Ubuntu 24.04 or later, kernel.apparmor_restrict_unprivileged_userns=0), or use another holder.

### `tun-missing`

The holder has no `/dev/net/tun`. Ask an administrator to load the tun module so that /dev/net/tun exists, or use another holder.

### `tun-denied`

The holder could not inspect or open `/dev/net/tun`, or could not create a tun device in the test namespace. Ask an administrator to allow /dev/net/tun in user namespaces (mode 0666; on Ubuntu 24.04 or later, kernel.apparmor_restrict_unprivileged_userns=0), or use another holder.

### `unsupported-platform`

The holder is running on a platform other than Linux. Use a Linux holder for vpn_mode = "namespace".

### "The namespace helper for 'campus' did not start. See LOG."

For `helper-timeout`, TunnelHolder waited ten seconds for the helper after confirming OpenConnect was running, then rolled back the start. Check that the holder has OpenConnect 8.20 or newer, which supplies the VPN process ID the helper needs. Read the log at the printed path on the holder. Rerun [the namespace test](holders.md#check-the-holder) there under the account that runs the VPN, then run `th doctor` from the client.

### "Tunnel 'campus' is running in system mode on this holder."

For `tunnel-other-mode`, the running VPN uses a different mode from the holder's current configuration. The message names its running mode. From the client, stop that tunnel on the affected holder. Then reinstall its aliases with `th ssh install` and start it again in the configured mode.

```sh
th tunnel down campus --on office
```

### "Tunnel 'campus' is not running on this holder."

The relay found no live tunnel and helper to use, or could not join the helper's namespace. From the client, run `th tunnel status campus` and `th doctor` to check its state and prerequisites. Start the VPN with `th tunnel up campus --on office` once the holder is ready, then retry the alias.

### "Tunnel 'campus' has a process identity mismatch. Inspect PATH."

The relay cannot verify that the recorded process is the tunnel it should use. Inspect the path printed in the message on the holder. Check the tunnel from the client with `th tunnel status campus` before taking action.

### "Tunnel 'campus' runs in system mode on this holder."

The relay alias requires a namespace-mode VPN. If you intended to use namespace mode, run `th tunnel down campus --on office` on the client, then start it again with the holder in namespace mode. If you intended system mode, reinstall the SSH aliases from the current client configuration with `th ssh install`.

### "Host 'login.example.edu' is not carried by tunnel 'campus'."

The relay could not find the host in the running tunnel's host list. On the client, confirm the host is configured for this tunnel and holder. After saving and checking the configuration, [restart OpenVPN with down and up](tunnels.md#recover-or-restart-openvpn). For AnyConnect or GlobalProtect, replace the tunnel from the client with the command below. Complete sign-in, then retry the alias.

```sh
th tunnel up campus --on office --replace
```

### "Tunnel 'campus' stopped."

The namespace helper exited during the relay connection. Check `th tunnel status campus` from the client and inspect the tunnel log on the holder. If the holder is ready and the VPN is down, start it again with `th tunnel up campus --on office`, then reconnect.

### "Cannot connect to login.example.edu:22 through tunnel 'campus'."

The relay could not reach the destination port at any IPv4 address recorded for the host when the VPN started. From the client, check `th tunnel status campus` and `th check cluster-office --no-login`. If the host's IPv4 address changed, [restart OpenVPN with down and up](tunnels.md#recover-or-restart-openvpn) or replace an AnyConnect or GlobalProtect VPN with `th tunnel up campus --on office --replace` to resolve the name again.

### Invalid relay arguments

The relay rejects invalid holder or tunnel names, a host containing a line break (`HOST must be text without a line break.`), or a port outside the allowed range (`PORT must be an integer from 1 to 65535.`) with `invalid-agent-input`. On the client, run `th config check` and `th ssh check` to find a bad setting or a stale alias. After correcting the configuration, regenerate the alias with `th ssh install`.

### The VPN ends when the starting SSH session closes

If the start appeared to succeed but the tunnel ends with the SSH session that started it, ask the holder administrator whether logind applies `KillUserProcesses=yes` to your account. That policy stops processes in the ending session, including TunnelHolder's VPN. Lingering keeps the user service manager alive, so it does not help the VPN survive. Use a supported holder whose login policy lets the tunnel continue after logout. [logind session cleanup](https://man7.org/linux/man-pages/man5/logind.conf.5.html)

## Sign-in and VPN connectivity

### AnyConnect opens a password form or the window fails to render

For a legacy password form, use the [AnyConnect provider options](tunnels.md#cisco-anyconnect). On a graphical Linux client, run `th doctor` if the window fails to open. If Qt reports that its `xcb` plugin cannot find its cursor library, install it on a Debian-family client. Then retry the VPN start.

```sh
sudo apt install libxcb-cursor0
```

If you started a standalone helper and it stalls at a keyring, fails to create an OpenGL context or reports `Too many arguments`, cancel it and use `th tunnel up campus` from the client. TunnelHolder uses authentication-only mode and configures Qt and keyring handling for the helper.

### GlobalProtect reports a TLS or video-driver error

For an unsafe legacy renegotiation error, set `legacy_tls = true` in the GlobalProtect tunnel's configuration. Avoid `gp-saml-gui --allow-insecure-crypto`, which can cause certificate verification to fail with the helper's SSL context. For an unexpected certificate or hostname, verify the endpoint and its trust chain before trying again. If WebKit reports video-driver errors but renders the window, finish sign-in. If the window stays blank, check the helper and its WebKitGTK dependencies on the Linux client with `th doctor`. [gp-saml-gui certificate verification issue](https://github.com/dlenski/gp-saml-gui/issues/116)

### "Could not start 'NAME' on 'HOLDER' (exit N)."

TunnelHolder prints this when the holder session ended without a message of its own, for example when `ssh` exits with status 255 because the connection to the holder failed or dropped. `ssh` prints its own line above it. On the client, run `th holder status vm` to confirm the holder is reachable and `th tunnel status campus` to see whether a tunnel is still running. If the VPN process started and then exited, check its log on the holder.

### "No TCP response from" or "Connection refused by"

The tunnel is up, but the named destination did not accept a connection. Another destination that answers, or a refusal, shows that the tunnel carries traffic, so check the server rather than signing in again. It may be down for maintenance, or it may have a new address. If the destination is configured by IPv4 address, compare it with the address its administrator publishes, update the configuration on the computer where you run `th` and then [renew the VPN](tunnels.md#renew-a-vpn-or-restore-a-route).

To keep `th check` passing while a server you do not depend on is unreachable, set `optional = true` in its `[destination.NAME]`.

### "traffic not confirmed"

No destination on this tunnel answered. That happens when the servers are down or have moved, and also when the VPN stopped passing traffic.

If the first line says `degraded` and a `VPN DNS` line says `no response`, the VPN itself stopped: check the holder's network, then renew the VPN. After sleep or a network change, wait a minute first, because the VPN can reconnect on its own.

With `up`, TunnelHolder has no further evidence. This is the case in system mode, for OpenVPN and for a VPN whose DNS servers do not answer your account. To tell the causes apart:

1. Ask whether the servers are down, or try them from another computer on that network.
2. If you know another server behind the VPN that should answer, [add it as a destination](configuration.md#add-a-destination), renew the VPN and run `th tunnel status campus` again. One answer confirms the tunnel.
3. If servers that should be running stay silent, renew the VPN with `--replace` for AnyConnect or GlobalProtect, or [restart OpenVPN](tunnels.md#recover-or-restart-openvpn).

### TCP answers but the VPN is degraded

A system-mode VPN routes the IPv4 addresses the holder found at startup. If DNS returns a different address later, the port may answer over the holder's ordinary connection. Before connecting, run `th tunnel status campus` with your tunnel name and confirm that the tunnel is `up` and the destination uses its interface. A passing check does not refresh routes or determine which address a later connection will use. If the address changed, [restart OpenVPN](tunnels.md#recover-or-restart-openvpn) or [renew AnyConnect or GlobalProtect](tunnels.md#renew-a-vpn-or-restore-a-route) and check again.

### The destination port times out

From the client, check `th tunnel status campus`. If the VPN is up but cannot reach a destination, run `th doctor`. Check that the VPN was started with that destination configured. In namespace mode, use the [relay connectivity check](#cannot-connect-to-loginexampleedu22-through-tunnel-campus) from the client. For AnyConnect or GlobalProtect in system mode, check that `dig` is available on the holder. On a Debian-family system-mode holder, install it there if needed.

```sh
sudo apt install bind9-dnsutils
```

For a managed Lima holder, run `th holder provision vm` from the Mac instead. After fixing the dependency or restoring the uplink, follow [VPN renewal and recovery](tunnels.md#renew-a-vpn-or-restore-a-route) to renew the VPN and reach the destination.

## OpenVPN

### `openvpn-config`

A profile or a referenced file could not be read, or the profile contains a directive TunnelHolder cannot use. On the client, open the reported path and check the named line. Keep the original as a backup and edit a copy, then point the tunnel's `config` at the copy. Remove local scripts, plugins, DNS and route settings that the error identifies. Add intended hosts as destinations or `extra_hosts`. Replace the entire `auth-user-pass FILE` line or inline `<auth-user-pass>` block with just `auth-user-pass` to use terminal prompts or a password command. If a file needs an unsupported feature or fails after these changes, ask the provider or administrator for a compatible client profile. Rerun `th config check` before retrying. [OpenVPN profile checks](configuration.md#openvpn-file)

### `password-command`

The command could not run, exited unsuccessfully or did not return a usable first line. On the client, verify the executable, arguments and password-store entry in the tunnel's configuration. Check the command in a private terminal because it may print the password. If a background lookup fails, verify that the store can be queried without a prompt in the helper's environment. To type the password instead, remove `password_command`, run `th config check` and start the tunnel again. [Password command setup](tunnels.md#use-a-password-command-or-a-one-time-code)

### `no-terminal`

Run the same start from a terminal on the client. With a profile that requires only a username and password, `user` and a working `password_command` can avoid the prompts. If the file uses a static challenge, answer its one-time-code prompt in the terminal even if both settings are present.

### `vpn-auth-failed` or `AUTH_FAILED`

Check that you are using the provider's service username and service password when it issues them. For NordVPN, follow the [service credential steps](tunnels.md#openvpn). If the profile asks for a code, check that it is current and enter it once. Start the tunnel from the client after correcting the credentials. If `AUTH_FAILED` appears later in the holder's OpenVPN log, check `th tunnel status vpn` on the client. A server can refuse an expired code or session token. If the tunnel is still running, follow [password helper recovery](tunnels.md#recover-or-restart-openvpn). If it is down, start it again.

### `connect-timeout`

Read the OpenVPN log at the holder path printed in the error. Check that the holder can reach the profile's VPN servers over its uplink using the configured port and transport. On the client, run `th tunnel status vpn` to check whether cleanup completed. If it still shows the tunnel or the start reported a cleanup error, follow [the sudo and cleanup steps](tunnels.md#openvpn-start-and-sudo). Retry from the client once the server is reachable.

### `route-loop`

A configured destination or `extra_hosts` entry resolves to the address of a VPN server. A system-mode route for that address would send OpenVPN's own connection into the tunnel. On the client, remove that address from the hosts the tunnel routes, choose a different destination address or use [namespace mode](holders.md#linux-holder-without-root), which keeps the VPN server's connection outside the namespace. Run `th config check` after editing and retry.

### `route-conflict`

OpenVPN in system mode refuses a conflicting existing route and preserves any preexisting /32 host route. The message may say an address `already has a host route` or `already routes through` another interface. On the holder, inspect the exact route, substituting the address from the error. The first command prints an existing /32 route if present. The second shows the effective route.

```sh
ip -4 route show 192.0.2.10/32
ip -4 route get 192.0.2.10
```

If another TunnelHolder tunnel owns the route and its users are ready to disconnect, stop that tunnel from the client with `th tunnel down NAME --on HOLDER`. Check the route again before retrying. For a route you need to keep, use a different destination address, a different holder or [namespace mode](holders.md#linux-holder-without-root). Ask the holder administrator if the route's purpose is unclear.

### `openvpn-version`

Run `th doctor` on the client to check the holder's OpenVPN version. If a start fails with `openvpn-version`, the error shows both the version and the executable path. TunnelHolder needs OpenVPN 2.6 or newer. These older repositories need a newer package.

| Holder system | Default version | Where to get a compatible version |
| --- | --- | --- |
| Ubuntu 22.04 | 2.5.11 | Ubuntu's `jammy-backports`, where enabled |
| EPEL 8 | 2.4.x | A distribution-compatible package from your administrator or a newer holder |
| EPEL 9 | 2.5.11 | A distribution-compatible package from your administrator or a newer holder |

On an Ubuntu 22.04 system-mode holder with `jammy-backports` enabled, install from it. Check that the selected executable now reports at least 2.6.

```sh
sudo apt install -t jammy-backports openvpn
/usr/sbin/openvpn --version
```

System mode searches `/usr/sbin`, `/usr/local/sbin` and `/usr/bin` before `PATH`. Replace or upgrade an older system package with a compatible one for that release. In namespace mode only, an [OpenVPN copy under `~/.local/bin`](holders.md#find-or-install-openvpn) takes priority over the system paths. After installation, rerun `th doctor` from the client and retry the start once it finds a compatible version.

### `openvpn-replace`

A running OpenVPN tunnel refuses `--replace`. OpenVPN checks the login after launch. Close destination sessions, then [stop and start it from the client](tunnels.md#recover-or-restart-openvpn).

### An older `cipher` setting causes a TLS or data cipher error

Check the holder's OpenVPN log for a cipher negotiation error. Get a current profile from the provider first. If the administrator confirms that the server uses a legacy static cipher without negotiation, set `data-ciphers-fallback` to that confirmed cipher in a copy of the client profile. A legacy `cipher` line alone may not select it in OpenVPN 2.6. Keep server certificate and name verification enabled. On the client, point the tunnel's `config` at the copy, run `th config check` and restart the tunnel. [OpenVPN 2.6 manual on data ciphers](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual.html)

## VM and uplink

### Management SSH works after suspend, but the guest cannot reach the Internet

For a managed Lima guest, follow [Restore a managed Lima guest after sleep](#restore-a-managed-lima-guest-after-sleep).

On other guests, check the default route, IPv4 name resolution and access to a known HTTPS host. If the guest uses NetworkManager, find the WAN profile with `nmcli connection show --active` and reactivate it with `sudo nmcli connection up "WAN-PROFILE"` after substituting its name. Check the default route and Internet access again, then check the tunnel from the client.

### Restore a managed Lima guest after sleep

After sleep or a Wi-Fi change, the management SSH alias can still work while a [manual Wi-Fi bridge](holders.md#nat-and-a-manual-wi-fi-bridge) holds its old IPv4 address, default route and DNS. Tailscale can report `Running` alongside sign-in or control errors, or show an IPv6 error as its last failure. The steps use the [full example](../examples/config.toml). Substitute your holder, tunnel, destination alias and actual guest interface names.

1. From the Mac, verify the holder, note the Mac's UTC time and open the management shell.

   ```sh
   th holder status vm
   date -u
   ssh vm
   ```

   In the guest, compare the clock with the Mac and check the addresses, IPv4 default routes, DNS and gateway neighbors against the expected uplink. Compare a manual bridge's address and gateway with the Mac's current Wi-Fi network. Look for a subnet from the previous network or a gateway neighbor that stays `FAILED` or `INCOMPLETE` while DNS or IPv4 connectivity also fails. Treat a missed ping as one clue alongside these checks.

   ```sh
   date -u
   ip -4 addr show
   ip -4 route show default
   cat /etc/resolv.conf
   ip -4 neigh show
   ```

   Finish time-sensitive work before restoring connectivity or requesting fresh measurements. The guest clock can jump forward or backward automatically.

2. If you confirm that the manual bridge is stale or blocked and VZ NAT is available as a healthy fallback, release only the bridge's IPv4 lease to preserve working IPv6 connectivity. NAT traffic can follow the Mac's VPN and network policy.

   - If you enabled [automatic bridge recovery](holders.md#automatic-bridge-fallback-and-recovery) and want to keep the bridge lease released, run `sudo rc-service tunnelholder-bridge stop` in the guest first.
   - Keep the loopback management connection open. In this example, run `sudo dhcpcd -4 -k lima1` inside the guest and verify that the preferred IPv4 default now uses `lima0`.
   - Use `curl -4` with a known HTTPS URL to check DNS and IPv4 connectivity. A certificate date error after connecting can point to the guest clock.
   - To try bridging again on a network where it is permitted, run `sudo dhcpcd -n lima1` in the guest to refresh all configured protocols, then recheck routing and DNS. This lets the guest learn new IPv6 prefixes.

3. Once network access is working, check the guest clock.

   - For an older guest, [upgrade the clients that use it](holders.md#update-holders-after-a-client-upgrade), then run `th holder provision vm` on the Mac to apply the clock policy, even if chrony is already installed.
   - If chronyd fails to restart during provisioning, fix the reported error and run `th holder provision vm` again on the Mac. This retries the restart and checks the service status.
   - In the guest, look for a selected source marked `*` in `sudo chronyc sources` and a recent reference time and normal leap status in `sudo chronyc tracking`. Compare `date -u` on the guest and Mac.
   - If the clock is still off or the readings are stale, run `sudo chronyc burst 4/4` in the guest. Wait a few seconds, then repeat the source, tracking and UTC checks.
   - Consider a reset only if connectivity works, the Mac confirms a large UTC error and invalid pre-sleep measurements still prevent synchronization. Look for fresh offsets consistent with that error alongside stale readings.
     - Run `sudo chronyc reset sources` to discard measurement history. This temporarily leaves chronyd unsynchronized.
     - Run `sudo chronyc burst 4/4` again, wait a few seconds and repeat the checks. Selecting a reliable source can take longer.
   - If a fresh, selected source and normal leap status confirm synchronization but the clock is still far off, check that `System time` in tracking shows a remaining correction consistent with the Mac's UTC. Only then run `sudo chronyc makestep` once to apply that correction and repeat the checks.

4. In a Mac terminal, check the tunnel and destination.

   ```sh
   th tunnel status tailnet
   th check office-vm --no-login
   ```

   If Tailscale still cannot reach its control server after the network and clock recover, restart it as a last resort with `sudo rc-service tailscale restart` in the guest. This interrupts tailnet sessions. Repeat both client checks once the service is back up.

### A bridged VM rejects the saved network interface

On the Mac, use `networksetup -listnetworkserviceorder` and `ifconfig` to find an active interface. Select it in the stopped VM's bridge settings and keep the management forward bound to loopback. If hidden startup stalls, start the VM visibly in the hypervisor. Check management SSH from the Mac once the guest boots.

### A hand-built VM uses its management NIC for the default route

On the guest console, check active profiles with `nmcli -f NAME,UUID,DEVICE connection show --active`. Disable autoconnect for the competing management DHCP profile and activate your intended management profile with `ipv4.never-default yes` and `ipv4.ignore-auto-dns yes`. Check `ip -4 route show default` on the guest and test management SSH from the client. See [Build your own VM](holders.md#build-your-own-vm).

### Package downloads fail on the guest

On the guest, check `ip -4 route show default` and use `getent ahostsv4` with your mirror's hostname. Compare `curl -4` and `curl -6` against its HTTPS URL. Fix WAN routing or DNS before changing package sources. If APT reports a missing `cdrom:` source, disable the installer-media entry after configuring your distribution repositories.

### The Lima guest presents a changed host key

On the Mac, confirm the new key through Lima's guest console before repinning it.

```sh
limactl shell th-vm cat /etc/ssh/ssh_host_ed25519_key.pub
```

Managed creation pins the key automatically. After an intentional rebuild outside TunnelHolder, replace only the verified entry in `~/.ssh/tunnelholder/known_hosts_vm`. If the key changes on every reboot, verify that the guest's `/etc/cloud/cloud.cfg.d/99-tunnelholder-hostkeys.cfg` contains `ssh_deletekeys: false`. Once the verified key is pinned, make a fresh management connection from the Mac.

```sh
ssh -S none -o ControlMaster=no vm true
```

## Tailnet connectivity

### "Tailscale did not become ready." or the holder needs enrollment

If this follows sleep or a network change on managed Lima, [check the guest's uplink and clock](#restore-a-managed-lima-guest-after-sleep) first.

For a managed Lima VM, run `th tunnel up tailnet --on vm` from the client and follow the enrollment or approval prompt if one appears. If you manage the existing holder, check `tailscale status` on that holder. On a Debian-family holder with a stopped daemon, run `sudo systemctl restart tailscaled` on the holder. Follow the enrollment command printed by `th tunnel up tailnet --on office` if it needs a login. Check the intended route from the client using the configured alias, for example `th check office-vm --no-login`.

### Peers disappear after sleep or a network change

On a managed Lima guest, follow [Restore a managed Lima guest after sleep](#restore-a-managed-lima-guest-after-sleep). For other holders, check the holder's default route and DNS, restore its uplink and check `th tunnel status tailnet` from the client before retrying enrollment or reopening a shared connection.

### The tailnet path is relayed or a transfer stalls

Use [Tailscale's route checks](tunnels.md#tailscale) to compare UDP connectivity at each end. A relay can still carry SSH. See [holder networking](holders.md#nat-and-a-manual-wi-fi-bridge) for VZ NAT and manual bridging.

If transfers stall, check for sleep or changes to the uplink. On a Mac, compare `pmset -g log` with the stall times. To compare a bounded transfer over the same uplink, run the following from the Mac. A complete transfer reports `8388608` bytes.

```sh
caffeinate -i ssh -T -S none -o ControlMaster=no -o Compression=no office-vm 'head -c 8388608 /dev/zero' | wc -c
```

## SSH authentication and sessions

### Broken pipe after a VPN restart

A shared connection left over from a restarted or replaced VPN may print `mux_client_request_session: read from master failed: Broken pipe` once, then connect normally. To close a shared connection for an installed alias ahead of time, run `th master down cluster-office` on the client before restarting the VPN.

### "ALIAS: no open shared connection was found."

`th check` prints this on a `connections` line for the first route of a destination with `master = true` when that route's shared connection is closed, for example after sleep, a network change or a restart. The VPN and the destination port can still be fine. On the client, open the connection, using the alias from the message.

```sh
th master up cluster-vm
```

If that fails, or the VPN or key also needs attention, follow [VPN renewal and recovery](tunnels.md#renew-a-vpn-or-restore-a-route). Then rerun `th check cluster-vm --no-login` from the client.

### The port answers, but a fresh login fails

If the destination sets `master = true`, its first route also needs an open shared connection: a closed one fails the check with ["ALIAS: no open shared connection was found."](#alias-no-open-shared-connection-was-found), and a dead one makes `ssh` hang. Reopen it as [VPN renewal and recovery](tunnels.md#renew-a-vpn-or-restore-a-route) shows.

Otherwise, on the client, verify the alias with `th ssh check` and inspect the effective settings with `ssh -G cluster-vm`. If the route names a key, check it with `th key status lab` and authorize it with `th key unlock lab` if needed. Check that the destination account authorizes the public key, then retry `th check cluster-vm` from your client.

### "Session open refused by peer"

On the client, use `th master status cluster-vm` to check the shared connection, then try `ssh -S none -o ControlMaster=no cluster-vm` to see whether a fresh connection works. The server can cap the number of sessions on one shared connection via `MaxSessions`. Once other sessions can be interrupted, close the connection with `th master down cluster-vm`. Reopen it from the client with `th master up cluster-vm` and try `ssh cluster-vm` again.
