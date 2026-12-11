# Troubleshooting

Run `th status` from the client to see the state of your holders, tunnels and SSH routes. Run `th doctor` when you suspect a missing dependency, and apply each fix on the machine its output names.

## "PATH: configuration file is missing"

A client session with a different absolute `XDG_CONFIG_HOME`, such as a remote desktop session, can look for a different `tunnelholder/config.toml`. Set `TUNNELHOLDER_CONFIG` in that session to the full path of your existing `config.toml`, or link the `tunnelholder` directory under that session's `XDG_CONFIG_HOME` to your usual configuration directory. Run `th config check` on the client to verify the path.

## VPN start messages

### "Run this command from a client with a desktop."

On a Linux client, open a graphical terminal with `DISPLAY` or `WAYLAND_DISPLAY` set and [start the VPN again](tunnels.md#start-a-vpn). This applies to a Linux client using a separate holder as well.

### "Cannot ask holder 'office' (exit 255)."

On the client, test the management SSH target with the hostname command from [Existing Linux holder](holders.md#prepare-the-holder). If the holder is a Lima guest, check `th holder status vm` and start it if it is stopped. Retry the VPN from the client once management access works.

### "VPN tunnel 'campus' routes no hosts through 'vm'."

On the client, set a destination to use `tunnel = "campus"` and `routes = ["vm"]`, or add the intended host to the tunnel's `extra_hosts`. Run `th config check` and retry the VPN start.

### "Cannot resolve 'login.example.edu' to IPv4 on the holder."

The holder looks up each routed name before sign-in, so the name must resolve without the VPN. Check the name in the destination's `host` or the tunnel's `extra_hosts`. On the holder, check whether it can resolve the configured hostname. For a namespace-mode holder with `getent` installed, use `getent ahostsv4 login.example.edu`. For a holder with `dig`, use the lookup below. Expect at least one IPv4 address.

```sh
dig +short login.example.edu A
```

If the holder is a Lima guest named `vm`, use `ssh vm` from the Mac to open its shell for this check.

If the name resolves only inside the VPN, use the server's IPv4 address in its place: in the client's configuration, set the destination's `host`, or the `extra_hosts` entry, to that address, which your administrator can give you. The alias, route and port probe then use the address. On the client, run `th config check`. If you installed the aliases, run `th ssh install` again. If you use a separate file, [render it again](ssh.md#use-aliases-without-installing-them).

Once each routed name resolves on the holder or is an address, retry the VPN start from your client.

### "Interface 'th-campus' already exists without a matching record for 'campus'." or "login.example.edu (192.0.2.10) already routes through 'th-lab'."

Check which VPN owns the interface and host route. On the client, run `th tunnel status campus` and `th tunnel status lab`. If you intended to use both tunnels, give them distinct interfaces and separate their routed hosts. Edit the destination assignments or `extra_hosts`, run `th config check` and replace the affected running tunnel before starting the other one. If TunnelHolder cannot identify the existing interface, inspect it on the holder before changing routes.

### "Sudo failed. Nothing was changed." or "The holder did not become ready for login."

If the terminal asks for a password, use the holder account's password. If you finished signing in and then saw the sudo error, the holder's sudo authorization may have expired during login. Retry from the client and complete sign-in within the authorization window. If readiness still fails, run `th doctor` on the client and check any preceding message.

On an existing holder in system mode, open a shell under the management account and confirm that sudo can validate that account.

```sh
sudo -v
```

On a managed Lima guest, sudo is passwordless. From the Mac, confirm management access with `th holder status vm`, then run `th holder provision vm` if its VPN tools need repair. Retry the start from the client after the holder is ready.

### "The login helper failed or the login window was closed."

On the client, run `th doctor` if the sign-in window never opened. For GlobalProtect on your Mac, check that you [installed the macos extra](tunnels.md#palo-alto-globalprotect). For graphical Linux, check the sign-in helper for your provider, then retry.

### "The login window was closed." or "Tunnel start interrupted."

Run `th tunnel status campus` on the client. If you cancelled before submitting a valid result, a previously running VPN stays up. To try again, [start or renew the VPN](tunnels.md#renew-a-vpn-or-restore-a-route) and finish sign-in before closing the window.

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

### "has a process identity mismatch", "Could not stop" or "remains without a matching tunnel process"

On the holder, inspect the process, interface or record named in the message before changing anything. On the client, use `th tunnel status campus` to see what TunnelHolder can verify. If replacement reports that the previous tunnel was stopped, check the current state before trying to connect again.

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

The relay could not find the host in the running tunnel's host list. On the client, confirm the host is configured for this tunnel and holder. After saving and checking the configuration, replace the tunnel from the client and complete sign-in. Then retry the alias.

```sh
th tunnel up campus --on office --replace
```

### "Tunnel 'campus' stopped."

The namespace helper exited during the relay connection. Check `th tunnel status campus` from the client and inspect the tunnel log on the holder. If the holder is ready and the VPN is down, start it again with `th tunnel up campus --on office`, then reconnect.

### "Cannot connect to login.example.edu:22 through tunnel 'campus'."

The relay could not reach the destination port at any IPv4 address recorded for the host when the VPN started. From the client, check `th tunnel status campus` and `th check cluster-office --no-login`. If the host's IPv4 address changed, replace the VPN with `th tunnel up campus --on office --replace` to resolve the name again.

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

TunnelHolder prints this when the holder session ended without a message of its own, for example when `ssh` exits with status 255 because the connection to the holder failed or dropped. `ssh` prints its own line above it. On the client, run `th holder status vm` to confirm the holder is reachable and `th tunnel status campus` to see whether a tunnel is still running. If OpenConnect started and then exited, check its log on the holder.

### "Tunnel 'campus' is degraded. No TCP response from"

Check the destination address and port using the steps below. The VPN can still carry traffic for other hosts.

### The destination port times out

From the client, check `th tunnel status campus`. If the VPN is up but cannot reach a destination, run `th doctor`. Check that the VPN was started with that destination configured. In namespace mode, use the [relay connectivity check](#cannot-connect-to-loginexampleedu22-through-tunnel-campus) from the client. In system mode, check that `dig` is available on the holder. On a Debian-family system-mode holder, install it there if needed.

```sh
sudo apt install bind9-dnsutils
```

For a managed Lima holder, run `th holder provision vm` from the Mac instead. After fixing the dependency or restoring the uplink, follow [VPN renewal and recovery](tunnels.md#renew-a-vpn-or-restore-a-route) to renew the VPN and reach the destination.

## VM and uplink

### Management SSH works after suspend, but the guest cannot reach the Internet

On the guest, check the default route, IPv4 name resolution and access to a known HTTPS host. If the guest uses NetworkManager, find the WAN profile with `nmcli connection show --active` and reactivate it with `sudo nmcli connection up "WAN-PROFILE"` after substituting its name. Check the default route and Internet access again, then check the tunnel from the client.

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

For a managed Lima VM, run `th tunnel up tailnet --on vm` from the client and follow the enrollment or approval prompt if one appears. If you manage the existing holder, check `tailscale status` on that holder. On a Debian-family holder with a stopped daemon, run `sudo systemctl restart tailscaled` on the holder. Follow the enrollment command printed by `th tunnel up tailnet --on office` if it needs a login. Check the intended route from the client using the configured alias, for example `th check office-vm --no-login`.

### Peers disappear after sleep or a network change

On the client, run `th holder status vm`. Check the guest's default route and DNS from its shell over `ssh vm`. Restore its uplink, then check `th tunnel status tailnet` from the client before retrying enrollment or reopening a shared connection.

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
