# Configuration

TunnelHolder reads one TOML file on the client. Set `TUNNELHOLDER_CONFIG` to choose a different file. Otherwise it uses `tunnelholder/config.toml` under an absolute `XDG_CONFIG_HOME` or `~/.config` by default. Keep passwords, cookies, and MFA secrets out of the file. A remote holder gets the validated definition on each start and keeps a record of the running tunnel.

On the client, create a commented example at the selected path if the file is absent. The command prints the path. Edit that file for your setup.

```sh
th config init
```

After editing, run `th config check` to find unknown fields, invalid values, broken references, alias collisions, route loops and OpenVPN profile errors. Run `th config show` to print the effective configuration with defaults. See the [full example](../examples/config.toml), [SSH holder example](../examples/ssh-holder.toml), [Linux workstation example](../examples/local-holder.toml), [namespace holder example](../examples/namespace-holder.toml) or [OpenVPN example](../examples/openvpn.toml).

## Fields and defaults

Replace `NAME` with a name that starts with a lower-case letter and uses lower-case letters, digits and hyphens. Tunnel names have at most 12 characters. Other configuration names have at most 32. A duration is a positive whole number followed by `s`, `m`, `h`, `d` or `w`. Memory and disk sizes use positive whole `MiB` or `GiB`. A required field has no default unless the table gives a conditional one.

| Table | Field | Kinds | Required | Default | Meaning |
| --- | --- | --- | --- | --- | --- |
| Top level | `default_holder` | All | when more than one holder | The only holder, if present | Holder used when the command omits `--on` or the holder name. |
| `[holder.NAME]` | `kind` | All | yes | Unset | `"lima"`, `"ssh"` or `"local"`. |
| `[holder.NAME]` | `cpus` | `lima` | no | `1` | Number of virtual CPUs. |
| `[holder.NAME]` | `memory` | `lima` | no | `"1GiB"` | Guest memory. |
| `[holder.NAME]` | `disk` | `lima` | no | `"4GiB"` | Guest disk size. |
| `[holder.NAME]` | `ssh_port` | `lima` | no | `2223` | Loopback management port. Use a distinct port per Lima holder. |
| `[holder.NAME]` | `network` | `lima` | no | `"user"` | User-mode NAT or `"vz-nat"` on a Mac. |
| `[holder.NAME]` | `start_timeout` | `lima` | no | `"90s"` | Time budget for lifecycle operations and Tailscale readiness. |
| `[holder.NAME]` | `ssh` | `ssh` | yes | Unset | SSH alias or `user@host`. For a custom port, set `Port` on an alias in your SSH config and use that alias here. |
| `[holder.NAME]` | `vpn_mode` | `lima`, `ssh`, `local` | no | `"system"` | `"system"` installs VPN host routes in the holder's routing table. `"namespace"` runs the VPN without root in a private network namespace on a Linux holder. |
| `[tunnel.NAME]` | `kind` | All | yes | Unset | `"anyconnect"`, `"globalprotect"`, `"openvpn"` or `"tailscale"`. |
| `[tunnel.NAME]` | `server` | `anyconnect`, `globalprotect` | yes | Unset | VPN host name. AnyConnect also accepts an HTTPS URL with a group path. |
| `[tunnel.NAME]` | `user` | `globalprotect`, `openvpn` | no | Unset | For GlobalProtect, the expected account. A different login produces a warning. For OpenVPN, the username sent. If omitted, the client asks in the terminal. |
| `[tunnel.NAME]` | `config` | `openvpn` | yes | Unset | Path to the client's `.ovpn` file. Use an absolute path or one starting with `~/`. |
| `[tunnel.NAME]` | `password_command` | `openvpn` | no | Unset | An array of command arguments run on the client without a shell. The first line of output is the password. |
| `[tunnel.NAME]` | `credentials` | `openvpn` | no | `"client"` | With `"client"`, the holder keeps no copy and a client helper answers password prompts. With `"holder"`, OpenVPN on the holder keeps the password in memory while the tunnel runs. |
| `[tunnel.NAME]` | `interface` | `anyconnect`, `globalprotect`, `openvpn` | no | `th-NAME` | Linux interface name of at most 15 characters. |
| `[tunnel.NAME]` | `extra_hosts` | `anyconnect`, `globalprotect`, `openvpn` | no | `[]` | Additional IPv4 addresses or host names to route through this VPN. |
| `[tunnel.NAME]` | `client_version` | `anyconnect` | no | Unset | Version OpenConnect presents to a server that expects a recognized AnyConnect client. |
| `[tunnel.NAME]` | `entry` | `globalprotect` | no | `"portal"` | Use `"gateway"` when the gateway requires its own login. |
| `[tunnel.NAME]` | `client_os` | `globalprotect` | no | `"linux"` | Identity to present to the service. Choices are `"linux"`, `"windows"` and `"mac"`. |
| `[tunnel.NAME]` | `legacy_tls` | `globalprotect` | no | `false` | Enable legacy server-connect compatibility for the affected processes. |
| `[tunnel.NAME]` | `device` | `tailscale` | no | `"{client}-{holder}"` | Enrollment name. `{client}` is the lower-case short host name with unsupported characters replaced by hyphens. `{holder}` is the configured holder name. |
| `[tunnel.NAME]` | `udp_port` | `tailscale` | no | `41641` | Tailscale's listening UDP port in a Lima guest. |
| `[destination.NAME]` | `host` | All | yes | Unset | Destination host name or IPv4 address. |
| `[destination.NAME]` | `user` | All | no | Unset | SSH login user. OpenSSH chooses its normal user when omitted. |
| `[destination.NAME]` | `port` | All | no | `22` | SSH port and destination TCP probe port. |
| `[destination.NAME]` | `tunnel` | All | no | Unset | Name of the tunnel that carries this destination on its holders. |
| `[destination.NAME]` | `routes` | All | no | `["direct"]` without a tunnel, otherwise `[default_holder]` | Ordered list of `"direct"` and holder names. |
| `[destination.NAME]` | `key` | All | no | Unset | Name of a `[key.NAME]` table. |
| `[destination.NAME]` | `master` | All | no | `false` | Open this destination's first route with `th master up` without arguments. |
| `[destination.NAME]` | `optional` | All | no | `false` | Let `th check` warn about this server without failing when it does not answer or refuses the login. Its tunnel, route, SSH alias and key are still required. |
| `[destination.NAME]` | `persist` | All | no | From `[ssh].persist` | Idle lifetime of the route's shared SSH connection. |
| `[key.NAME]` | `file` | All | yes | Unset | Private key path. The public key uses the same path plus `.pub`. |
| `[key.NAME]` | `lifetime` | All | no | `"7d"` | Time the agent authorizes the key after unlock. |
| `[ssh]` | `persist` | All | no | `"12h"` | Default idle lifetime for shared connections. |
| `[ssh]` | `alive_interval` | All | no | `60` | Seconds between SSH keep-alive messages. |
| `[ssh]` | `alive_count` | All | no | `10` | Unanswered keep-alives allowed before SSH disconnects. |
| `[ssh]` | `identity_agent` | All | no | Unset | SSH agent socket for destinations that name a key. Accepts OpenSSH tokens such as `%i`. |

Use ports from 1 to 65535 and durations of at most 2,147,483,647 seconds. Give `file` an absolute path or one starting with `~/`. SSH targets used as holders take a single alias or `user@host` without a URI scheme, port or comma. A holder is expected to run a tunnel when a destination names that tunnel and includes the holder in `routes`. Each holder can have at most one expected Tailscale tunnel.

## VPN mode

Set `vpn_mode = "namespace"` in the holder's table to run AnyConnect, GlobalProtect and OpenVPN in private network namespaces. Use the setup for a [managed Lima holder](holders.md#namespace-mode-on-lima) or an [SSH or local Linux holder](holders.md#linux-holder-without-root). Tailscale uses the holder's own network in either mode. On a client other than Linux, `th config check` rejects namespace mode on a `local` holder with `invalid-value` and the message `must be "system" on a client that is not Linux`.

System mode adds host routes to the holder's routing table. Every account on the holder uses those routes while the tunnel is up. Configured AnyConnect and GlobalProtect hostnames that need the VPN's DNS also get [temporary entries in the holder's hosts file](tunnels.md#vpn-only-hostnames). Use namespace mode when other accounts should have separate routing.

VPN destinations through a namespace-mode holder get generated aliases with a `ProxyCommand` that runs the SSH relay. Only SSH through those aliases uses the VPN. An ordinary shell or job on the holder uses the holder's network. The VPN routes to `extra_hosts` also live inside the namespace and are reachable only through the relay. To open SSH to one of them, configure it as a destination and install its alias.

## OpenVPN file

Set `kind = "openvpn"` and point `config` to a client profile, for example `config = "~/vpn/office.ovpn"`. Keep any referenced certificate and key files with it at the paths the profile names. TunnelHolder reads them relative to the profile's directory unless their paths are absolute, and sends the holder rewritten profile contents with those files embedded. The `config` path and `password_command` stay on the client.

Run `th config check` on the client after changing a profile. It reads every OpenVPN profile and reports the file and line for a rejected option when available. A start reads the profile for that tunnel. Status and stop still work if the file is moved. For supported profiles and credential options, see [OpenVPN](tunnels.md#openvpn).

## Add a destination

On the client, add a new `[destination.store]` with its SSH address and login details. To reach it through the existing campus VPN on `vm`, set `tunnel = "campus"` and `routes = ["vm"]`. This creates the alias `store-vm`. Check the edited file with `th config check`, then install the new alias with `th ssh install`.

If you added a VPN destination, [renew the running VPN](tunnels.md#renew-a-vpn-or-restore-a-route) so it installs the route to the new host. For an OpenVPN tunnel, use [down and up](tunnels.md#recover-or-restart-openvpn). For AnyConnect or GlobalProtect such as `campus` on `vm`, run the following on the client and complete the new sign-in. A new tailnet destination can proceed directly to the check after alias installation.

```sh
th tunnel up campus --on vm --replace
```

Check the new route from the client. For a first interactive login, use `th check store-vm --no-login` and then `ssh store-vm` once the check passes. If non-interactive authentication is already set up, run `th check store-vm` to check that login too.

## Provider options

See [AnyConnect](tunnels.md#cisco-anyconnect), [GlobalProtect](tunnels.md#palo-alto-globalprotect) or [OpenVPN](tunnels.md#openvpn) for provider options.
