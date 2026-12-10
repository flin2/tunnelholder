# Holders

A holder is the Linux machine that runs the tunnels. Choose one of three kinds:

- [Lima](#lima), `kind = "lima"`: a virtual machine that TunnelHolder creates and manages on your Mac.
- [Existing Linux holder](#existing-linux-holder), `kind = "ssh"`: a Linux machine or VM that your Mac or Linux client already reaches over SSH.
- [Linux workstation as its own holder](#linux-workstation-as-its-own-holder), `kind = "local"`: the Linux computer you work at runs the VPN itself.

## Lima

Follow the [Mac quick start](quick-start.md) to install the client, create the guest and open your first SSH session. The guest requires Lima 2.1.2 or newer. The managed guest uses Alpine 3.23 with one CPU, 1 GiB of RAM and a 4 GiB disk by default. Browser sign-in runs on the client, so a guest with no desktop can hold several tunnels within that budget. The template has no host mounts, forwarded SSH agent, container runtime or inherited proxy environment. The guest user follows Lima's rule. It uses the login name if it matches `[a-z_][a-z0-9_-]*` and differs from `admin`, and otherwise uses `lima`.

The holder `vm` creates a Lima instance named `th-vm`. The alias `vm` reaches its management SSH port on the client's loopback. Create pins the guest's Ed25519 host key, which persists across restarts, then provisions the guest. On the Mac, run `th ssh install` before creating the guest. If it prints an `Include` line to add manually, [add it](ssh.md#install-and-check) now. The first create downloads about 230 MB and can run quietly for several minutes.

```sh
th holder create vm
```

On the Mac, run `th holder status vm` to verify the guest is reachable.

For a stopped guest use `th holder start vm`. `th holder restart vm` disconnects sessions through the holder while the guest restarts. `th holder stop vm` requests a clean shutdown and prints a manual recovery command if the wait times out. `th holder delete vm` asks for confirmation before deleting the VM and its pinned host-key file. Start waits for management SSH and, when a destination expects a tailnet on the holder, for Tailscale. If start reports that enrollment is needed, run `th tunnel up tailnet --on vm` using the configured tunnel name. A VPN needs a fresh sign-in after a guest reboot.

After a client upgrade, run `th holder update vm` to update the holder package if needed and refresh installed Tailscale. If you add a tailnet after VM creation, run `th holder provision vm` first. Provision installs the service and Tailscale when a configured destination expects it on that guest. It likewise installs OpenConnect, `vpn-slice` and `dig` when a destination expects a VPN.

The Tailscale updater downloads the official static build over HTTPS, checks its archive name and SHA-256, and switches both binaries together. An update briefly interrupts Tailscale traffic and keeps management SSH available. A failed service start restores the previous version when one exists. Confirm the route after an update with `th tunnel status tailnet` and `th check office-vm` when using the [full example](../examples/config.toml).

### Start at macOS login

On the Mac, use Lima 2.3.0 or newer for this login startup command. Register Lima's LaunchAgent, which launches the guest when you log in.

```sh
limactl autostart enable --condition=login --keep-alive=true th-vm
```

To load the newly registered agent in your current GUI session, run this separately on the Mac.

```sh
launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/io.lima-vm.autostart.th-vm.plist"
```

On the Mac, check `limactl list th-vm` after logging in again. To disable login startup, run `limactl autostart disable th-vm`.

### Verify the guest firewall

The dedicated `tunnelholder-firewall` OpenRC service accepts SSH on loopback and the management interface and drops it on other interfaces. Leave Alpine's stock `nftables` service disabled when using its default rules, which flush the ruleset and can cut off management SSH. After restarting the guest, run these commands from your Mac to check its firewall and default route over management SSH.

```sh
limactl list th-vm
ssh -t vm 'sudo rc-service tunnelholder-firewall status && sudo nft list table inet tunnelholder'
ssh vm 'ip -4 route show default'
```

## Existing Linux holder

Use this path if your client can already reach a Linux machine over SSH. This example runs AnyConnect on that holder and opens the sign-in window on your client. The holder can be headless.

### Prepare the holder

From your client, open a shell on the holder. Substitute your holder's SSH user and host. Verify its host key against a trusted source if prompted, then sign in.

```sh
ssh alice@office.example.edu
```

In that shell on the existing Linux holder, install the VPN tools under the account you use to manage the holder. It needs Python 3.11 or newer, `ip` (from iproute2) and working `sudo`. The commands below install OpenConnect, the `dig` DNS lookup tool and the `vpn-slice` route helper on Debian-family systems. The last command needs uv on the holder. If the holder has none, install it there with uv's [standalone installer](../README.md#install-on-your-client), then run `exit` and open the holder shell again. If sudo asks for a password, enter the holder account's password.

```sh
sudo apt install openconnect bind9-dnsutils
uv tool install vpn-slice
```

Run `exit` on the holder to return to your client shell. From the client, verify that SSH can run a command and return without leaving a shell open. Use the same holder SSH target. The command prints the holder's hostname.

```sh
ssh alice@office.example.edu hostname
```

### Configure the client

On your client, [install TunnelHolder](../README.md#install-on-your-client) and [the AnyConnect sign-in helper](tunnels.md#cisco-anyconnect). On Linux, use a graphical desktop terminal for VPN sign-in, even with a separate holder.

On the client, run `th config init` and open the printed path in a text editor. Back up an existing file before replacing it. Substitute the printed path in the command below.

```sh
nano "/path/to/config.toml"
```

Paste this TOML, which is also available as the [SSH holder example](../examples/ssh-holder.toml). Set `ssh` to the SSH target you verified. For a custom management port, put the port in an alias in your SSH configuration and use that alias as the target. Set `server` to the VPN endpoint and `host` and `user` to the destination SSH server and account. Keep the host name; if the VPN start below prints `Cannot resolve '...' to IPv4 on the holder.`, [use the server's IPv4 address](troubleshooting.md#cannot-resolve-loginexampleedu-to-ipv4-on-the-holder). Add the destination `port` if it differs from 22. Keep the table names so the commands below match. In nano, press Ctrl-O, Enter and Ctrl-X to save and exit.

```toml
[holder.office]
kind = "ssh"
ssh = "alice@office.example.edu"

[tunnel.campus]
kind = "anyconnect"
server = "vpn.example.edu"

[destination.cluster]
host = "login.example.edu"
user = "alice"
tunnel = "campus"
```

From your client, run `th config check` and proceed once it reports a valid configuration. Then install the alias and provision the holder. If installation prints an `Include` line to add manually, [add it](ssh.md#install-and-check) before provisioning.

```sh
th ssh install
```

From the client, provision the holder and verify it is ready. Provision copies a single executable archive to `~/.local/bin/tunnelholder` on the holder. The TOML stays on the client.

```sh
th holder provision office
th doctor
```

If the doctor reports a missing dependency, apply the fix on the machine it names and rerun it. After a client upgrade, run `th holder update office` from the client to copy the new package.

### Open a destination session through the existing holder

On the client, start the VPN. If sudo prompts in the terminal, enter the holder account's password. Complete sign-in and MFA in the window on your client.

```sh
th tunnel up campus --on office
```

On the client, run `th check cluster-office --no-login`. Once the route and port checks pass, open the SSH session. If SSH prompts, verify the destination host key or sign in with your destination account.

```sh
ssh cluster-office
```

## Linux workstation as its own holder

Use this path when you work on the same Linux machine that will run the VPN. This example uses GlobalProtect and opens an SSH session from the workstation. The workstation keeps its own firewall and default route; TunnelHolder adds the VPN's interface and the host routes for your destinations.

On the workstation, [install TunnelHolder](../README.md#install-on-your-client) and [the Linux GlobalProtect sign-in helper](tunnels.md#linux-client). On a Debian-family workstation install the VPN tools below. The workstation also needs Python 3.11 or newer, `ip` (from iproute2) and working `sudo`. If sudo prompts, enter your workstation account's password.

```sh
sudo apt install openconnect bind9-dnsutils
uv tool install vpn-slice
```

On the workstation, run `th config init` and open the printed path. Back up any existing configuration before replacing it. Substitute the printed path here.

```sh
nano "/path/to/config.toml"
```

Paste this TOML or use the [local example](../examples/local-holder.toml). Set `server` to your GlobalProtect endpoint. The tunnel's `user` is optional: set it to your VPN account to get a warning when a sign-in returns a different account, or delete that line. Set the destination `host` and `user` to your SSH server and account, and add a destination `port` if it differs from 22. Keep the host name; if the VPN start below prints `Cannot resolve '...' to IPv4 on the holder.`, [use the server's IPv4 address](troubleshooting.md#cannot-resolve-loginexampleedu-to-ipv4-on-the-holder). Keep the table names so the commands below match. In nano, press Ctrl-O, Enter and Ctrl-X to save and exit.

```toml
[holder.office]
kind = "local"

[tunnel.lab]
kind = "globalprotect"
server = "gp.example.edu"
user = "alice@example.edu"

[destination.cluster]
host = "login.example.edu"
user = "alice"
tunnel = "lab"
```

On the workstation, run `th config check` and proceed once it reports a valid configuration. Install the SSH alias. If installation prints an `Include` line to add manually, [add it](ssh.md#install-and-check) before continuing.

```sh
th ssh install
```

On the workstation, check the local package and dependencies. Apply any fixes in the output and rerun `th doctor`.

```sh
th holder provision office
th doctor
```

From a terminal in your graphical desktop session on the workstation, start the VPN. The sign-in window opens on this desktop, so a session without a display cannot start the VPN. If sudo prompts, enter your workstation account's password. Complete sign-in and MFA in the login window. A successful start prints the tunnel state and any destination ports that failed to respond.

```sh
th tunnel up lab --on office
```

On the workstation, run `th check cluster-office --no-login`. Once the route and port checks pass, open your SSH session. The alias is the destination name, a hyphen and the holder name. `office` is the name this example gives the workstation as a holder; any name works.

```sh
ssh cluster-office
```

After the workstation restarts, start the VPN again from a terminal in your desktop session. Nothing else needs repeating: the configuration, SSH aliases and VPN tools stay in place.

```sh
th tunnel up lab --on office
```

Then run `th check cluster-office --no-login` and `ssh cluster-office` as above. After sleep or a network change, follow [VPN renewal and recovery](tunnels.md#renew-a-vpn-or-restore-a-route) instead.

## NAT and a manual Wi-Fi bridge

User-mode NAT is the default. Its outbound connectivity depends on the Mac's uplink and network policy. If Tailscale stays relayed, macOS users can try `network = "vz-nat"` when creating a guest. The rendered definition prefers the VZ NAT interface `lima0` at metric 100 and keeps the loopback SSH forward. For an existing guest, back up its Lima YAML and the guest's `/etc/dhcpcd.conf`. Give `lima0` metric 100 in `dhcpcd.conf`, stop the VM, enable `vzNAT: true` as the first entry in its `networks` list, then start it and check `ip -4 route show default` from `ssh vm`. Use a lower route metric for the preferred uplink.

Where local policy permits, you can attach a bridge manually. This gives the guest a LAN address on the selected physical interface. Keep the loopback management path and VZ NAT available.

1. On the Mac use `networksetup -listnetworkserviceorder` and `ifconfig` to identify the current active Wi-Fi interface. Install the official `socket_vmnet` helper with root ownership after checking its release checksum.
2. Back up Lima's `_config/networks.yaml` under `LIMA_HOME` (normally `~/.lima`). Add a named network such as `lab` under `networks`, with `mode: bridged` and `interface` set to the active Wi-Fi device. Use `limactl sudoers` to generate the bridge grants, check that they cover only the required commands and accounts, and validate any merged configuration with `sudo visudo -c`.
3. Verify that the guest's persistent SSH filter drops TCP 22 outside the management path. Back up the instance YAML and attach the named network as `lima1` in the stopped guest's `networks` list. Set `interface lima1` and `metric 50` in the guest's `dhcpcd.conf` if you want Wi-Fi preferred over VZ NAT at metric 100.
4. Start the guest. Use `ssh vm 'ip -4 route show default; ip -4 addr show dev lima1'` to check the preferred uplink. Test that TCP 22 fails on the bridge address from the Mac and that `ssh -S none -o ControlMaster=no vm true` succeeds on loopback. Repeat the tailnet path probe before trusting the bridge. To revert, stop the guest, remove the bridge entry from the instance YAML and start it with VZ NAT.

## Build your own VM

A Linux guest under a hypervisor such as UTM works as an `ssh` holder. Two CPUs, 2 GiB of RAM and a sparse disk are a starting point for a guest that also runs a desktop and browser login. For client-side login a headless guest is sufficient. To separate WAN from management, give the guest two interfaces.

- Give the WAN interface the guest's default route and DNS, for example through a bridged active Wi-Fi adapter where permitted.
- Give the management interface no default gateway or DNS. Forward host loopback TCP 2223 to guest TCP 22. If a Lima holder runs on the same Mac, choose another port, because 2223 is the Lima holder's default `ssh_port`. Allow SSH only on this management path. Configure an SSH alias such as `office` in your own SSH config with `HostName 127.0.0.1`, `Port` set to the forwarded port and the guest's user, then put `ssh = "office"` in the holder table.

After installation, eject the installer image and boot from the virtual disk. If the first boot prefers a DHCP profile on the management interface, inspect `nmcli -f NAME,UUID,DEVICE connection show --active` from the guest console. Disable autoconnect on the competing profile and use `ipv4.never-default yes` and `ipv4.ignore-auto-dns yes` on the intended management profile. Check `ip -4 route show default`, DNS and HTTPS through the WAN, then test loopback SSH. Follow [Existing Linux holder](#existing-linux-holder) to provision the guest. See [Troubleshooting](troubleshooting.md) for bridge and suspend recovery.

Shut down the guest before exporting or copying it. Keep client configuration and SSH backups separately and protect the VM image because it contains device state. After restoring, check the management forward, WAN, and tunnel reachability. Run only one copy of any Tailscale device identity. To use a clone alongside the original, give it a fresh enrollment and a distinct device name.
