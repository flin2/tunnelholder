# Holders

A holder is the Linux machine that runs the tunnels. Choose one of three kinds:

- [Lima](#lima), `kind = "lima"`: a virtual machine that TunnelHolder creates and manages on your Mac.
- [Existing Linux holder](#existing-linux-holder), `kind = "ssh"`: a Linux machine or VM that your Mac or Linux client already reaches over SSH.
- [Linux workstation as its own holder](#linux-workstation-as-its-own-holder), `kind = "local"`: the Linux computer you work at runs the VPN itself.

Use [namespace mode](#linux-holder-without-root) on an SSH or local holder if you need to run the VPN without root.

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

In that shell on the existing Linux holder, install the VPN tools under the account you use to manage the holder. It needs Python 3.11 or newer, `ip` (from iproute2) and working `sudo`. The commands below install OpenConnect, the `dig` DNS lookup tool and the `vpn-slice` route helper on Debian or Ubuntu. The last command needs uv on the holder. If the holder has none, install it there with uv's [standalone installer](../README.md#install-on-your-client), then run `exit` and open the holder shell again. If sudo asks for a password, enter the holder account's password.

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

On the workstation, [install TunnelHolder](../README.md#install-on-your-client) and [the Linux GlobalProtect sign-in helper](tunnels.md#linux-client). On a Debian or Ubuntu workstation install the VPN tools below. The workstation also needs Python 3.11 or newer, `ip` (from iproute2) and working `sudo`. If sudo prompts, enter your workstation account's password.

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

## Linux holder without root

Choose namespace mode if you have an ordinary Linux account and need to reach VPN destinations over SSH. The holder can be a separate Linux machine you reach over SSH or the Linux workstation you already use. Each VPN has a private network namespace, a separate set of interfaces and routes. Only SSH through the generated VPN aliases uses it. A shell or job on the holder uses the holder's ordinary network. Use a holder whose administrators you trust with your VPN session, and check both the holder's and the VPN provider's rules of use.

The holder needs Python 3.11 or newer and OpenConnect, the VPN client TunnelHolder runs there. Namespace mode requires none of `sudo`, `ip`, `dig` or `vpn-slice`.

### Check the holder

Before installing anything, check whether the holder's login manager will stop the VPN when the SSH session that started it closes. Run this in a shell on the holder as your ordinary account. For a separate holder, open that shell from the client with `ssh alice@office.example.edu`, substituting your SSH user and host. Verify the host key against a trusted source if prompted.

```sh
busctl get-property org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager KillUserProcesses
```

Continue if the result is `b false`. With `b true`, this setup is unsupported unless the administrator excludes your account from session cleanup (for example, with `KillExcludeUsers`). If the command is unavailable or fails, ask the administrator whether `KillUserProcesses=yes` applies to your account before continuing. Enabling lingering keeps the user service manager alive, but the VPN still ends if logind cleans up its session. See [session cleanup](troubleshooting.md#the-vpn-ends-when-the-starting-ssh-session-closes). On a separate holder, run `exit` to return to the client.

For a separate holder, run this from your client with your holder's SSH user and host. Verify the host key against a trusted source if prompted. The output shows the Python version that non-interactive SSH finds.

```sh
ssh alice@office.example.edu python3 --version
```

On a local holder, check `python3 --version` in the workstation terminal. TunnelHolder needs Python 3.11 or newer. For the remaining holder checks, open a shell on the separate holder with the same SSH login as above, or use the local workstation terminal.

If Python is missing or older than 3.11, use uv to install it. If `uv --version` gives a command-not-found error in the holder shell, install uv there.

```sh
curl -LsSf https://astral.sh/uv/install.sh | sh
```

Open a new holder shell if needed for `uv --version` to print its version. If you need the newer Python, install it in your home directory on the holder. Expect `Python 3.12` with its patch version.

```sh
UV_PYTHON_BIN_DIR="$HOME/.local/bin" uv python install 3.12
"$HOME/.local/bin/python3.12" --version
```

In a shell on the Linux holder as your ordinary account, run the following test. If you installed Python with uv above, use `"$HOME/.local/bin/python3.12"` in place of `python3` on the first line. Expect `namespace: ok`. The test creates a temporary virtual network device inside the test process's namespace and releases it when the process exits.

```sh
python3 - <<'EOF'
import ctypes, fcntl, os, platform, struct

uid, gid = os.getuid(), os.getgid()
libc = ctypes.CDLL(None, use_errno=True)
if libc.unshare(0x10000000 | 0x40000000):
    raise SystemExit(f"namespace: denied (unshare: {os.strerror(ctypes.get_errno())})")
try:
    with open("/proc/self/setgroups", "w") as groups:
        groups.write("deny")
    with open("/proc/self/uid_map", "w") as uid_map:
        uid_map.write(f"0 {uid} 1\n")
    with open("/proc/self/gid_map", "w") as gid_map:
        gid_map.write(f"0 {gid} 1\n")
except OSError as error:
    raise SystemExit(f"namespace: denied (writing maps: {error})")
try:
    tunsetiff = 0x800454CA if platform.machine().startswith(("ppc", "powerpc")) else 0x400454CA
    with open("/dev/net/tun", "r+b", buffering=0) as tun:
        fcntl.ioctl(tun, tunsetiff, struct.pack("16sH22x", b"t0", 0x1001))
except FileNotFoundError as error:
    raise SystemExit(f"namespace: denied (missing /dev/net/tun: {error})")
except OSError as error:
    raise SystemExit(f"namespace: denied (opening /dev/net/tun or TUNSETIFF: {error})")
print("namespace: ok")
EOF
```

If the test prints `namespace: denied`, follow the administrator request for the operation it names, or choose another holder. For `unshare` or writing maps, see [userns-denied](troubleshooting.md#userns-denied). For a missing `/dev/net/tun`, see [tun-missing](troubleshooting.md#tun-missing). For a refusal when opening the device or running `TUNSETIFF`, see [tun-denied](troubleshooting.md#tun-denied).

### Find or install OpenConnect

Namespace mode requires OpenConnect 8.20 or newer. On the holder, check for OpenConnect. TunnelHolder looks in `~/.local/bin`, `/usr/sbin`, `/usr/local/sbin` and `/usr/bin` in that order, then on the holder's command `PATH`. For an SSH holder this is the non-interactive SSH `PATH`. The command below checks the same directories in your shell and prints a path if it finds one. If it finds a binary through your interactive shell's `PATH` alone, link that executable as `~/.local/bin/openconnect` so the holder can also find it over SSH.

```sh
PATH="$HOME/.local/bin:/usr/sbin:/usr/local/sbin:/usr/bin:$PATH" command -v openconnect
```

No output means OpenConnect is missing from the searched paths. On Debian or Ubuntu, if the repository offers OpenConnect 8.20 or newer, you can unpack the distribution package below with the system's own package tools, `apt-get` and `dpkg`. The conda-forge and Homebrew routes require Conda or Homebrew, respectively, to be installed already. Choose one route.

**conda-forge.** On the holder, with Conda installed and available in your shell, create an environment in your home directory and link its binary. The last command should print the OpenConnect version. [conda-forge package](https://anaconda.org/conda-forge/openconnect)

```sh
(
    set -e
    conda create --prefix "$HOME/.local/opt/openconnect-conda" --channel conda-forge openconnect
    mkdir -p "$HOME/.local/bin"
    ln -s "$HOME/.local/opt/openconnect-conda/bin/openconnect" "$HOME/.local/bin/openconnect"
    "$HOME/.local/bin/openconnect" --version
)
```

**Homebrew on Linux.** On the holder, use this if Homebrew and its prerequisites are already installed and your account can write to its prefix. The last command should print the OpenConnect version. [Homebrew on Linux](https://docs.brew.sh/Homebrew-on-Linux), [OpenConnect formula](https://formulae.brew.sh/formula/openconnect)

```sh
(
    set -e
    brew install openconnect
    prefix=$(brew --prefix openconnect)
    mkdir -p "$HOME/.local/bin"
    ln -s "$prefix/bin/openconnect" "$HOME/.local/bin/openconnect"
    "$HOME/.local/bin/openconnect" --version
)
```

**Unpack a distribution package.** On a Debian or Ubuntu holder with `apt-get`, `dpkg` and working distribution repositories, download the packages matching your release and architecture. The block unpacks them under `~/.local/opt/openconnect` and creates a launcher with `LD_LIBRARY_PATH` for the unpacked libraries. Expect the OpenConnect version. [Debian package and dependencies](https://packages.debian.org/trixie/openconnect)

```sh
(
    set -eC
    install_dir="$HOME/.local/opt/openconnect"
    mkdir -p "$install_dir/root" "$HOME/.local/bin"
    package_dir=$(mktemp -d "$install_dir/packages.XXXXXX")
    cd "$package_dir"
    apt-get download openconnect libopenconnect5
    for package in ./*.deb; do
        dpkg -x "$package" "$install_dir/root"
    done
    cat > "$HOME/.local/bin/openconnect" <<'EOF'
#!/bin/sh
root="$HOME/.local/opt/openconnect/root"
for lib in "$root"/usr/lib/*-linux-* "$root"/lib/*-linux-* "$root/usr/lib"; do
    [ -d "$lib" ] || continue
    LD_LIBRARY_PATH="$lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
done
export LD_LIBRARY_PATH
exec "$root/usr/sbin/openconnect" "$@"
EOF
    chmod 755 "$HOME/.local/bin/openconnect"
    "$HOME/.local/bin/openconnect" --version
)
```

If the launcher reports a missing shared library, consult `apt-cache depends openconnect libopenconnect5` on the holder. Download the corresponding library package for the holder's release with `apt-get download`, extract it to `~/.local/opt/openconnect/root` with `dpkg -x` and run `"$HOME/.local/bin/openconnect" --version` again.

### Configure, provision and connect

For a separate holder, run `exit` to return to the client. On your client, [install TunnelHolder](../README.md#install-on-your-client) and [the AnyConnect sign-in helper](tunnels.md#cisco-anyconnect). Run `th config init` on the client and open the printed path in an editor. Back up any existing file before replacing it. Copy the [namespace holder example](../examples/namespace-holder.toml) below. Use the tested SSH target, your VPN endpoint and your destination's SSH host and username. The holder must be able to resolve the destination host name to IPv4 before the VPN is up. If the start prints `Cannot resolve '...' to IPv4 on the holder.`, [use the destination's IPv4 address](troubleshooting.md#cannot-resolve-loginexampleedu-to-ipv4-on-the-holder). Add `port` in the destination table if the SSH server uses a port other than 22. For a local Linux holder, set `kind = "local"` and remove the `ssh` line. Keep the table names to use the commands below as written.

```toml
[holder.office]
kind = "ssh"
ssh = "alice@office.example.edu"
vpn_mode = "namespace"

[tunnel.campus]
kind = "anyconnect"
server = "vpn.example.edu"

[destination.cluster]
host = "login.example.edu"
user = "alice"
tunnel = "campus"
```

Run `th config check` on the client and proceed once it reports a valid configuration. TunnelHolder will generate `cluster-office` (destination name, hyphen, holder name). On the client, check which SSH configuration entries already apply to it. This prints diagnostics without connecting.

```sh
ssh -vG cluster-office >/dev/null
```

Look for `Applying options for cluster-office`, which identifies a file and line defining that alias, including in files read by `Include`. Inspect any matching host patterns for cluster-specific settings. A line for `*` alone is the default for all hosts. If a tool manages `~/.ssh/config`, check its generated-file header or the tool's settings to see whether it replaces the file on sync.

If the alias is taken, the tool replaces the whole file, or you're unsure whether it preserves edits, [render the separate relay file](ssh.md#use-aliases-without-installing-them), then return here and go straight to `th holder provision office` below. Otherwise, install the alias on the client. If prompted to add an `Include` line manually, [add it](ssh.md#install-and-check). Then verify the installed aliases with `th ssh check`.

```sh
th ssh install
```

On the client, provision the holder. Expect `office: TunnelHolder 0.2.0 ready.` with version 0.2.0. For an SSH holder this installs the executable archive at `~/.local/bin/tunnelholder` on the holder. Provisioning keeps `#!/usr/bin/env python3` when `python3` on the non-interactive `PATH` is 3.11 or newer. Otherwise it checks `python3.14`, `python3.13`, `python3.12` and `python3.11` in that order, each on `PATH` and then in `~/.local/bin`, followed by `~/.local/bin/python3`. It writes the absolute path of the first usable interpreter into the archive. On a local holder the client runs the holder code directly and provisioning checks the installed package.

```sh
th holder provision office
```

From the client, run `th doctor`. Look for `office namespace mode: available` and apply any dependency fixes on the machine the output names. Then [start the VPN and open your SSH session](tunnels.md#start-check-and-stop-in-namespace-mode).

## Update holders after a client upgrade

After every client upgrade, run `th holder update NAME` on the client for each configured holder, substituting its name. Both `th holder update NAME` and `th holder provision NAME` bring the holder package up to date. Use `update` for routine upgrades because it skips reinstalling a current package.

### Update holders after upgrading to 0.2.0

Version 0.2.0 changes the holder interface to version 2. Upgrade every client that uses a holder before updating that holder, because provisioning it from a client still on 0.1.1 reinstalls the older version. Until a holder speaks interface 2, `th tunnel up TUNNEL`, `th tunnel status`, `th status`, `th check` and `th doctor` can report a `holder-version` problem and suggest `th holder provision NAME`.

For the example holder `office`, run the update from the client. It reports `office: Updated to TunnelHolder 0.2.0.` or `office: TunnelHolder 0.2.0 is current.` if already updated.

```sh
th holder update office
```

On the client, run `th holder status office` to verify that it reports `interface 2`.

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
