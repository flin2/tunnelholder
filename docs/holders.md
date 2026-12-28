# Holders

A holder is the Linux machine that runs the tunnels. Choose one of three kinds:

- [Lima](#lima), `kind = "lima"`: a virtual machine that TunnelHolder creates and manages on your Mac.
- [Existing Linux holder](#existing-linux-holder), `kind = "ssh"`: a Linux machine or VM that your Mac or Linux client already reaches over SSH.
- [Linux workstation as its own holder](#linux-workstation-as-its-own-holder), `kind = "local"`: the Linux computer you work at runs the VPN itself.

Use namespace mode to run the VPN without root in a [managed Lima guest](#namespace-mode-on-lima) or on an [SSH or local Linux holder](#linux-holder-without-root).

## Lima

Follow the [Mac quick start](quick-start.md) to install the client, create the guest and open your first SSH session. The guest requires Lima 2.1.2 or newer. The managed guest uses Alpine 3.23 with one CPU, 1 GiB of RAM and a 4 GiB disk by default. Sign-in runs on the client, so a guest with no desktop can hold several tunnels within that budget. The template has no host mounts, forwarded SSH agent, container runtime or inherited proxy environment. The guest user follows Lima's rule. It uses the login name if it matches `[a-z_][a-z0-9_-]*` and differs from `admin`, and otherwise uses `lima`.

The holder `vm` creates a Lima instance named `th-vm`. The alias `vm` reaches its management SSH port on the client's loopback. Create pins the guest's Ed25519 host key, which persists across restarts, then provisions the guest. On the Mac, run `th ssh install` before creating the guest. If it prints an `Include` line to add manually, [add it](ssh.md#install-and-check) now. The first create downloads about 230 MB and can run quietly for several minutes.

```sh
th holder create vm
```

On the Mac, run `th holder status vm` to verify the guest is reachable.

For a stopped guest use `th holder start vm`. `th holder restart vm` disconnects sessions through the holder while the guest restarts. `th holder stop vm` requests a clean shutdown and prints a manual recovery command if the wait times out. `th holder delete vm` asks for confirmation before deleting the VM and its pinned host-key file. Start waits for management SSH and, when a destination expects a tailnet on the holder, for Tailscale. If start reports that enrollment is needed, run `th tunnel up tailnet --on vm` using the configured tunnel name. A VPN needs a fresh sign-in after a guest reboot.

After upgrading all clients that use the guest, run `th holder update vm` to update the holder package if needed and refresh installed Tailscale. If you add a tailnet after VM creation, run `th holder provision vm` first. Provision installs the service and Tailscale when a configured destination expects it on that guest. For VPNs that a destination routes through the guest, it installs OpenConnect, `vpn-slice` and `dig` for AnyConnect or GlobalProtect and OpenVPN for an OpenVPN tunnel. Creation and provisioning also prepare `/dev/net/tun` for these VPNs and load its kernel module at guest boot. A tunnel's `extra_hosts` alone do not trigger this setup. To apply this setup after adding a VPN or on a guest whose package is already current, run `th holder provision vm` from your Mac with your holder's name.

The Tailscale updater downloads the official static build over HTTPS, checks its archive name and SHA-256, and switches both binaries together. An update briefly interrupts Tailscale traffic and keeps management SSH available. A failed service start restores the previous version when one exists. Confirm the route after an update with `th tunnel status tailnet` and `th check office-vm` when using the [full example](../examples/config.toml).

### Namespace mode on Lima

On your Mac, set `vpn_mode = "namespace"` in your existing `[holder.vm]` table. Keep VPN and Tailscale destinations routed through `vm`. VPN aliases use the pinned `vm` management alias to run a relay in the VPN's namespace. Tailscale destinations continue to use SSH forwarding through the guest's own network.

Run `th config check` and `th ssh install` on the Mac. For a new holder, use `th holder create vm` to create and provision the guest. For an existing holder, run `th doctor` to check namespace and TUN access and the required programs. If a newly configured VPN needs its packages or TUN setup, run `th holder provision vm`. For a VPN already running in system mode, follow the [steps to switch modes](tunnels.md#start-check-and-stop-in-namespace-mode) when you are ready to disconnect it.

### Guest clock after sleep

Creating or provisioning a managed Lima guest preserves any existing `makestep` directive in the configuration, including files loaded by chronyd. If none is configured, TunnelHolder adds `makestep 1.0 -1` to the active chronyd configuration file, which defaults to `/etc/chrony/chrony.conf`. This lets chronyd step the guest clock forward or backward on later updates when reliable measurements show an error of more than one second.

After sleep, chronyd can take minutes to collect fresh measurements even with a working network. For recovery, see [Restore a managed Lima guest after sleep](troubleshooting.md#restore-a-managed-lima-guest-after-sleep).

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

Use this path if your client can already reach a Linux machine over SSH. This example runs AnyConnect on that holder and opens the sign-in window on your client. The holder can be headless. If you have an OpenVPN profile, follow the [OpenVPN guide](tunnels.md#openvpn).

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

### Install OpenVPN in system mode

An existing Linux holder needs Python 3.11 or newer, `ip` from iproute2 and sudo. For a separate holder, [check Python over SSH and install it with uv if needed](#check-python-on-the-holder), then return here with [the holder shell](#prepare-the-holder) open. For a local holder, use your Linux workstation terminal.

On the holder, install OpenVPN from your distribution. This example uses Debian or Ubuntu. Expect the version output to start with `OpenVPN 2.6` or a newer version.

```sh
sudo apt install openvpn
PATH="/usr/sbin:/usr/local/sbin:/usr/bin:$PATH" openvpn --version
```

On Alpine, use `sudo apk add openvpn` on the holder. A managed Lima guest installs the package when you create or provision it. If your distribution offers an older version, see [OpenVPN version errors](troubleshooting.md#openvpn-version). On a separate holder, run `exit` to return to the client, then [configure the profile and holder](tunnels.md#configure-the-profile-and-holder).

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

If the doctor reports a missing dependency, apply the fix on the machine it names and rerun it. After upgrading all clients that use this holder, run `th holder update office` to copy the new package.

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

Use this path when you work on the same Linux machine that will run the VPN. This example uses GlobalProtect and opens an SSH session from the workstation. For OpenVPN, follow the [OpenVPN guide](tunnels.md#openvpn) with a `local` holder. The workstation keeps its own firewall and default route. In system mode, TunnelHolder adds the VPN interface and host routes for your destinations to the workstation's shared routing table. Those addresses use the VPN for all local accounts and applications while the routes are active. Use namespace mode to reach them only through the generated VPN aliases.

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

For GlobalProtect, start the VPN in a terminal in your graphical desktop session on the workstation so the sign-in window can open. OpenVPN uses the client terminal with no display requirement. If sudo prompts, enter your workstation account's password. Complete sign-in and MFA in the login window. A successful start prints the tunnel state and any destination ports that failed to respond.

```sh
th tunnel up lab --on office
```

On the workstation, run `th check cluster-office --no-login`. Once the route and port checks pass, open your SSH session. The alias is the destination name, a hyphen and the holder name. `office` is the name this example gives the workstation as a holder; any name works.

```sh
ssh cluster-office
```

After the workstation restarts, start the VPN again on that machine. Use a graphical desktop terminal for GlobalProtect or AnyConnect and an ordinary terminal for OpenVPN. The configuration, SSH aliases and VPN tools stay in place.

```sh
th tunnel up lab --on office
```

Then run `th check cluster-office --no-login` and `ssh cluster-office` as above. After sleep or a network change, follow [VPN renewal and recovery](tunnels.md#renew-a-vpn-or-restore-a-route) instead.

## Linux holder without root

Choose namespace mode if you have an ordinary Linux account and need to reach VPN destinations over SSH. The holder can be a separate Linux machine you reach over SSH or the Linux workstation you already use. Each VPN has a private network namespace, a separate set of interfaces and routes. Only SSH through the generated VPN aliases uses it. A shell or job on the holder uses the holder's ordinary network. Use a holder whose administrators you trust with your VPN session, and check both the holder's and the VPN provider's rules of use.

The holder needs Python 3.11 or newer and the VPN program for your profile, either OpenConnect for AnyConnect and GlobalProtect or OpenVPN. Namespace mode does not require `sudo`, `ip`, `dig` or `vpn-slice`.

### Check the holder

Before installing anything, check whether the holder's login manager will stop the VPN when the SSH session that started it closes. Run this in a shell on the holder as your ordinary account. For a separate holder, open that shell from the client with `ssh alice@office.example.edu`, substituting your SSH user and host. Verify the host key against a trusted source if prompted.

```sh
busctl get-property org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager KillUserProcesses
```

Continue if the result is `b false`. With `b true`, this setup is unsupported unless the administrator excludes your account from session cleanup (for example, with `KillExcludeUsers`). If the command is unavailable or fails, ask the administrator whether `KillUserProcesses=yes` applies to your account before continuing. Enabling lingering keeps the user service manager alive, but the VPN still ends if logind cleans up its session. See [session cleanup](troubleshooting.md#the-vpn-ends-when-the-starting-ssh-session-closes). On a separate holder, run `exit` to return to the client.

#### Check Python on the holder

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

For OpenVPN in system mode, [return to the installation steps](#install-openvpn-in-system-mode).

#### Test namespace support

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

### Find or install OpenVPN

Namespace mode requires OpenVPN 2.6 or newer. On the Linux holder, look for the program. The command prints the path and version. TunnelHolder looks in `~/.local/bin` first in namespace mode, followed by `/usr/sbin`, `/usr/local/sbin`, `/usr/bin` and the holder command's `PATH`.

```sh
PATH="$HOME/.local/bin:/usr/sbin:/usr/local/sbin:/usr/bin:$PATH" command -v openvpn
PATH="$HOME/.local/bin:/usr/sbin:/usr/local/sbin:/usr/bin:$PATH" openvpn --version
```

If the holder only offers an older program, see [backports and the version check](troubleshooting.md#openvpn-version). You can install a compatible package into your home directory without sudo. The following is for Debian 13 with `apt-get`, `dpkg` and working distribution repositories. Use packages built for your holder's distribution release and architecture. The dependency name may differ on other releases. The last command should print `OpenVPN 2.6` or a newer version on its first line. [Debian OpenVPN package and dependencies](https://packages.debian.org/trixie/openvpn)

```sh
(
    set -eC
    install_dir="$HOME/.local/opt/openvpn"
    mkdir -p "$install_dir/root" "$HOME/.local/bin"
    package_dir=$(mktemp -d "$install_dir/packages.XXXXXX")
    cd "$package_dir"
    apt-get download openvpn libpkcs11-helper1t64
    for package in ./*.deb; do
        dpkg -x "$package" "$install_dir/root"
    done
    cat > "$HOME/.local/bin/openvpn" <<'EOF'
#!/bin/sh
root="$HOME/.local/opt/openvpn/root"
for lib in "$root"/usr/lib/*-linux-* "$root"/lib/*-linux-* "$root/usr/lib"; do
    [ -d "$lib" ] || continue
    LD_LIBRARY_PATH="$lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
done
export LD_LIBRARY_PATH
exec "$root/usr/sbin/openvpn" "$@"
EOF
    chmod 755 "$HOME/.local/bin/openvpn"
    "$HOME/.local/bin/openvpn" --version
)
```

If the wrapper already exists, inspect it before replacing it. For a missing library, run `apt-cache depends openvpn` on the holder, download the corresponding library package for that release and extract it into the same `root` directory. Rerun the wrapper's version check. Return to the client shell if using SSH, then [configure your profile and holder](tunnels.md#configure-the-profile-and-holder).

### Configure, provision and connect

For OpenVPN, follow the [OpenVPN configuration steps](tunnels.md#configure-the-profile-and-holder) with `vpn_mode = "namespace"`. The steps below are for AnyConnect. For a separate holder, run `exit` to return to the client. On your client, [install TunnelHolder](../README.md#install-on-your-client) and [the AnyConnect sign-in helper](tunnels.md#cisco-anyconnect). Run `th config init` on the client and open the printed path in an editor. Back up any existing file before replacing it. Copy the [namespace holder example](../examples/namespace-holder.toml) below. Use the tested SSH target, your VPN endpoint and your destination's SSH host and username. The holder must be able to resolve the destination host name to IPv4 before the VPN is up. If the start prints `Cannot resolve '...' to IPv4 on the holder.`, [use the destination's IPv4 address](troubleshooting.md#cannot-resolve-loginexampleedu-to-ipv4-on-the-holder). Add `port` in the destination table if the SSH server uses a port other than 22. For a local Linux holder, set `kind = "local"` and remove the `ssh` line. Keep the table names to use the commands below as written.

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

On the client, provision the holder. Wait for the line beginning `office: TunnelHolder` and ending in `ready.`. For an SSH holder this installs the executable archive at `~/.local/bin/tunnelholder` on the holder. Provisioning keeps `#!/usr/bin/env python3` when `python3` on the non-interactive `PATH` is 3.11 or newer. Otherwise it checks `python3.14`, `python3.13`, `python3.12` and `python3.11` in that order, each on `PATH` and then in `~/.local/bin`, followed by `~/.local/bin/python3`. It writes the absolute path of the first usable interpreter into the archive. On a local holder the client runs the holder code directly and provisioning checks the installed package.

```sh
th holder provision office
```

From the client, run `th doctor`. Look for `office namespace mode: available` and apply any dependency fixes on the machine the output names. Then [start the VPN and open your SSH session](tunnels.md#start-check-and-stop-in-namespace-mode).

## Update holders after a client upgrade

Upgrade every client that uses a holder before updating that holder. An older client can reinstall its own version when it provisions the holder. Then run `th holder update NAME` from an upgraded client for each configured holder, substituting its name. The update provisions holders with an older package or interface.

When the holder already reports the current package and interface, `th holder update NAME` skips reinstalling the package. Run `th holder provision NAME` from the upgraded client if you need to install its build over a different build with the same version. System-mode AnyConnect and GlobalProtect need the updated holder package for [VPN-only hostnames](tunnels.md#vpn-only-hostnames).

On an existing managed Lima guest whose package is already current, run `th holder provision NAME` from the Mac if you still need to apply the [clock policy](#guest-clock-after-sleep), install VPN dependencies and prepare `/dev/net/tun`, or install the [bridge service files](#automatic-bridge-fallback-and-recovery) for a VZ NAT guest.

### Upgrade from 0.2.x to 0.4.0

Version 0.4.0 uses holder interface version 3. Upgrade every client that uses a holder to 0.4.0 before updating that holder, then update every configured holder, regardless of tunnel kind. Until the holder speaks interface 3, tunnel and health commands can report `holder-version`.

From an upgraded client, update each holder and verify its status. For the example holder `office`, the update prints `office: Updated to TunnelHolder 0.4.0.` or `office: TunnelHolder 0.4.0 is current.` The status output includes `office: TunnelHolder 0.4.0, interface 3`. If the status does not show the expected version and interface, use `th --version` to confirm the client's version and check that the holder is reachable before retrying.

```sh
th holder update office
th holder status office
```

### Update holders after upgrading to 0.2.0

If you are upgrading to 0.4.0, follow [the interface 3 steps](#upgrade-from-02x-to-040). Version 0.2.0 changed the holder interface to version 2. Upgrade every client that uses a holder before updating that holder, because provisioning it from a client still on 0.1.1 reinstalls the older version. Until a holder speaks interface 2, `th tunnel up TUNNEL`, `th tunnel status`, `th status`, `th check` and `th doctor` can report a `holder-version` problem and suggest `th holder provision NAME`.

If you are staying on 0.2.0, run the update from a 0.2.0 client. For the example holder `office`, it reports `office: Updated to TunnelHolder 0.2.0.` or `office: TunnelHolder 0.2.0 is current.` if already updated.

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
4. Start the guest. Use `ssh vm 'ip -4 route show default; ip -4 addr show dev lima1'` to check the preferred uplink. Test that TCP 22 fails on the bridge address from the Mac and that `ssh -S none -o ControlMaster=no vm true` succeeds on loopback. Repeat the tailnet path probe before trusting the bridge. To revert, first stop and disable [automatic bridge recovery](#automatic-bridge-fallback-and-recovery) if enabled, then stop the guest, remove the bridge entry from the instance YAML and start it with VZ NAT.

### Automatic bridge fallback and recovery

On a Mac that changes Wi-Fi networks, you can opt in to a guest service that moves IPv4 traffic to VZ NAT when the bridge lease goes stale. It checks the bridge gateway by ARP every 20 seconds and releases only the IPv4 lease with `dhcpcd -4 -k lima1` after two consecutive unanswered checks on the same route setup if the VZ NAT gateway replies. This keeps working IPv6 addresses and routes in place. While VZ NAT is the IPv4 default and its gateway answers, the service requests a normal rebind with `dhcpcd -n lima1` at most once a minute so the guest can still learn new IPv6 prefixes.

1. Configure the managed holder with `network = "vz-nat"` and follow the manual bridge setup above. Use DHCP exclusively on the bridge `lima1` at metric 50 and on VZ NAT `lima0` at metric 100. The management interface `eth0` can have a backup IPv4 default with a metric above 100. Leave both uplinks ahead of all other IPv4 defaults. Keep management SSH on loopback via `eth0` and [verify the guest firewall](#verify-the-guest-firewall).
2. For an existing guest, [upgrade all clients that use it](#update-holders-after-a-client-upgrade). Restore guest connectivity if needed, then run `th holder provision vm` on the Mac. Creating or provisioning a VZ NAT guest installs `/usr/local/sbin/tunnelholder-bridge` and `/etc/init.d/tunnelholder-bridge`. An update that reports the holder is current skips that installation.
3. Open the guest shell with `ssh vm`. Look for either the system-wide `dhcpcd` socket `sock` or the per-interface sockets `lima0.sock` and `lima1.sock`. If you already released the bridge lease, its socket and default route may be absent. The service can restart the bridge client. Check that BusyBox lists `arping` and that `ip` shows the expected DHCP defaults in JSON. If `ip` lacks JSON support, run `sudo apk add iproute2-minimal` while the guest is online and recheck.

   ```sh
   sudo ls -l /run/dhcpcd/
   /bin/busybox --list | grep -x arping
   ip -j -4 route show default
   ```
4. In the guest, start the service, check its status and add it to the default runlevel.

   ```sh
   sudo rc-service tunnelholder-bridge start
   sudo rc-service tunnelholder-bridge status
   sudo rc-update add tunnelholder-bridge default
   ```
5. After a Wi-Fi change, verify in the guest which interface holds a DHCP address and the preferred IPv4 default, whether stale DNS servers have been removed and whether a known HTTPS site responds. Use your own known HTTPS URL if needed. When the bridge regains its lease, `lima1` should again be the preferred default.

   ```sh
   ip -4 addr show
   ip -4 route show default
   cat /etc/resolv.conf
   curl -4 -fsS --max-time 15 -o /dev/null https://example.org/
   ```

An ARP reply confirms only local gateway reachability. A different router at the old gateway's address can still reply. Use [manual recovery](troubleshooting.md#restore-a-managed-lima-guest-after-sleep) for DNS failures, captive portals, IPv6 problems or loss of both links. VZ NAT follows the Mac's network policy, including its VPN, and switching uplinks can interrupt existing connections.

After upgrading the clients, reprovision the guest to install the updated service files. If the service is running, run `sudo rc-service tunnelholder-bridge restart` in the guest to load the new version, then check its status. To stop recovery now and at boot, run these commands in the guest. If the bridge lease has already been released, use the [manual recovery steps](troubleshooting.md#restore-a-managed-lima-guest-after-sleep) to request it again when back on permitted Wi-Fi.

```sh
sudo rc-service tunnelholder-bridge stop
sudo rc-update del tunnelholder-bridge default
```

## Build your own VM

A Linux guest under a hypervisor such as UTM works as an `ssh` holder. Two CPUs, 2 GiB of RAM and a sparse disk are a starting point for a guest that also runs a desktop and browser login. For client-side login a headless guest is sufficient. To separate WAN from management, give the guest two interfaces.

- Give the WAN interface the guest's default route and DNS, for example through a bridged active Wi-Fi adapter where permitted.
- Give the management interface no default gateway or DNS. Forward host loopback TCP 2223 to guest TCP 22. If a Lima holder runs on the same Mac, choose another port, because 2223 is the Lima holder's default `ssh_port`. Allow SSH only on this management path. Configure an SSH alias such as `office` in your own SSH config with `HostName 127.0.0.1`, `Port` set to the forwarded port and the guest's user, then put `ssh = "office"` in the holder table.

After installation, eject the installer image and boot from the virtual disk. If the first boot prefers a DHCP profile on the management interface, inspect `nmcli -f NAME,UUID,DEVICE connection show --active` from the guest console. Disable autoconnect on the competing profile and use `ipv4.never-default yes` and `ipv4.ignore-auto-dns yes` on the intended management profile. Check `ip -4 route show default`, DNS and HTTPS through the WAN, then test loopback SSH. Follow [Existing Linux holder](#existing-linux-holder) to provision the guest. See [Troubleshooting](troubleshooting.md) for bridge and suspend recovery.

Shut down the guest before exporting or copying it. Keep client configuration and SSH backups separately and protect the VM image because it contains device state. After restoring, check the management forward, WAN, and tunnel reachability. Run only one copy of any Tailscale device identity. To use a clone alongside the original, give it a fresh enrollment and a distinct device name.
