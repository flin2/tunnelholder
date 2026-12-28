# TunnelHolder

TunnelHolder lets you SSH from macOS or Linux to servers on several private networks at once. A Linux machine called a **holder** connects to Tailscale, Cisco AnyConnect, Palo Alto GlobalProtect or OpenVPN on your behalf.

[Install the command-line interface (CLI)](https://github.com/flin2/tunnelholder/blob/main/README.md#install-on-your-client) to set up routes and SSH aliases. With the optional [TunnelHolder GUI](https://github.com/flin2/tunnelholder-gui), you can check tunnel status from the menu bar or system tray and reconnect individual VPNs.

![TunnelHolder GUI showing two active tunnels and one degraded tunnel grouped by holder](https://raw.githubusercontent.com/flin2/tunnelholder-gui/main/docs/tunnels.svg)

## How it works

- **Several networks at once.** Your configuration names the tailnet or VPN for each server. From one client, you can reach a machine on your tailnet, a cluster behind one organization's AnyConnect and a server behind another organization's OpenVPN at the same time.
- **Your computer keeps its own network.** The tunnels run on a holder, which can be a Linux VM on your Mac, a Linux machine you reach over SSH, or your Linux desktop itself. TunnelHolder routes traffic only for the hosts you configure. If your Linux desktop is the holder, system mode routes those hosts through the VPN for all accounts and applications on that machine.
- **No root needed on the holder.** On a Linux holder where you have no `sudo`, run the [holder checks](https://github.com/flin2/tunnelholder/blob/main/docs/holders.md#check-the-holder) to see whether the machine allows namespace mode. If it does, you can run AnyConnect, GlobalProtect or OpenVPN under your own account and use it through the SSH aliases TunnelHolder generates.
- **Other apps can use the routes.** Programs that connect over SSH can use the generated aliases. For apps that support proxies, [start a SOCKS proxy through an alias](https://github.com/flin2/tunnelholder/blob/main/docs/ssh.md#let-other-programs-use-a-route) with `ssh -D`. On macOS, [LaunchViaTunnel](https://github.com/flin2/launch-via-tunnel) can [use those aliases](https://github.com/flin2/launch-via-tunnel/blob/main/docs/tunnelholder.md) to launch selected apps with HTTP or SOCKS5 proxy settings.
- **Sign-in and destination SSH keys stay on the client.** AnyConnect and GlobalProtect give the holder a session result. By default, OpenVPN uses the password on the holder only during each authentication and keeps no copy there between authentications. With `credentials = "holder"`, OpenVPN keeps the password in memory on the holder while the tunnel runs so it can reconnect without the client. Destination SSH private keys stay on the client.

## Install on your client

On your Mac or Linux computer (the client), run `ssh -V` to check that you have OpenSSH 8.4 or newer. Install [uv](https://docs.astral.sh/uv/getting-started/installation/) with `brew install uv` if you use Homebrew, or run the standalone installer below. Then open a new terminal.

```sh
curl -LsSf https://astral.sh/uv/install.sh | sh
```

### Install the CLI

The quick starts use the `th` command. Install it and check the version in your terminal. uv downloads Python 3.11 or newer if needed.

```sh
uv tool install tunnelholder
th --version
```

If `th` is missing after the uv install, run `uv tool update-shell`, open a new terminal, and retry `th --version`.

With pipx and Python 3.11 or newer on your client, run `pipx install tunnelholder` and verify with `th --version`.

### Add the GUI (optional)

The GUI and `th` share your configuration by default. The GUI bundles its own copy of TunnelHolder, so install the CLI above if you also want `th` in your shell.

The GUI supports Python 3.11 through 3.13. These commands install it with Python 3.13 and check your setup without contacting any holders.

```sh
uv tool install tunnelholder-gui --python 3.13
th-gui --check
```

If you use pipx, run `pipx install tunnelholder-gui` with a supported Python version, then `th-gui --check`.

[Review your configuration](https://github.com/flin2/tunnelholder-gui/blob/main/docs/install.md#start-and-configure) before running `th-gui` to open the window. Automatic status checks can contact configured hosts over SSH.

## Update TunnelHolder

If you installed the CLI with uv, update it and check the installed version.

```sh
uv tool upgrade tunnelholder
th --version
```

If you installed the optional GUI with uv, quit it first. The following command updates both the GUI and its bundled CLI.

```sh
uv tool upgrade tunnelholder-gui
th-gui --check
```

**Update all clients before updating a shared holder.** An older client can reinstall the older version.

Update each holder [in the GUI under **Holders**](https://github.com/flin2/tunnelholder-gui#updating-tunnelholder) or run these commands on an updated client. Replace `NAME` with the holder's configured name.

```sh
th holder update NAME
th holder status NAME
```

## Quick start on a Mac

[Create a Lima holder and open your first SSH session](https://github.com/flin2/tunnelholder/blob/main/docs/quick-start.md). Have your VPN sign-in details or OpenVPN profile, and the destination's SSH address and username.

To run VPNs without root in the same guest as Tailscale, [enable namespace mode on the Lima holder](https://github.com/flin2/tunnelholder/blob/main/docs/holders.md#namespace-mode-on-lima).

## Quick start with your own Linux machine

- [Your Linux desktop runs the VPN itself](https://github.com/flin2/tunnelholder/blob/main/docs/holders.md#linux-workstation-as-its-own-holder).
- [Your Mac or Linux computer reaches a Linux machine or VM over SSH](https://github.com/flin2/tunnelholder/blob/main/docs/holders.md#existing-linux-holder).
- [Your Linux holder runs the VPN without root](https://github.com/flin2/tunnelholder/blob/main/docs/holders.md#linux-holder-without-root).

## Tasks

- [Choose a route to a server](https://github.com/flin2/tunnelholder/blob/main/docs/concepts.md)
- [Add a destination or look up configuration fields](https://github.com/flin2/tunnelholder/blob/main/docs/configuration.md)
- [Start, stop or update a holder](https://github.com/flin2/tunnelholder/blob/main/docs/holders.md)
- [Set up, start or renew a tunnel](https://github.com/flin2/tunnelholder/blob/main/docs/tunnels.md)
- [Connect with an OpenVPN profile](https://github.com/flin2/tunnelholder/blob/main/docs/tunnels.md#openvpn)
- [Reconnect after a restart, sleep or an expired VPN](https://github.com/flin2/tunnelholder/blob/main/docs/tunnels.md#renew-a-vpn-or-restore-a-route)
- [Install SSH aliases, authorize a key or reopen a shared connection](https://github.com/flin2/tunnelholder/blob/main/docs/ssh.md)
- [Read JSON reports and run actions from a script](https://github.com/flin2/tunnelholder/blob/main/docs/json.md)
- [What TunnelHolder stores and changes on each machine](https://github.com/flin2/tunnelholder/blob/main/SECURITY.md#safety-rules)
- [Upgrade or remove TunnelHolder](https://github.com/flin2/tunnelholder/blob/main/docs/quick-start.md#upgrade-or-remove)
- [Troubleshoot a failed connection](https://github.com/flin2/tunnelholder/blob/main/docs/troubleshooting.md)
- [Report a vulnerability](https://github.com/flin2/tunnelholder/blob/main/SECURITY.md)
