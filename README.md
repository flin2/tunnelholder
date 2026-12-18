# TunnelHolder

TunnelHolder lets you SSH from your Mac or Linux computer (the client) to machines on a Tailscale tailnet or behind Cisco AnyConnect, Palo Alto GlobalProtect or OpenVPN without having to join those networks on your computer.

- **Several networks at once.** Your configuration names the tailnet or VPN for each server. From one client, you can reach a machine on your tailnet, a cluster behind one organization's AnyConnect and a server behind another organization's OpenVPN at the same time.
- **Your computer keeps its own network.** The tunnels run on a holder, which can be a Linux VM on your Mac, a Linux machine you reach over SSH, or your Linux desktop itself. TunnelHolder routes traffic only for the hosts you configure. If your Linux desktop is the holder, system mode routes those hosts through the VPN for all accounts and applications on that machine.
- **No root needed on the holder.** On a Linux holder where you have no `sudo`, run the [holder checks](https://github.com/flin2/tunnelholder/blob/main/docs/holders.md#check-the-holder) to see whether the machine allows namespace mode. If it does, you can run AnyConnect, GlobalProtect or OpenVPN under your own account and use it through the SSH aliases TunnelHolder generates.
- **Other apps can use the routes.** Programs that connect over SSH can use the generated aliases. An [SSH SOCKS proxy through an alias](https://github.com/flin2/tunnelholder/blob/main/docs/ssh.md#let-other-programs-use-a-route) (`ssh -D`) lets you choose which proxy-capable apps send web traffic out through a machine you reach, such as a computer of yours on the tailnet. Other apps keep using your usual network.
- **Sign-in and destination SSH keys stay on the client.** AnyConnect and GlobalProtect give the holder a session result. By default, OpenVPN uses the password on the holder only during each authentication and keeps no copy there between authentications. With `credentials = "holder"`, OpenVPN keeps the password in memory on the holder while the tunnel runs so it can reconnect without the client. Destination SSH private keys stay on the client.

## Install on your client

You need OpenSSH 8.4 or newer: `ssh -V` prints the version, and `th doctor` checks it later. Get the Python tool manager [uv](https://docs.astral.sh/uv/getting-started/installation/): run `brew install uv` if you use Homebrew, or otherwise its standalone installer below. Then open a new terminal.

```sh
curl -LsSf https://astral.sh/uv/install.sh | sh
```

On your Mac or Linux client, install TunnelHolder. uv downloads Python 3.11 or newer if yours is missing or older. `th --version` prints the installed version.

```sh
uv tool install tunnelholder
th --version
```

If `th` is missing after the uv install, run `uv tool update-shell`, open a new terminal, and retry `th --version`.

With pipx and Python 3.11 or newer on your client, run `pipx install tunnelholder` and verify with `th --version`.

## Quick start on a Mac

[Create a Lima holder and open your first SSH session](https://github.com/flin2/tunnelholder/blob/main/docs/quick-start.md). Have your VPN sign-in details or OpenVPN profile, and the destination's SSH address and username.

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
