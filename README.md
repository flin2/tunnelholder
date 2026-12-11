# TunnelHolder

Use SSH from your Mac or Linux workstation to reach servers behind Cisco AnyConnect, Palo Alto GlobalProtect or a Tailscale tailnet. A **holder** is the Linux machine that runs the tunnels. You sign in to the VPN on the computer you work at, and your destination SSH private keys stay there. Each VPN carries traffic for the hosts you configure.

In the Lima case, the client jumps through a Linux virtual machine on the Mac.

```text
Mac running SSH  -->  Lima guest running the campus VPN  -->  cluster login server
```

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

[Create a Lima holder and open your first SSH session](https://github.com/flin2/tunnelholder/blob/main/docs/quick-start.md). Have your VPN address and account, and the SSH server address and username.

## Quick start with your own Linux machine

- [Your Linux desktop runs the VPN itself](https://github.com/flin2/tunnelholder/blob/main/docs/holders.md#linux-workstation-as-its-own-holder).
- [Your Mac or Linux computer reaches a Linux machine or VM over SSH](https://github.com/flin2/tunnelholder/blob/main/docs/holders.md#existing-linux-holder).
- [Your Linux holder runs the VPN without root](https://github.com/flin2/tunnelholder/blob/main/docs/holders.md#linux-holder-without-root).

## Tasks

- [Choose a route to a server](https://github.com/flin2/tunnelholder/blob/main/docs/concepts.md)
- [Add a destination or look up configuration fields](https://github.com/flin2/tunnelholder/blob/main/docs/configuration.md)
- [Start, stop or update a holder](https://github.com/flin2/tunnelholder/blob/main/docs/holders.md)
- [Set up, start or renew a tunnel](https://github.com/flin2/tunnelholder/blob/main/docs/tunnels.md)
- [Reconnect after a restart, sleep or an expired VPN](https://github.com/flin2/tunnelholder/blob/main/docs/tunnels.md#renew-a-vpn-or-restore-a-route)
- [Install SSH aliases, authorize a key or reopen a shared connection](https://github.com/flin2/tunnelholder/blob/main/docs/ssh.md)
- [What TunnelHolder stores and changes on each machine](https://github.com/flin2/tunnelholder/blob/main/SECURITY.md#safety-rules)
- [Upgrade or remove TunnelHolder](https://github.com/flin2/tunnelholder/blob/main/docs/quick-start.md#upgrade-or-remove)
- [Troubleshoot a failed connection](https://github.com/flin2/tunnelholder/blob/main/docs/troubleshooting.md)
- [Report a vulnerability](https://github.com/flin2/tunnelholder/blob/main/SECURITY.md)
