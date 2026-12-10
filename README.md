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

Then install TunnelHolder. uv downloads Python 3.11 or newer if yours is missing or older.

```sh
uv tool install https://github.com/flin2/tunnelholder/archive/refs/tags/v0.1.0.tar.gz
th --version
```

If `th` is missing, run `uv tool update-shell`, open a new terminal, and retry `th --version`. With pipx and Python 3.11 or newer, run `pipx install https://github.com/flin2/tunnelholder/archive/refs/tags/v0.1.0.tar.gz`.

## Quick start on a Mac

[Create a Lima holder and open your first SSH session](docs/quick-start.md). Have your VPN address and account, and the SSH server address and username.

## Quick start with your own Linux machine

- [Your Linux desktop runs the VPN itself](docs/holders.md#linux-workstation-as-its-own-holder).
- [Your Mac or Linux computer reaches a Linux machine or VM over SSH](docs/holders.md#existing-linux-holder).

## Tasks

- [Choose a route to a server](docs/concepts.md)
- [Add a destination or look up configuration fields](docs/configuration.md)
- [Start, stop or update a holder](docs/holders.md)
- [Set up, start or renew a tunnel](docs/tunnels.md)
- [Reconnect after a restart, sleep or an expired VPN](docs/tunnels.md#renew-a-vpn-or-restore-a-route)
- [Install SSH aliases, authorize a key or reopen a shared connection](docs/ssh.md)
- [What TunnelHolder stores and changes on each machine](SECURITY.md#safety-rules)
- [Upgrade or remove TunnelHolder](docs/quick-start.md#upgrade-or-remove)
- [Troubleshoot a failed connection](docs/troubleshooting.md)
- [Report a vulnerability](SECURITY.md)
