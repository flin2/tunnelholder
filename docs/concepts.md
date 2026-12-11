# Concepts

The **client** is where you work and where VPN sign-in and destination SSH authentication happen. Five objects in the configuration describe how it reaches a server.

| Object | What it represents |
| --- | --- |
| Holder | A Linux machine where the tunnels run. It can be a Lima guest, an existing machine reached over SSH, or the Linux client itself. |
| Tunnel | One named AnyConnect VPN, GlobalProtect VPN, or Tailscale tailnet on a holder. |
| Destination | The server you log in to, with a host, an SSH port and optional user and tunnel. |
| Route | The path to a destination. It is `direct` or goes through a named holder. |
| Key | A client-local SSH identity you can authorize in an agent for a limited time. |

The VPN endpoint in a tunnel table is the server you sign in to for network access. The destination host is the server you reach over SSH after the VPN is up. A Tailscale device name identifies an enrolled holder within a tailnet. SSH aliases identify paths from this client.

## How routes compose

If `[destination.cluster]` has `routes = ["direct", "vm", "office"]`, SSH gets three entry points. Each has its own shared-connection socket, even though all three end at the same host and port.

| Alias | Path |
| --- | --- |
| `cluster` | The client opens SSH to the destination directly. This path works when the client already has network access. |
| `cluster-vm` | The client jumps through the Lima holder `vm`. |
| `cluster-office` | The client jumps through the SSH target configured for the holder `office`. |

An SSH holder can itself be reached through another holder. In the [full example](../examples/config.toml), `office` uses `ssh = "office-vm"`. That alias reaches the `office` destination through `vm` over the tailnet. `cluster-office` therefore crosses `vm` and `office` before reaching `cluster` on the campus VPN. `ProxyJump` forwards the TCP stream. The client authenticates to the destination end to end and keeps its private key. With a system-mode local holder, `cluster-office` uses the Linux client's own routing table. With a namespace-mode holder, a VPN alias uses `ProxyCommand` to start a relay inside the tunnel's private network namespace. [VPN mode](configuration.md#vpn-mode)

## What runs side by side

A VPN gets its own interface, normally `th-` plus the tunnel name, and its own running record and log on the holder. It installs routes for the hosts from destinations using that holder and tunnel, plus `extra_hosts`. A holder can also have its own tailnet device identity. Keep tailnet destinations out of the VPN's host list so that each connection uses its intended interface. The holder retains the default route to its ordinary uplink.

The file on the client defines the routes, probes and aliases. A holder receives the tunnel definition for each start and records what is running so that subsequent checks and stops can verify it. A silent SSH port can degrade a tunnel while other hosts on it remain reachable. See [configuration](configuration.md) for how to add a destination and [SSH](ssh.md) for the commands that check a specific route.
