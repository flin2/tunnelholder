# SSH aliases, keys and shared connections

TunnelHolder generates `cluster` for a direct route and `cluster-vm` or `cluster-office` for a route through its named holder. `ProxyJump` forwards the stream through an SSH or Lima holder in the usual case. A VPN alias through a namespace-mode holder uses `ProxyCommand` to run the tunnel's SSH relay. The client authenticates to the destination in both cases. A Lima management alias such as `vm` uses Lima's guest identity and a dedicated pinned host-key file under `~/.ssh/tunnelholder/`.

## Install and check

On the client, preview the generated configuration with `th ssh show` or preview file changes with `th ssh install --dry-run`. When you're ready, install the aliases.

```sh
th ssh install
```

The installer writes `~/.ssh/config.d/tunnelholder.conf` and puts `Include ~/.ssh/config.d/tunnelholder.conf` at the top of `~/.ssh/config`. It saves a backup under `~/.ssh/tunnelholder/` before changing an existing config. OpenSSH uses the first value it finds for most settings, and an include under `Host` can inherit that block's scope. Putting the include first gives generated aliases the intended settings.

If `~/.ssh/config` is a symlink, install writes the generated file and prints the line to add at the top of the linked file by hand. `th ssh remove` removes the generated file and include from a regular config. With a symlink it tells you which line to remove yourself. Backups and holder host keys stay in `~/.ssh/tunnelholder/`.

After installation, run `th ssh check` from the client to verify the aliases. The check compares the intended settings with what `ssh -G` resolves. It catches a conflicting stanza, changed generated file or unexpected identity on a keyed alias. `IdentityFile` entries accumulate across matching stanzas, so a `Host *` identity can cause a keyed alias to fail. Limit that stanza to hosts that actually use it. The install and check commands validate SSH configuration. Use `th check` for reachability.

## Use aliases without installing them

If a tool that manages your SSH configuration already owns the same `Host` names, skip `th ssh install`. `th ssh check` flags those stanzas as duplicates. In system mode, use `routes = ["direct"]` and list the destination host in the tunnel's `extra_hosts`. The VPN routes are available to connections made from the holder, including those initiated by an existing SSH alias that jumps through it.

In namespace mode, SSH needs the generated relay alias. From the client, render the aliases to a separate file. Choose a new path or one you intend to overwrite. The file contains the `Host` and `ProxyCommand` lines for the relay alias.

```sh
th ssh show > "$HOME/.ssh/tunnelholder-relay.conf"
```

After provisioning the holder and [starting the VPN in namespace mode](tunnels.md#start-check-and-stop-in-namespace-mode), use the file for the destination connection from the client. Adding `-S none -o ControlMaster=no` makes a fresh connection.

```sh
ssh -F "$HOME/.ssh/tunnelholder-relay.conf" -S none -o ControlMaster=no cluster-office
```

With `-F`, the destination connection reads the named file and any files it includes. Settings from your usual SSH configuration, such as `IdentityAgent`, apply only if provided to this connection. If the tool that manages your SSH configuration preserves an `Include` line, you can add `Include ~/.ssh/tunnelholder-relay.conf` there and remove any duplicate `Host` stanzas first, then connect with `ssh cluster-office`. [OpenSSH options](https://man.openbsd.org/ssh.1)

## Create and install a key

Use a key to log in without typing the destination password. On each client, generate a separate passphrase-protected key, using a new filename if the path is already occupied. Choose a passphrase when prompted, and keep the private file on that client.

```sh
ssh-keygen -t ed25519 -a 64 -f "$HOME/.ssh/id_ed25519_lab"
```

Install the public key at the destination before you set `key` in the configuration. With the VPN up, run this on the client and sign in with your destination password when prompted. It appends the `.pub` key on a new line of `~/.ssh/authorized_keys` in the destination account, keeps existing entries, and creates a missing directory and file with modes `700` and `600`.

```sh
ssh cluster-vm 'umask 077; mkdir -p .ssh && (echo; cat) >> .ssh/authorized_keys' < "$HOME/.ssh/id_ed25519_lab.pub"
```

On the client, edit the TOML. Add `[key.lab]` with `file = "~/.ssh/id_ed25519_lab"` and set `key = "lab"` in `[destination.cluster]`. Run `th ssh install` again. The alias selects the public half with `IdentitiesOnly yes` and `AddKeysToAgent no`. The agent holds the authorized private key and the client keeps agent forwarding disabled.

## Unlock a key

On the client, authorize the key. Enter the key's passphrase in the terminal. The example uses the configured lifetime, which defaults to `7d`. `th key status lab` then prints `Loaded.`

```sh
th key unlock lab
th key status lab
```

To choose a different lifetime, run `th key unlock lab 12h` in place of the first command. When you want to revoke the agent's authorization, run `th key lock lab`. It removes only that key. You can omit the name when exactly one key is configured. An agent restart or reboot ends an unlock early.

Use the agent selected by the effective `IdentityAgent` for the keyed alias, or the agent at `SSH_AUTH_SOCK` when SSH uses the environment. Set `[ssh].identity_agent` if keyed aliases should use a stable socket, for example `/run/user/%i/openssh_agent` on a Linux workstation configured with that agent. TunnelHolder uses the existing agent and reports an unavailable socket without creating or switching agents.

## Persistent SSH connections

Open a shared SSH connection on the client once its network route is working and its key is authorized. The first login can prompt for authentication. Use the alias for the route you want.

```sh
th master up cluster-vm
th master status cluster-vm
```

Without aliases, these commands select the first route of each destination with `master = true`. `up` opens the connection in the background. `status` reports open connections and their age, or when an alias has no shared connection configured. The idle lifetime defaults to `12h`. A VPN sign-in, an agent unlock and an open connection expire independently. See [VPN renewal and recovery](tunnels.md#renew-a-vpn-or-restore-a-route) if your network dropped.

Run `th master down cluster-vm` when you're ready to close the connection. This disconnects its shared sessions. Check its state with `th master status cluster-vm`.

Each generated route has its own control socket, which OpenSSH uses to share the connection, under `~/.ssh/tunnelholder/cm/`. The name depends on the alias, server, port, user and jump chain. A changed generated endpoint or jump chain gets a new socket. For a jump alias from your own SSH config, only the alias enters that calculation. Close affected connections before changing what an external alias reaches. `th config check` rejects socket paths that would exceed the system's length limit.

## Let other programs use a route

On the client, start a SOCKS proxy that listens only on loopback. Replace `ALIAS` with a generated destination alias you can already connect to. The destination's SSH server must allow local TCP forwarding (`AllowTcpForwarding local` or `yes`). Aliases that use a namespace-mode relay work the same way.

```sh
ssh -N -D 127.0.0.1:1080 -S none -o ExitOnForwardFailure=yes ALIAS
```

SSH may ask you to authenticate. Once connected, it stays in the foreground without opening a remote shell. Leave that terminal open while you use the proxy.

In a second terminal on the client, check the proxy against a public HTTPS page.

```sh
curl --noproxy "" --proxy socks5h://127.0.0.1:1080 https://example.com/
```

Expect to see the page's HTML if the destination machine can reach the site. The traffic leaves from that machine, and `socks5h` has it resolve the site's hostname.

On the client, replace `PROGRAM` with a program that supports `ALL_PROXY` and the `socks5h` proxy scheme.

```sh
ALL_PROXY=socks5h://127.0.0.1:1080 PROGRAM
```

Many desktop apps ignore proxy variables, so if your app has a SOCKS proxy setting, set its host to `127.0.0.1` and port to `1080`. For a Mac app built on Chromium or Electron, quit the app first so a running copy cannot keep its old settings, then run this command with the app's name in place of `APP`.

```sh
open -na "APP" --args --proxy-server=socks5://127.0.0.1:1080
```

Expect requests that honor the proxy setting to leave from the same destination. Other programs on the client keep using the usual network. To keep the proxy available, manage the SSH process yourself with a service manager or restart it after sleep if it disconnects.

## Test the route and login

On the client, run `th check cluster-vm` to test that route and its login. Use `th check cluster-vm --no-login` to skip the final login tests.

Use the exact generated destination alias in a script. `th check cluster-vm` selects that route and its prerequisites. If `cluster` is a generated direct alias, `th check cluster` selects just the direct route. If there is no direct alias, checking `cluster` as a destination selects all of its routes. A holder name selects every route through that holder, and a tunnel name selects every route of the destinations that use it. A plain `th check` checks every alternative. `--no-login` skips only the final SSH login tests. The first route of a `master = true` destination still needs an open shared connection, and configured keys still need to be authorized.

To test a fresh destination login from the client, bypass the shared connection.

```sh
ssh -T -S none -o ControlMaster=no -o BatchMode=yes -o PreferredAuthentications=publickey cluster-vm hostname
```

`BatchMode` suppresses prompts, so a locked passphrase-protected key and a key the server has not authorized can look alike. Inspect `th key status lab` and `ssh -G cluster-vm`, unlock the key if needed, and confirm its public key is authorized at the destination. Revoking server access requires removing the public key there and closing any sessions that are already open.

`th status` exits 0 when it can observe the configured state, even if a holder is down. `th check` exits 1 on an unhealthy check and reports the first group that fails. Usage and configuration errors exit 2. `th status`, `th check`, `th doctor` and `th config check` accept `--json`. In this mode standard output contains one object with `tunnelholder` (the version), `command`, `ok`, `data` and `problems`. `ok` is true exactly when the exit code is 0. Each problem has `code`, `message` and `fix` fields.
