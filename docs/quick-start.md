# Quick start

Set up an Alpine Linux holder in Lima on your Mac. You'll sign in to a VPN and open SSH to a server it carries. The example uses AnyConnect. Have your VPN account and the destination's SSH login details ready.

## Install on the Mac

1. [Install TunnelHolder on your Mac](../README.md#install-on-your-client). For GlobalProtect, use the [Mac install with the `macos` extra](tunnels.md#mac-client) in place of the plain TunnelHolder install.
2. Install Lima, which runs the guest: the Linux virtual machine that will hold your VPN. The managed Alpine image needs Lima 2.1.2 or newer. In your Mac terminal with Homebrew, run the following. If the version is older, run `brew upgrade lima` and check again.

   ```sh
   brew install lima
   limactl --version
   ```

3. For AnyConnect, install [the sign-in helper](tunnels.md#cisco-anyconnect) on the Mac. The GlobalProtect install already supplies the Mac sign-in window.

## Configure and create the holder

On your Mac, create the configuration file. If one already exists, keep a backup before editing it. The command prints the path.

```sh
th config init
```

Open the printed path in a text editor. In the command below, substitute that path, keeping the quotes.

```sh
nano "/path/to/config.toml"
```

Replace the contents with this TOML, the plain-text format of the configuration file. Keep the names `vm`, `campus` and `cluster` so the commands below match. Set `server` to your VPN endpoint. For GlobalProtect, change `kind` under `[tunnel.campus]` to `"globalprotect"` and follow its [provider options](tunnels.md#palo-alto-globalprotect) if needed. Set `host` and `user` to your SSH server and account. Keep the host name; if the VPN start below prints `Cannot resolve '...' to IPv4 on the holder.`, [use the server's IPv4 address](troubleshooting.md#cannot-resolve-loginexampleedu-to-ipv4-on-the-holder). Add `port` under `[destination.cluster]` if the SSH port differs from 22. In nano, press Ctrl-O, Enter and Ctrl-X to save and exit.

```toml
[holder.vm]
kind = "lima"

[tunnel.campus]
kind = "anyconnect"
server = "vpn.example.edu"

[destination.cluster]
host = "login.example.edu"
user = "alice"
tunnel = "campus"
```

With one holder, `vm` is the default. The route to `cluster` through `vm` gives you the SSH alias `cluster-vm`. On the Mac, run `th config check` and proceed once it reports a valid configuration. Then [install the SSH aliases](ssh.md#install-and-check) before creating the guest. If the installer prints an `Include` line to add by hand, add it before continuing.

```sh
th ssh install
```

On the Mac, create the guest. The first run downloads about 230 MB and can run quietly for several minutes. Creation starts the guest, pins its SSH host key and provisions the package and VPN tools. Wait for the line beginning `vm: TunnelHolder` and ending in `ready.`.

```sh
th holder create vm
```

On the Mac, check that the client and holder have what they need. Run any dependency fixes on the machine named by the output, then rerun the check.

```sh
th doctor
```

## Sign in and connect

On the Mac, start the VPN. A managed Lima holder runs this step without a sudo password prompt. Complete sign-in and any MFA in the window that opens on the Mac. Look for `Tunnel 'campus' is up.` or a degraded message with the ports that failed to respond.

```sh
th tunnel up campus
```

On your Mac, check the route and the destination port. `--no-login` leaves out the prompt-free login test, because you sign in by hand next.

```sh
th check cluster-vm --no-login
```

A pass prints one line per check, each showing `ok`, such as `probes cluster-vm: ok (login.example.edu:22 answers.)`, and ends with `logins cluster-vm: skipped (Disabled by --no-login.)`. A failed check shows `fail` and prints an `error:` line with a fix; look the message up in [Troubleshooting](troubleshooting.md).

Once the check passes, open an SSH session on the destination from the Mac. SSH may ask you to verify the destination's host key or to sign in with your destination account.

```sh
ssh cluster-vm
```

## After a restart

A Mac restart leaves the guest stopped unless you set up [login startup](holders.md#start-at-macos-login). On the Mac, check the guest.

```sh
th holder status vm
```

If it prints `vm: Stopped`, start the guest on the Mac. Start waits until the guest answers on SSH.

```sh
th holder start vm
```

A guest restart ends the VPN session, so [sign in and connect again](#sign-in-and-connect). If your destination sets `key` or `master = true`, follow [VPN renewal and recovery](tunnels.md#renew-a-vpn-or-restore-a-route) to unlock the key or reopen its shared connection, one SSH login that later sessions reuse, before the route check. The same page renews a VPN after sleep or an expired session.

## Upgrade or remove

If you installed from PyPI with uv, upgrade on your client and check the installed version. uv keeps the extras you installed, including `macos`.

```sh
uv tool upgrade tunnelholder
th --version
```

If you installed from PyPI with pipx, run `pipx upgrade tunnelholder` on your client, then check `th --version`.

If you installed 0.1.0 from the GitHub archive with uv, switch to PyPI on your client with `uv tool install --force tunnelholder` or use `uv tool install --force 'tunnelholder[macos]'` if you installed the extra.

Upgrade every client that uses a holder before updating that holder, because provisioning it from a client still on 0.1.1 reinstalls the older version. Then run `th holder update NAME` on the client for every configured holder. Version 0.2.0 introduces holder interface version 2. Until a holder speaks interface 2, `th tunnel up TUNNEL`, `th tunnel status`, `th status`, `th check` and `th doctor` can report a `holder-version` problem and suggest `th holder provision NAME`. Follow the [holder upgrade steps](holders.md#update-holders-after-a-client-upgrade).

To remove a managed Lima holder, run `th holder delete vm` on the Mac while TunnelHolder is still installed. Read the confirmation prompt before deleting the guest and its pinned host key. Then run `th ssh remove` on your client. If it prints an `Include` line to remove by hand, remove that line from your SSH configuration. Finally, run `uv tool uninstall tunnelholder` or `pipx uninstall tunnelholder`, using the installer you chose.

Removal leaves these on the Mac. Remove each one you no longer need from your Mac terminal:

- the AnyConnect sign-in helper: `uv tool uninstall openconnect-sso`;
- Lima, if nothing else uses it: `brew uninstall lima`;
- the configuration file, by default in `~/.config/tunnelholder/` unless `th config init` printed another path: `rm -r "$HOME/.config/tunnelholder"`;
- the saved Lima definition and the AnyConnect helper's own settings (TunnelHolder gives the helper a keyring that stores nothing, so it cannot save your password there; see [what is kept](../SECURITY.md#safety-rules)): `rm -r "$HOME/.local/state/tunnelholder"`;
- `~/.ssh/tunnelholder/`, which keeps the backups of your SSH configuration: `rm -r "$HOME/.ssh/tunnelholder"`;
- uv last, if nothing else uses it: `brew uninstall uv` for a Homebrew install, or [uv's uninstall steps](https://docs.astral.sh/uv/getting-started/installation/#uninstallation) for the standalone installer.
