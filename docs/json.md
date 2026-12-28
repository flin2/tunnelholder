# JSON command reference

Run these commands on the client. With `--json`, each command writes one JSON object followed by a newline to standard output. Keep standard error separate for progress, sign-in links and relayed output. Its text can change. Inherit standard error or direct it to a log file. If you pipe it, drain it while the command runs. A background SSH master started by `master up` can keep that pipe open after `th` exits, so read the result line and wait for `th` itself without waiting for standard error to close.

Check the `tunnelholder` version against the versions your program supports. Exit 0 means success, 1 means a failed action or an unhealthy report, and 2 means invalid usage or configuration. Parse the envelope on all three exits. If a command is killed before writing its result, handle the missing line as a subprocess failure.

## Read state and run an action

Run `th status --json` and use each tunnel row's `name` and `holder` together. Show the holder when offering a tunnel to the user, then pass it explicitly with `--on`. For a row with `name` equal to `campus` and `holder` equal to `vm`, run `th tunnel up campus --on vm --json --no-input`. Use the `alias` from a route row for a shared connection.

This Python example inherits standard error and keeps the caller's working directory and environment. It reads `data` and `problems` even when status exits 1.

```python
import json
import subprocess

def report(*args):
    with subprocess.Popen(
        ["th", *args, "--json"],
        stdout=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        start_new_session=True,
    ) as child:
        line = child.stdout.readline()
        code = child.wait()
    if not line:
        raise RuntimeError(f"th exited {code} without a JSON result")
    return code, json.loads(line)

def start_tunnel(row):
    return report("tunnel", "up", row["name"], "--on", row["holder"], "--no-input")

status_code, status = report("status")
tunnels = {(row["name"], row["holder"]): row for row in status["data"].get("tunnels", [])}
problems = status["problems"]
```

Pass the selected row to `start_tunnel`. Use the action's `ok` and `problems` for its outcome, then read status again for current state. If an action fails, `data` is `{}` unless a shared-connection command completed its alias sweep. An unhealthy status, check or doctor preserves the report it collected.

## Run without terminal input

The commands that accept `--no-input` are `th tunnel up campus --on vm --json --no-input`, `th tunnel down campus --on vm --json --no-input` and `th master up cluster-vm --json --no-input`. The option gives up the controlling terminal, disables SSH and holder sudo askpass, and uses batch SSH. Holder start and stop sessions receive no terminal input. VPN sign-in can still open a browser or a sign-in window. Tailscale enrollment can still print a link for the user to open. Show progress and links from standard error. `th key unlock lab` needs a terminal, and unattended `th holder delete vm --yes` needs the explicit confirmation flag.

Failed authentication uses the command's ordinary problem, such as `holder-action` or `holder-unreachable`. To retry when input is needed, run the same command with the same holder and configuration in a terminal, leaving off `--no-input`. For example, use `th tunnel up campus --on vm --json`. Use the same `TUNNELHOLDER_CONFIG` if the caller sets it, including the same working directory if the path is relative.

Both preconditions exit 1 with `data` equal to `{}`.

- `no-input-terminal` means `th` could not give up its controlling terminal. On macOS this happens when `th` is a session leader with a controlling terminal. Start it without a controlling terminal, for example with Python's `start_new_session=True`.
- `no-input-confirm` means a tunnel command encountered an SSH or Lima holder alias with effective `ControlMaster ask` or `autoask`. The affected SSH session is refused before it opens. The check includes command-specific SSH settings when supported. Jump hosts are outside this check.

OpenVPN prompts for a username, password or one-time code (`static-challenge`) require terminal standard input. If any of those prompts is needed under `--no-input` or with nonterminal standard input, the command exits 1 with `no-terminal` and `data` equal to `{}`. A certificate-only profile can start without credential input. For profiles that need a username and password, set `user` and `password_command` to supply them.

With `--no-input`, the initial `password_command` receives standard input from `/dev/null` and can still open its own dialog. Choose a command that can run unattended when the background password helper needs to fetch the password again.

For cancellation, start `th` in its own process group and send `SIGTERM` to that group. Signalling only `th`, as Python's `Popen.terminate()` does, can leave a waiting tunnel stop or a Lima Tailscale start running. Cancelling a Lima Tailscale start ends pending waits and enrollment and leaves established connections alone. Read status again after cancellation because a tunnel launch already in progress can finish. To stop pending work on remote holders after client cancellation, upgrade every client first, then run `th holder update NAME` for each holder. See [Update holders after a client upgrade](holders.md#update-holders-after-a-client-upgrade).

## Fields by command

### The envelope

The entire JSON result is one object, called the `envelope`.

| Field | Meaning |
| --- | --- |
| `tunnelholder` | TunnelHolder package version as a string. |
| `command` | Command name, such as `"check"` or `"tunnel up"`. |
| `ok` | Boolean, true exactly when the exit code is 0. |
| `data` | Command-specific object. |
| `problems` | Array of problems in reporting order, empty on success. |

Each problem is an object at `problems[]`.

| Field | Meaning |
| --- | --- |
| `code` | Problem identifier for programs. |
| `message` | Human-readable description. |
| `fix` | Suggested command or next step as text, or `null`. |

### `th config check --json`

Validation succeeds with the effective configuration path in `data`.

| Field | Meaning |
| --- | --- |
| `path` | Absolute path to the validated configuration file. |

### `th status --json`

Status can succeed with holders down or unreachable. If it cannot observe any status, it exits 1 with `status-unavailable` and retains the rows in `data`.

| Field | Meaning |
| --- | --- |
| `holders` | Array of configured holders. |
| `tunnels` | Array of tunnel and holder pairs. |
| `routes` | Array of generated SSH aliases, including Lima management aliases. |
| `keys` | Array of configured keys. |

Holder fields are at `data.holders[]`.

| Field | Meaning |
| --- | --- |
| `name` | Configured holder name. |
| `kind` | Holder kind, `"lima"`, `"ssh"` or `"local"`. |
| `state` | `"running"`, `"stopped"`, `"missing"`, `"unreachable"` or `"mismatch"`. |
| `version` | Holder's TunnelHolder package version as a string, or `null` if unknown. |
| `interface` | Holder protocol version as an integer, or `null` if unknown. |

Tunnel fields are at `data.tunnels[]`.

| Field | Meaning |
| --- | --- |
| `name` | Configured tunnel name. |
| `kind` | Tunnel kind, `"anyconnect"`, `"globalprotect"`, `"openvpn"` or `"tailscale"`. |
| `holder` | Holder for this row. Pass it with `--on` when acting on this tunnel. |
| `state` | `"up"`, `"degraded"`, `"down"` or `"unknown"`. It describes the tunnel itself: its process, interface and routes, and in namespace mode whether the VPN's own DNS servers stopped answering. A destination that does not answer leaves it `"up"`. A VPN running in the other mode is summarized as `"degraded"`. |
| `expected` | Boolean, true when a destination uses this tunnel through this holder. |
| `traffic` | Since 0.4.2. `"confirmed"` when at least one destination answered through the tunnel, including by refusing the connection, or when the VPN's DNS server did. `"unconfirmed"` when nothing answered. With `state` `"up"`, either the destinations or the tunnel may then be at fault. `null` when nothing was checked. |
| `interface` | Recorded VPN device when up or degraded with a record, including a device inside a namespace. Otherwise `null`. |
| `since` | Recorded VPN start time under the same conditions, in ISO 8601 UTC, or `null`. |
| `path` | For a tailnet, `"direct"`, `"peer relay"`, `"relay"` or `"unknown"`. For a VPN, `null`. |
| `region` | Single known relay region when `path` is `"relay"`, or `null`. |
| `destinations` | Since 0.4.2. Array of the configured destinations that use this tunnel through this holder. Empty when there are none. |
| `password_helper` | Optional. Present only when both the configured tunnel and its observed record are OpenVPN and the record uses `credentials = "client"`. The state for this client and the recorded start is `"connected"`, `"retrying"`, `"waiting for a code"` or `"stopped"`. |

Destination fields are at `data.tunnels[].destinations[]`.

| Field | Meaning |
| --- | --- |
| `name` | Configured destination name. |
| `host` | Configured host name or IPv4 address. |
| `port` | Configured port as an integer. |
| `optional` | Boolean from the destination's `optional` setting. |
| `result` | `"ok"` when the port accepts a TCP connection, `"refused"`, `"no response"`, or `null` when it was not checked. A holder older than 0.4.2 reports a refusal as `"no response"`. |

Generated aliases are at `data.routes[]`.

| Field | Meaning |
| --- | --- |
| `alias` | Generated SSH alias. A destination route through a holder includes the holder in the alias. |
| `destination` | Configured destination name, or `null` for a management alias. |
| `via` | Holder name for a route via a holder, or `"direct"` for a direct or management alias. |
| `master` | Boolean from the destination's `master` setting, false for a management alias. |
| `connection` | `"open"` when a shared SSH connection's process ID is observed, otherwise `"closed"`. |
| `pid` | Shared connection's process ID as an integer, or `null`. |
| `age` | Shared connection's age in whole seconds, or `null` if unavailable. |

Key fields are at `data.keys[]`.

| Field | Meaning |
| --- | --- |
| `name` | Configured key name. |
| `fingerprint` | Public key fingerprint as a string, or `null` if unknown. |
| `agent` | Selected SSH agent socket path as a string, or `null` if the path is unknown. |
| `authorized` | Boolean, true when the key was found in the selected agent. |

### `th check --json`

Use the exact generated SSH alias to check a particular route. With no names, the command checks all alternatives. With `--no-login` it skips the final login tests. Exit 2 has no check rows. An `unknown-name` problem returns `{"checks": []}`, and invalid command syntax or configuration loading errors return `{}`. A failing check evaluates its first failing group in full and marks rows in later groups `"skipped"`. Pair the n-th row with `result` equal to `"fail"` with the n-th entry in `problems` to obtain its fix. This unhealthy result exits 1 and keeps the report in `data`.

| Field | Meaning |
| --- | --- |
| `checks` | Array of check rows in evaluation order. |

When a route check advises restarting OpenVPN, the fix gives the down-then-up sequence for the same tunnel and holder.

Each check row is at `data.checks[]`.

| Field | Meaning |
| --- | --- |
| `group` | In order, `"aliases"`, `"holders"`, `"tunnels"`, `"routing"`, `"probes"`, `"connections"`, `"keys"` and `"logins"`. |
| `subject` | Name or label for the item being checked. |
| `result` | `"ok"`, `"fail"`, `"warning"` or `"skipped"`. `"warning"` appears only for a destination with `optional = true` and does not change the exit status. |
| `detail` | Human-readable observation, failure or reason for skipping. |

### `th doctor --json`

Doctor checks prerequisites on the client and its holders. On a holder where an OpenVPN tunnel is expected, the `openvpn` program check reports `minimum` as `"2.6"`. Unhealthy results exit 1 and keep the observed places in `data`.

| Field | Meaning |
| --- | --- |
| `places` | Array of places, client first and then each configured holder. |

Each place is at `data.places[]`.

| Field | Meaning |
| --- | --- |
| `where` | `"client"` or a configured holder name. |
| `system` | Lowercase operating system ID, or `null` if unavailable. |
| `programs` | Array of program checks, empty when there are no checks or observations for this place. |
| `namespace` | Present only for a namespace-mode holder. The capability object can be `null` if unavailable. |

Each program is at `data.places[].programs[]`.

| Field | Meaning |
| --- | --- |
| `name` | Program or package name. |
| `required` | Boolean, true for each program checked. |
| `found` | Boolean, true if found. |
| `version` | Detected version string, or `null`. |
| `minimum` | Minimum version string, or `null` if unspecified. |
| `known_good` | Known working version or environment as text, or `null`. |
| `install` | Suggested install command for the system, or `null`. |

The namespace capability object is at `data.places[].namespace`.

| Field | Meaning |
| --- | --- |
| `available` | Boolean, true when the holder can use the required namespace and TUN device. |
| `reason` | Reason identifier on failure, or `null` on success. |
| `detail` | Human-readable detail on failure, or `null` on success. |

### `th config path --json`

A permission error looking up the configuration path exits 2 with `config-read`. The command skips loading and validation, and a missing file gives a successful result with `exists` false in `data`.

| Field | Meaning |
| --- | --- |
| `path` | Absolute configuration path. |
| `exists` | Boolean, true if the path exists. |

### `th holder start vm --json`

A successful Lima holder start returns `data`.

| Field | Meaning |
| --- | --- |
| `holder` | Name of the Lima holder acted on. |

### `th holder stop vm --json`

A successful Lima holder stop returns `data`.

| Field | Meaning |
| --- | --- |
| `holder` | Name of the Lima holder acted on. |

### `th tunnel up campus --on vm --json`

Without `--on`, the command uses the configured default holder. Use `--replace` to renew a running AnyConnect or GlobalProtect VPN after a successful new sign-in. A running OpenVPN tunnel refuses `--replace`. To restart it, run `th tunnel down vpn --on office --json`, confirm it is down, then run `th tunnel up vpn --on office --json`, using the same tunnel and holder for both commands. A successful start, including when the tunnel was already running, returns `data`.

| Field | Meaning |
| --- | --- |
| `tunnel` | Tunnel name. |
| `holder` | Holder acted on. |

For a running OpenVPN tunnel with client-held credentials, another `tunnel up` can attach a stopped helper or supply a fresh code to a waiting helper without restarting OpenVPN. Give a code once per prompt. On SSH or Lima holders, the helper's dedicated relay needs a fresh, prompt-free SSH login and uses no shared socket. With a local holder, the relay runs locally. Read `password_helper` from status to check the helper. See [OpenVPN recovery](tunnels.md#recover-or-restart-openvpn).

### `th tunnel down campus --on vm --json`

Without `--on`, the command uses the configured default holder. A successful stop returns `data`.

| Field | Meaning |
| --- | --- |
| `tunnel` | Tunnel name. |
| `holder` | Holder acted on. |

### `th master up cluster-vm --json`

With no aliases given, the sweep selects the first route of each destination with `master = true`. If any alias failed, the exit code is 1 and `problems` contains the failed aliases' problems in alias order, with each message prefixed by its alias. A completed sweep always includes `data`.

| Field | Meaning |
| --- | --- |
| `routes` | Array of outcomes, one per alias in the order acted on. |

Each alias outcome is at `data.routes[]`.

| Field | Meaning |
| --- | --- |
| `alias` | SSH alias acted on. |
| `result` | `"opened"`, `"already up"`, `"no shared connection configured"` or `"failed"`. |

### `th master down cluster-vm --json`

Closing shared connections uses the same alias selection and completed-sweep reporting as opening them. A completed sweep includes `data`.

| Field | Meaning |
| --- | --- |
| `routes` | Array of outcomes, one per alias in the order acted on. |

Each alias outcome is at `data.routes[]`.

| Field | Meaning |
| --- | --- |
| `alias` | SSH alias acted on. |
| `result` | `"closed"` (including already closed), `"no shared connection configured"` or `"failed"`. |

### `th key lock lab --json`

A successful lock returns `data`, including when the key was already absent from the agent.

| Field | Meaning |
| --- | --- |
| `key` | Configured key name. |

## Report problem codes

The codes below are defined for the status, check and doctor reports. A command can also fail before producing its report, for example with `usage` or a configuration problem. Display `message` and `fix` for other problems, whose codes may change between versions.

| Code | Meaning |
| --- | --- |
| `alias-mismatch` | Effective SSH alias differs from the generated alias. |
| `holder-missing` | Lima holder is missing or TunnelHolder is missing on a holder. |
| `holder-stopped` | Lima holder is stopped. |
| `holder-unreachable` | Holder could not be contacted or its report could not be read. |
| `holder-version` | Holder protocol version differs from the client's. |
| `tunnel-down` | VPN on the selected holder is down or unavailable. |
| `tunnel-other-mode` | VPN is running in a mode different from the configured holder mode. |
| `tunnel-not-carried` | VPN's current configuration on the holder does not carry the destination. |
| `route-wrong-interface` | A destination route misses the VPN interface. |
| `default-route-on-tunnel` | Default route uses the VPN interface. |
| `probe-failed` | Destination TCP probe did not succeed. |
| `tunnel-silent` | Since 0.4.2. No destination answers through a namespace-mode VPN, and its DNS servers, which answered when it started, do not either. |
| `tailnet-not-running` | Tailscale backend is unavailable or not running. |
| `connection-closed` | Required shared SSH connection is down. |
| `key-locked` | Required key is unavailable or absent from the selected agent. |
| `login-refused` | Batch SSH login failed. |
| `program-missing` | Required program was not found. |
| `program-outdated` | Required program's version failed the minimum-version check. |
| `namespace-unavailable` | Holder could not use namespace mode for its VPN. |
| `status-unavailable` | Status could not observe any state. |
| `unknown-name` | Check could not resolve a name to something it can check. |
