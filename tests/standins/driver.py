"""Implement stand-in commands on a test home's state and call log."""

import fcntl
import getopt
import hashlib
import json
import os
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path


class State:
    """Keep the test root's state and call log, and the caller's home's processes."""

    def __init__(self, root, home=None):
        self.root = root
        self.home = root if home is None else home

    def initialize(self, real_ssh):
        (self.root / "proc").mkdir()
        (self.root / "calls.jsonl").touch()
        (self.root / "state.json").write_text(
            json.dumps(
                {
                    "real_ssh": real_ssh,
                    "hosts": {},
                    "loopback_holders": [],
                    "masters": {},
                    "processes": {},
                    "next_pid": 1000,
                    "interfaces": {},
                    "namespaces": {},
                    "routes": {},
                    "instances": {},
                    "services": {},
                    "backend_state": "Stopped",
                    "replies": {},
                }
            ),
            encoding="utf-8",
        )

    def load(self):
        with (self.root / "state.json").open(encoding="utf-8") as file:
            fcntl.flock(file, fcntl.LOCK_SH)
            return json.load(file)

    def update(self, fn):
        """Call fn with the locked state, save its mutations, and return its result."""
        with (self.root / "state.json").open("r+", encoding="utf-8") as file:
            fcntl.flock(file, fcntl.LOCK_EX)
            data = json.load(file)
            result = fn(data)
            encoded = json.dumps(data)
            file.seek(0)
            file.write(encoded)
            file.truncate()
            return result

    def calls(self):
        with (self.root / "calls.jsonl").open(encoding="utf-8") as file:
            fcntl.flock(file, fcntl.LOCK_SH)
            return [json.loads(line) for line in file]

    def record(self, program, args, stdin=None, *, stdin_sha256=None):
        call = {"program": program, "args": args, "home": str(self.home)}
        if stdin is not None:
            call["stdin"] = stdin
        if stdin_sha256 is not None:
            call["stdin_sha256"] = stdin_sha256
        with (self.root / "calls.jsonl").open("a", encoding="utf-8") as file:
            fcntl.flock(file, fcntl.LOCK_EX)
            file.write(json.dumps(call) + "\n")

    def start_process(self, data, args, *, start_time=None):
        """Create a process under proc/ while the caller holds the state lock."""
        pid = str(data["next_pid"])
        data["next_pid"] += 1
        comm = Path(args[0]).name
        if start_time is None:
            start_time = int(pid)
        directory = self.home / "proc" / pid
        directory.mkdir(parents=True)
        fields = [pid, f"({comm})", "S", *(["0"] * 18), str(start_time)]
        (directory / "stat").write_text(" ".join(fields) + "\n", encoding="utf-8")
        (directory / "cmdline").write_bytes(os.fsencode("\0".join(args) + "\0"))
        (directory / "comm").write_text(comm + "\n", encoding="utf-8")
        executable = Path(args[0])
        (directory / "exe").symlink_to(
            executable if executable.is_absolute() else self.home / "bin" / comm
        )
        data["processes"][pid] = {"args": args, "comm": comm, "start_time": start_time}
        return pid

    def signal(self, pids, signal):
        def mutate(data):
            missing = False
            for pid in pids:
                if pid not in data["processes"]:
                    missing = True
                elif signal == "INT" and data["processes"][pid].pop(
                    "ignore_first_int", False
                ):
                    continue
                elif signal != "0":
                    helper = data["processes"][pid].get("helper")
                    namespace = data["namespaces"].pop(helper or pid, None)
                    linked = (helper or namespace["openconnect"]) if namespace else None
                    self._end_process(data, pid)
                    if linked is not None and linked in data["processes"]:
                        self._end_process(data, linked)
            return int(missing)

        return self.update(mutate)

    def _end_process(self, data, pid):
        process = data["processes"].pop(pid)
        shutil.rmtree(self.home / "proc" / pid)
        device = _option(process["args"], "--interface", "-i")
        if device:
            data["interfaces"].pop(device, None)
            routes = data["routes"]
            for target, route in list(routes.items()):
                remaining = [
                    line
                    for line in route.splitlines()
                    if f" dev {device} " not in f" {line} "
                ]
                if remaining:
                    routes[target] = "\n".join(remaining)
                else:
                    del routes[target]
        if path := _option(process["args"], "--pid-file"):
            pid_file = Path(path).resolve()
            if pid_file.is_relative_to(self.home.resolve()) and pid_file.is_file():
                if pid_file.read_text(encoding="ascii").strip() == pid:
                    pid_file.unlink()


def _reply(reply):
    if encoding := reply.get("encoding"):
        # Output in another encoding, as a server's banner may be.
        sys.stdout.buffer.write(reply.get("stdout", "").encode(encoding))
        sys.stderr.buffer.write(reply.get("stderr", "").encode(encoding))
        return reply.get("code", 0)
    sys.stdout.write(reply.get("stdout", ""))
    sys.stderr.write(reply.get("stderr", ""))
    return reply.get("code", 0)


def _wait_for_gate(state, reply):
    if gate := reply.get("wait_for"):
        deadline = time.monotonic() + 30
        while not (state.root / gate).is_file():
            if time.monotonic() >= deadline:
                return 124
            time.sleep(0.02)
    return 0


def _login_helper(state, args):
    program = Path(sys.argv[0]).name
    if args == ["--version"]:
        version = {"openconnect-sso": "0.8.1", "gp-saml-gui": "0.1.0"}[program]
        return _reply(
            state.load()["replies"].get(
                f"{program} --version", {"stdout": f"{program} {version}\n"}
            )
        )
    reply = state.load()["replies"].get(program, {})
    if reply.get("ignore_term"):
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
    if pid_file := reply.get("pid_file"):
        (state.root / pid_file).write_text(str(os.getpid()), encoding="utf-8")
    if status := _wait_for_gate(state, reply):
        return status
    for field, variable in (
        ("stdout", "TUNNELHOLDER_TEST_HELPER_OUTPUT"),
        ("stderr", "TUNNELHOLDER_TEST_HELPER_ERROR"),
    ):
        if variable in os.environ:
            reply[field] = os.environ[variable]
    return _reply(reply)


def _option(args, *names):
    for i, arg in enumerate(args):
        name, equals, value = arg.partition("=")
        if name in names:
            if equals:
                return value
            return args[i + 1] if i + 1 < len(args) else None
    return None


def _ssh(state, args):
    options, destination = getopt.getopt(
        args, "46AaCfGgKkMNnqsTtVvXxYyB:b:c:D:E:e:F:I:i:J:L:l:m:O:o:P:p:Q:R:S:W:w:"
    )
    options = dict(options)
    data = state.load()
    if args == ["-V"]:
        state.record("ssh", args)
        return _reply(
            data["replies"].get("ssh -V", {"stderr": "OpenSSH_9.2p1, OpenSSL 3.0.0\n"})
        )
    if "-G" in options:
        state.record("ssh", args)
        os.execv(data["real_ssh"], [data["real_ssh"], *args])
    if not destination:
        state.record("ssh", args)
        return 255

    address, *remote = destination
    host = address.rsplit("@", 1)[-1]
    operation = options.get("-O")
    if operation or {"-M", "-N", "-f"} <= options.keys():
        state.record("ssh", args)
        if operation == "check":
            pid = data["masters"].get(host)
            if pid is None:
                return 255
            print(f"Master running (pid={pid})", file=sys.stderr)
            return 0

        def mutate(current):
            if operation == "exit":
                return 0 if current["masters"].pop(host, None) is not None else 255
            if operation or host not in current["hosts"]:
                return 255
            if host not in current["masters"]:
                current["masters"][host] = current["next_pid"]
                current["next_pid"] += 1
            return 0

        return state.update(mutate)

    if "-n" in options:
        # As with OpenSSH, the session reads end of file, not the caller's input.
        null = os.open(os.devnull, os.O_RDONLY)
        os.dup2(null, 0)
        os.close(null)
    replies = data["hosts"].get(host, {})
    command = " ".join(remote)
    reply = replies.get(command)
    if reply and reply.get("read_stdin"):
        stdin = sys.stdin.buffer.read()
        if len(stdin) >= 64 * 1024:
            state.record("ssh", args, stdin_sha256=hashlib.sha256(stdin).hexdigest())
        else:
            state.record("ssh", args, stdin.decode("utf-8", errors="replace"))
    else:
        state.record("ssh", args)
    if reply is not None:
        return _reply(reply)
    if host in data["loopback_holders"] and remote:
        if "-t" in options and os.isatty(0):
            # The remote terminal merges stderr into the session's stdout.
            os.dup2(1, 2)
        return _loopback(state.root / "hosts" / host / "home", command)
    return 255


def _loopback(home, command):
    env = {
        "HOME": str(home),
        "PATH": f"{home / 'bin'}:{home / '.local/bin'}",
        "LC_ALL": "C",
        "PYTHONDONTWRITEBYTECODE": "1",
        "TMPDIR": str(home / "tmp"),
        "XDG_RUNTIME_DIR": str(home / "run"),
        "XDG_CACHE_HOME": str(home / ".cache"),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "XDG_STATE_HOME": str(home / ".local/state"),
        "TUNNELHOLDER_TEST": "1",
    }
    for variable in (
        "TUNNELHOLDER_TEST_WAIT",
        "TUNNELHOLDER_TEST_START",
        "TUNNELHOLDER_TEST_NETNS",
    ):
        if value := os.environ.get(variable):
            env[variable] = value
    # Cancellation of the loopback session goes directly to the agent command.
    os.chdir(home)
    os.execve("/bin/sh", ["/bin/sh", "-c", command], env)


_FILE_TOOLS = {"chmod", "mkdir", "mktemp", "mv", "rm", "tee"}


def _sudo(state, args):
    index = 0
    while index < len(args) and args[index] == "-n":
        index += 1
    command = args[index:]
    if command == ["-v"]:
        reply = state.load()["replies"].get(" ".join(["sudo", *args]), {})
        return _wait_for_gate(state, reply) or _reply(reply)
    if command and command[0] == "--":
        command = command[1:]
    env = dict(os.environ)
    while command and re.match(r"[A-Za-z_][A-Za-z0-9_]*=", command[0]):
        variable, _, value = command.pop(0).partition("=")
        env[variable] = value
    if not command:
        return 0
    if Path(command[0]).name != "kill":
        executable = command[0]
        if executable == "/usr/local/sbin/tunnelholder-tailscale-update":
            executable = _holder_path(state, executable)
        elif "/" not in executable:
            executable = shutil.which(executable, path=str(state.home / "bin"))
            if executable is None:
                return 127
        if Path(command[0]).name in _FILE_TOOLS:
            # Writes to a guest's system directories land in the holder's home.
            command = [
                command[0],
                *(
                    str(_holder_path(state, arg)) if arg[:1] == "/" else arg
                    for arg in command[1:]
                ),
            ]
        try:
            return subprocess.run(
                command, executable=executable, env=env, check=False
            ).returncode
        except FileNotFoundError:
            return 127
    return _kill(state, command[1:])


def _kill(state, pids):
    signal = "TERM"
    if len(pids) >= 2 and pids[0] == "-s":
        signal, *pids = pids[1:]
    elif pids and pids[0].startswith("-") and pids[0] != "--":
        flag, *pids = pids
        signal = flag[1:]
    if pids and pids[0] == "--":
        pids = pids[1:]
    return state.signal(pids, signal) if pids else 1


def _openconnect(state, args):
    if args == ["--version"]:
        state.record("openconnect", args)
        return _reply(
            state.load()["replies"].get(
                "openconnect --version",
                {"stdout": "OpenConnect version v9.12\nUsing OpenSSL 3.0\n"},
            )
        )
    stdin = (
        sys.stdin.readline()
        if {"--passwd-on-stdin", "--cookie-on-stdin"}.intersection(args)
        else None
    )
    state.record("openconnect", args, stdin)
    reply = state.load()["replies"].get("openconnect", {})
    if reply.get("code", 0):
        return _reply(reply)
    if any(
        os.environ.get(key) != value
        for key, value in reply.get("require_env", {}).items()
    ):
        return 1
    device = _option(args, "--interface", "-i") or reply.get("interface", "tun0")
    pid_file = _option(args, "--pid-file")
    if pid_file and not Path(pid_file).resolve().is_relative_to(state.home.resolve()):
        return 1
    setup = {
        "home": str(state.home),
        "device": device,
        "script": _option(args, "--script"),
        "default_route": bool(reply.get("default_route")),
    }
    namespace_mode = "--script-tun" in args
    background = "--background" in args
    if not namespace_mode and not background and setup["script"]:
        code = _run_script(setup)
        if code:
            return code

    def mutate(data):
        executable = str(Path(sys.argv[0]).resolve()) if pid_file else "openconnect"
        pid = state.start_process(
            data, [executable, *args], start_time=reply.get("start_time")
        )
        process = data["processes"][pid]
        process["pgrp"] = os.getpgrp()
        if reply.get("ignore_first_int"):
            process["ignore_first_int"] = True
        if background and not namespace_mode:
            # As OpenConnect 9 does: the parent writes the PID file and exits
            # before its child creates the device and runs the script. Here the
            # child's work waits for the holder's next few `ip` calls.
            process["setup"] = {**setup, "after": reply.get("setup_after", 2)}
        elif not namespace_mode:
            data["interfaces"][device] = "UP"
            _add_default_route(data, setup)
        if pid_file:
            # OpenConnect, as root, opens it for writing with mode 644 less the
            # umask; a file it creates is root's, so the caller has the other bits.
            other = 0o644 & ~reply.get("umask", 0o022) & 0o007
            fd = os.open(pid_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, other << 6)
            with os.fdopen(fd, "w", encoding="ascii") as stream:
                stream.write(f"{pid}\n")
        if namespace_mode:
            _play_helper(state, data, pid, setup["script"], reply)

    state.update(mutate)
    return _reply(reply)


def _play_helper(state, data, pid, script, reply):
    words = shlex.split(script or "")
    if not words or words.pop(0) != "exec":
        return
    for index in reversed(range(len(words))):
        if words[index] == "--ready":
            words = words[: index + 2]
            break
    state.record("agent namespace", words)
    if reply.get("helper") == "none" or "agent" not in words:
        return
    args = words[words.index("agent") + 1 :]
    if len(args) < 3 or args[0] != "namespace":
        return
    device = _option(args, "--device")
    ready = Path(_option(args, "--ready") or "")
    if not device or not ready.is_absolute():
        return
    if not ready.parent.resolve().is_relative_to(state.home.resolve()):
        return
    addresses = args[
        2 : next(
            (index for index in range(2, len(args)) if args[index].startswith("--")),
            len(args),
        )
    ]
    helper = state.start_process(data, words)
    start = str(data["processes"][helper]["start_time"])
    try:
        ready.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w", dir=ready.parent, encoding="ascii", delete=False
        ) as stream:
            temporary = Path(stream.name)
            try:
                os.fchmod(stream.fileno(), 0o600)
                json.dump({"pid": int(helper), "pid_start": start}, stream)
                stream.close()
                temporary.replace(ready)
            finally:
                temporary.unlink(missing_ok=True)
    except OSError:
        state._end_process(data, helper)
        return
    data["processes"][pid]["helper"] = helper
    data["namespaces"][helper] = {
        "openconnect": pid,
        "device": device,
        "routes": reply.get(
            "routes", {address: {"dev": device, "host": True} for address in addresses}
        ),
        "default": reply.get("default", []),
    }


def _fake_start_time(home, pid):
    try:
        stat = (home / "proc" / pid / "stat").read_text()
        return stat.rsplit(")", 1)[1].split()[19]
    except (OSError, IndexError, UnicodeError):
        return None


def _netns_probe(address, port):
    if not address.startswith("127."):
        return False
    try:
        socket.inet_pton(socket.AF_INET, address)
        with socket.create_connection((address, port), timeout=1):
            return True
    except OSError:
        return False


def _netns(state, args):
    data = state.load()
    if args == ["capability"]:
        print(
            json.dumps(
                data["replies"].get(
                    "netns capability",
                    {"available": True, "reason": None, "detail": None},
                )
            )
        )
        return 0
    if len(args) < 3 or args[0] not in {"join", "inspect"}:
        return 2
    command, pid, pid_start, *rest = args
    if not pid.isascii() or not pid.isdecimal():
        return 2
    namespace = data["namespaces"].get(pid)
    exists = namespace is not None and _fake_start_time(state.home, pid) == pid_start
    if command == "join":
        return 2 if rest else int(not exists)
    if not exists:
        print("null")
        return 0
    if not rest:
        return 2
    device, *options = rest
    fields, unknown = getopt.getopt(options, "", ["address=", "probe="])
    if unknown:
        return 2
    routes, probes = {}, []
    for flag, value in fields:
        if flag == "--address":
            routes[value] = namespace["routes"].get(value, {"dev": None, "host": False})
        else:
            address, _, port = value.partition(":")
            port = int(port)
            probes.append(
                {"address": address, "port": port, "ok": _netns_probe(address, port)}
            )
    print(
        json.dumps(
            {
                "device": device == namespace["device"],
                "routes": routes,
                "default": namespace["default"],
                "probes": probes,
            }
        )
    )
    return 0


def _run_script(setup, **streams):
    home = Path(setup["home"])
    env = {
        **os.environ,
        "HOME": str(home),
        "PATH": str(home / "bin"),
        "TUNDEV": setup["device"],
        "reason": "connect",
    }
    command = ["/bin/sh", "-c", setup["script"]]
    return subprocess.run(command, env=env, check=False, **streams).returncode


def _add_default_route(data, setup):
    if setup["default_route"]:
        old = data["routes"].get("default")
        route = f"dev {setup['device']}"
        data["routes"]["default"] = f"{old}\n{route}" if old else route


def _set_up(state, pid, setup):
    """Do the background child's work, unless the process has been stopped."""

    def create(data):
        if pid in data["processes"]:
            # A new device is down until the script brings it up.
            data["interfaces"][setup["device"]] = "DOWN"
            return True
        return False

    if state.update(create):
        if setup["script"]:
            _run_script(setup, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        state.update(lambda data: _add_default_route(data, setup))


def _advance_setups(state):
    """Count one `ip` call against each pending setup and complete those due."""

    def count(data):
        due = []
        for pid, process in data["processes"].items():
            if "setup" in process:
                process["setup"]["after"] -= 1
                if process["setup"]["after"] <= 0:
                    due.append((pid, process.pop("setup")))
        return due

    if not any("setup" in p for p in state.load()["processes"].values()):
        return
    for pid, setup in state.update(count):
        _set_up(state, pid, setup)


def _vpn_slice(state, args):
    if args == ["--version"]:
        return _reply(
            state.load()["replies"].get(
                "vpn-slice --version", {"stdout": "vpn-slice 0.16.1\n"}
            )
        )
    interface = os.environ.get("TUNDEV")
    if not interface:
        return 1

    def mutate(data):
        reply = data["replies"].get("vpn-slice", {})
        if reply.get("code", 0):
            # It fails before it brings the device up.
            return reply
        if interface in data["interfaces"]:
            data["interfaces"][interface] = "UP"
        for host in args:
            if host != "-v" and host not in reply.get("skip_hosts", []):
                data["routes"][host] = f"dev {interface}"
        data["routes"].update(reply.get("routes", {}))
        return reply

    return _reply(state.update(mutate))


def _dig(state, args):
    if args == ["-v"]:
        return _reply(state.load()["replies"].get("dig -v", {"stdout": "DiG 9.18.1\n"}))
    return 2


def _ip(state, args):
    code = _ip_answer(state, args)
    sys.stdout.flush()
    _advance_setups(state)
    return code


def _ip_answer(state, args):
    if args == ["-V"]:
        return _reply(
            state.load()["replies"].get(
                "ip -V", {"stdout": "ip utility, iproute2-6.1.0\n"}
            )
        )
    while args and args[0] in {"-4", "-o"}:
        args = args[1:]
    match args:
        case ["route", "replace", host, *details]:
            data = state.load()
            reply = data["replies"].get("ip route replace", {})
            if reply.get("code", 0):
                return _reply(reply)
            # As the kernel, a device tracked here must exist and be up; other
            # devices, such as eth0, are taken to exist.
            device = _option(details, "dev")
            status = data["interfaces"].get(device)
            processes = data["processes"].values()
            pending = {p["setup"]["device"] for p in processes if "setup" in p}
            if status is None and device in pending:
                print(f'Cannot find device "{device}"', file=sys.stderr)
                return 1
            if status not in (None, "UP"):
                print("Error: Device for nexthop is not up.", file=sys.stderr)
                return 2
            if not reply.get("skip"):
                state.update(
                    lambda data: data["routes"].update(
                        {host.removesuffix("/32"): " ".join(details)}
                    )
                )
            return _reply(reply)
        case ["route", "get", host]:
            data = state.load()
            if reply := data["replies"].get("ip route get"):
                return _reply(reply)
            routes = data["routes"]
            details = routes.get(host, routes.get("default"))
            if details is None:
                print("ip: RTNETLINK answers: Network is unreachable", file=sys.stderr)
                return 2
            print(host, details.splitlines()[0])
            return 0
        case ["route", "show", ("default" | "0.0.0.0/0") as selector]:
            # As BusyBox, which ignores "default" as a selector and lists every route.
            routes = state.load()["routes"]
            for target, route in routes.items():
                if selector == "default" or target == "default":
                    for details in route.splitlines():
                        # Multipath next hops are indented continuation lines.
                        print(
                            details if details[:1].isspace() else f"{target} {details}"
                        )
            return 0
        case ["link", "show", device] | ["link", "show", "dev", device]:
            status = state.load()["interfaces"].get(device)
            if status is not None:
                print(f"2: {device}: <{status}> mtu 1500 state {status}")
                return 0
            print(f"ip: can't find device '{device}'", file=sys.stderr)
            return 2
    return 2


def _pgrep(state, args):
    options, patterns = getopt.getopt(args, "afx")
    options = dict(options)
    if len(patterns) != 1:
        return 2
    pattern = re.compile(patterns[0])
    matches = []
    for pid, process in state.load()["processes"].items():
        command = " ".join(process["args"])
        value = command if "-f" in options else process["comm"]
        match = pattern.fullmatch(value) if "-x" in options else pattern.search(value)
        if match:
            matches.append(f"{pid} {command}" if "-a" in options else pid)
    if matches:
        print(*matches, sep="\n")
    return 0 if matches else 1


def _ps(state, args):
    match args:
        case ["-o", "etime=", "-p", pid]:
            data = state.load()
            if pid in data["processes"] or pid in map(str, data["masters"].values()):
                print("    00:42")
                return 0
            return 1
    return 2


def _limactl(state, args):
    if args == ["--version"]:
        return _reply(
            state.load()["replies"].get(
                "limactl --version", {"stdout": "limactl version 2.1.2\n"}
            )
        )
    positionals = []
    remaining = iter(args)
    for arg in remaining:
        if arg in {"--log-level", "--timeout", "--format", "--name"}:
            next(remaining, None)
        elif not arg.startswith("-"):
            positionals.append(arg)
    match positionals:
        case ["list", *names]:
            data = state.load()
            if reply := data["replies"].get("limactl list"):
                return _reply(reply)
            instances = data["instances"]
            for name in names or instances:
                if name in instances:
                    instance = instances[name]
                    if "--json" in args:
                        print(json.dumps({**instance, "name": name}))
                    elif _option(args, "--format") == "{{.Status}}":
                        print(instance["status"])
                    else:
                        print(name, instance["status"])
            return 0
        case ["shell", name, "cat", "/etc/ssh/ssh_host_ed25519_key.pub"]:
            if reply := state.load()["replies"].get("limactl shell"):
                return _reply(reply)
            instance = state.load()["instances"].get(name)
            if instance is None or instance["status"] != "Running":
                return 1
            print(
                instance.get(
                    "host_key",
                    "ssh-ed25519 "
                    "AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                )
            )
            return 0
        case [("start" | "stop" | "delete") as operation, name]:
            reply = state.load()["replies"].get(f"limactl {operation}", {})
            if status := _wait_for_gate(state, reply):
                return status
            if reply.get("code"):
                return _reply(reply)
            create_name = _option(args, "--name") if operation == "start" else None

            def mutate(data):
                instances = data["instances"]
                if create_name is not None:
                    template = Path(name).resolve()
                    if (
                        create_name in instances
                        or not template.is_relative_to(state.home.resolve())
                        or not template.is_file()
                    ):
                        return 1
                    instances[create_name] = {"status": "Running"}
                elif name not in instances:
                    return 1
                elif operation == "delete":
                    del instances[name]
                else:
                    instances[name]["status"] = (
                        "Running" if operation == "start" else "Stopped"
                    )
                return 0

            return state.update(mutate)
    return 2


def _tailscale(state, args):
    match args:
        case ["status"] | ["status", "--json"]:

            def observe(data):
                key = " ".join(["tailscale", *args])
                reply = data["replies"].get(key)
                # A list of replies is used up in order, then the state answers.
                if isinstance(reply, list) and reply:
                    return reply.pop(0)
                if isinstance(reply, dict):
                    return reply
                fixture = data.get("tailscale_status", {})
                backend = fixture.get("BackendState", data["backend_state"])
                pending = data.get("backend_states")
                if pending:
                    backend = pending.pop(0)
                    data["backend_state"] = backend
                    if fixture:
                        fixture["BackendState"] = backend
                payload = {**fixture, "BackendState": backend}
                return {
                    "stdout": (json.dumps(payload) if "--json" in args else backend)
                    + "\n"
                }

            return _reply(state.update(observe))
        case ["up", *flags] | ["down", *flags]:
            operation = args[0]
            if operation == "down" and flags:
                return 2
            if any(not flag.startswith("--") or "=" not in flag for flag in flags):
                return 2
            backend = "Running" if operation == "up" else "Stopped"

            def change(data):
                reply = data["replies"].get(f"tailscale {operation}", {})
                if not reply.get("code"):
                    data["backend_state"] = backend
                    if "tailscale_status" in data or _option(flags, "--hostname"):
                        fixture = data.setdefault("tailscale_status", {})
                        fixture["BackendState"] = backend
                        if device := _option(flags, "--hostname"):
                            fixture.setdefault("Self", {})["HostName"] = device
                return reply

            return _reply(state.update(change))
        case ["version"]:
            return _reply(
                state.load()["replies"].get("tailscale version", {"stdout": "1.2.3\n"})
            )
    return 2


def _rc_service(state, args):
    # OpenRC knows a service by its script; a test may also declare it in the state.
    name = args[0] if args else ""
    if name not in state.load()["services"] and not (
        name and _holder_path(state, f"/etc/init.d/{name}").is_file()
    ):
        print(f" * rc-service: service `{name}' does not exist", file=sys.stderr)
        return 1
    match args:
        case [name, "status"]:

            def observe(data):
                # Scripted replies first, such as OpenRC's 8 for a starting service.
                reply = data["replies"].get(f"rc-service {name} status")
                if isinstance(reply, list) and reply:
                    return reply.pop(0)
                status = data["services"].get(name, "stopped")
                code = 0 if status == "started" else 3
                return {"stdout": f" * status: {status}\n", "code": code}

            return _reply(state.update(observe))
        case [name, ("start" | "stop" | "restart") as operation]:
            status = "stopped" if operation == "stop" else "started"

            def change(data):
                reply = data["replies"].get(f"rc-service {name} {operation}", {})
                if isinstance(reply, list):
                    reply = reply.pop(0) if reply else {}
                if not reply.get("code"):
                    data["services"][name] = status
                return reply

            return _reply(state.update(change))
    return 2


def _curl(state, args):
    base = "https://pkgs.tailscale.com/stable/"
    urls = [arg for arg in args if arg.startswith(("https://", "http://"))]
    if len(urls) != 1 or not urls[0].startswith(base) or not _option(args, "-o"):
        return 2
    name = urls[0][len(base) :]
    if name == "?mode=json":
        name = "stable.json"
    elif not re.fullmatch(
        r"tailscale_[0-9]+\.[0-9]+\.[0-9]+_(amd64|arm64)\.tgz(\.sha256)?", name
    ):
        return 22
    source = (state.home / "curl" / name).resolve()
    destination = Path(_option(args, "-o")).resolve()
    if not all(
        path.is_relative_to(state.home.resolve()) for path in (source, destination)
    ):
        return 2
    try:
        shutil.copyfile(source, destination)
    except OSError:
        return 22
    return 0


def _apk(state, args):
    if len(args) < 2 or args[0] != "add":
        return 2
    return _reply(state.load()["replies"].get(" ".join(["apk", *args]), {}))


def _nft(state, args):
    match args:
        case ["--version"]:
            return _reply(
                state.load()["replies"].get(
                    "nft --version", {"stdout": "nftables v1.0.6\n"}
                )
            )
        case ["-c", "-f", source] | ["-f", source]:
            if not (mapped := _holder_path(state, source)).is_file():
                print(f"nft: {source}: no file at {mapped}", file=sys.stderr)
                return 1
            return _reply(state.load()["replies"].get(" ".join(["nft", *args]), {}))
    return 2


def _rc_update(state, args):
    match args:
        case ["add", service, runlevel]:

            def enable(data):
                services = data.setdefault("runlevels", {}).setdefault(runlevel, [])
                if service not in services:
                    services.append(service)

            state.update(enable)
            return 0
    return 2


def _holder_path(state, path):
    home = state.home.resolve()
    path = Path(os.path.abspath(path))
    if path.is_relative_to(state.home) or path.is_relative_to(home):
        mapped = path.resolve()
    else:
        # Stand in for writes to or reads from a guest's system directory.
        mapped = (home / path.relative_to(path.anchor)).resolve()
    if not mapped.is_relative_to(home):
        raise ValueError("stand-in path leaves the holder's test home")
    return mapped


def _install(state, args):
    match args:
        case ["-m", mode, source, destination]:
            source = _holder_path(state, source)
            destination = _holder_path(state, destination)
            try:
                shutil.copyfile(source, destination)
                destination.chmod(int(mode, 8))
            except (OSError, ValueError) as error:
                print(error, file=sys.stderr)
                return 1
            return 0
    return 2


def _python3(state, args):
    if args == ["--version"]:
        reply = state.load()["replies"].get(
            "python3 --version", {"stdout": f"Python {sys.version.split()[0]}\n"}
        )
        return _reply(reply)
    if args:
        archive = Path(args[0]).resolve()
        if archive.is_relative_to(state.home.resolve()) and zipfile.is_zipfile(archive):
            os.execv(sys.executable, [sys.executable, *args])
    return 2


_HANDLERS = {
    "ssh": _ssh,
    "sudo": _sudo,
    "openconnect": _openconnect,
    "netns": _netns,
    "kill": _kill,
    "vpn-slice": _vpn_slice,
    "dig": _dig,
    "ip": _ip,
    "pgrep": _pgrep,
    "ps": _ps,
    "openconnect-sso": _login_helper,
    "gp-saml-gui": _login_helper,
    "limactl": _limactl,
    "tailscale": _tailscale,
    "rc-service": _rc_service,
    "curl": _curl,
    "apk": _apk,
    "nft": _nft,
    "rc-update": _rc_update,
    "install": _install,
    "python3": _python3,
}


def install(home, root=None):
    """Write one entry script per stand-in using the test's Python interpreter.

    The stand-ins keep their state and call log in the test root under any HOME.
    """
    root = home if root is None else root
    directory = home / "bin"
    directory.mkdir()
    root_process = home / "proc" / "1"
    root_process.mkdir(parents=True)
    fields = ["1", "(init)", "S", *(["0"] * 18), "1"]
    (root_process / "stat").write_text(" ".join(fields) + "\n", encoding="ascii")
    entry = (
        f"#!{sys.executable}\n"
        "import sys\n"
        f"sys.path.insert(0, {str(Path(__file__).resolve().parent)!r})\n"
        "from driver import main\n"
        f"raise SystemExit(main({str(root)!r}))\n"
    )
    for program in _HANDLERS:
        path = directory / program
        path.write_text(entry, encoding="utf-8")
        path.chmod(0o700)


def main(root):
    state = State(Path(root), Path.home())
    program = Path(sys.argv[0]).name
    args = sys.argv[1:]
    # These two handlers log after deciding whether they read test input.
    if program not in {"ssh", "openconnect"}:
        state.record(program, args)
    handler = _HANDLERS[program]
    try:
        return handler(state, args)
    except (getopt.GetoptError, re.error) as error:
        if program == "ssh":
            state.record(program, args)
        print(error, file=sys.stderr)
        return 2
