"""Implement stand-in commands on a test home's state and call log."""

import fcntl
import getopt
import hashlib
import json
import os
import re
import select
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import zipfile
from ipaddress import ip_address, ip_network
from pathlib import Path
from threading import Thread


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
                    "aliases": {},
                    "addresses": {},
                    "management_workers": {},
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

    def record(self, program, args, stdin=None, *, stdin_sha256=None, **details):
        call = {"program": program, "args": args, "home": str(self.home), **details}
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
            disconnects = []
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
                    linked = (
                        helper
                        or namespace.get("openvpn")
                        or namespace.get("openconnect")
                        if namespace
                        else None
                    )
                    process = data["processes"][pid]
                    if signal != "KILL" and (setup := process.pop("disconnect", None)):
                        disconnects.append((pid, setup))
                    else:
                        self._end_process(data, pid)
                    if linked is not None and linked in data["processes"]:
                        self._end_process(data, linked)
            return int(missing), disconnects

        status, disconnects = self.update(mutate)
        for pid, setup in disconnects:
            _run_script(
                setup,
                reason="disconnect",
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
            )

            def end(data, pid=pid):
                if pid in data["processes"]:
                    self._end_process(data, pid)

            self.update(end)
        return status

    def _end_process(self, data, pid):
        process = data["processes"].pop(pid)
        shutil.rmtree(self.home / "proc" / pid)
        device = _option(process["args"], "--interface", "-i", "--dev")
        if device and not process.get("namespace_openvpn"):
            data["interfaces"].pop(device, None)
            data["aliases"].pop(device, None)
            data["addresses"].pop(device, None)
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
        if path := _option(process["args"], "--pid-file", "--writepid"):
            pid_file = Path(path).resolve()
            if pid_file.is_relative_to(self.home.resolve()) and pid_file.is_file():
                if pid_file.read_text(encoding="ascii").strip() == pid:
                    pid_file.unlink()

        if path := _option(process["args"], "--management"):
            sock = Path(path)
            if sock.resolve().is_relative_to(self.home.resolve()) and sock.is_socket():
                sock.unlink(missing_ok=True)

    def finish_openvpn_workers(self):
        """Stop and drain any management stand-ins left by the test."""
        deadline = time.monotonic() + 5
        workers = self.load()["management_workers"]
        for pid, entry in workers.items():
            State(self.root, Path(entry["home"])).signal([pid], "TERM")
        while self.load()["management_workers"]:
            if time.monotonic() >= deadline:
                raise RuntimeError("OpenVPN management stand-ins did not stop")
            time.sleep(0.05)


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


_PROMPT_DISPLAY = ("DISPLAY", "WAYLAND_DISPLAY", "WAYLAND_SOCKET")
_SUDO_TERMINAL_REQUIRED = (
    "sudo: a terminal is required to read the password; either use the -S option "
    "to read from standard input or configure an askpass helper"
)


def _null_stdin():
    try:
        return os.path.samestat(os.fstat(0), os.stat(os.devnull))
    except OSError:
        return False


def _password_prompt(state, program, args, helper_var, requirement=""):
    helper = os.environ.get(helper_var)
    display = any(os.environ.get(var) for var in _PROMPT_DISPLAY)
    prefer_helper = requirement == "force" or (requirement == "prefer" and display)
    if not prefer_helper:
        try:
            terminal = os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY)
        except OSError:
            pass
        else:
            try:
                state.record(program, args, event="tty")
                os.write(terminal, f"{program} password: ".encode())
                if select.select([terminal], [], [], 5)[0]:
                    os.read(terminal, 1024)
            finally:
                os.close(terminal)
            return True
    if helper and requirement != "never" and (display or requirement == "force"):
        state.record(program, args, event="askpass")
        subprocess.run([helper], stdin=subprocess.DEVNULL, timeout=5, check=False)
        return True
    return False


def _ssh_password_refused(state, data, host, address, args, options):
    replies = data["replies"]
    password_hosts = {
        key.removeprefix("ssh password ")
        for key, reply in replies.items()
        if key.startswith("ssh password ") and reply.get("password_required")
    }
    if not password_hosts:
        return False
    options_dict = dict(options)
    if "-W" not in options_dict:
        config = ["-F", options_dict["-F"]] if "-F" in options_dict else []
        found = subprocess.run(
            [data["real_ssh"], *config, "-G", "--", address],
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        ).stdout
        settings = dict(
            line.split(maxsplit=1) for line in found.splitlines() if " " in line
        )
        jump = settings.get("proxyjump")
        if jump in password_hosts:
            target = f"{settings['hostname']}:{settings['port']}"
            result = subprocess.run(
                [sys.argv[0], *config, "-W", target, jump], timeout=8, check=False
            )
            if result.returncode:
                return True
    if host not in password_hosts:
        return False
    if not any(
        flag == "-o" and value.lower() == "batchmode=yes" for flag, value in options
    ):
        _password_prompt(
            state, "ssh", args, "SSH_ASKPASS", os.environ.get("SSH_ASKPASS_REQUIRE", "")
        )
    print("Permission denied (publickey,password).", file=sys.stderr)
    return True


def _ssh(state, args):
    options, destination = getopt.getopt(
        args, "46AaCfGgKkMNnqsTtVvXxYyB:b:c:D:E:e:F:I:i:J:L:l:m:O:o:P:p:Q:R:S:W:w:"
    )
    option_list = options
    options = dict(option_list)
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
    if not operation and _ssh_password_refused(
        state, data, host, address, args, option_list
    ):
        state.record("ssh", args)
        return 255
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

        status = state.update(mutate)
        if not operation and status == 0:
            return _reply(data["replies"].get(f"ssh -M -N -f {host}", {}))
        return status

    replies = data["hosts"].get(host, {})
    command = " ".join(remote)
    reply = replies.get(command)
    separate = data["replies"].get(f"ssh separate-session {host}")
    if separate is not None and "agent_verbs" in separate:
        verb = shlex.split(command)[6:7]
        if not verb or verb[0] not in separate["agent_verbs"]:
            separate = None
    stdin_is_null = separate is not None and _null_stdin()
    if "-n" in options:
        # As with OpenSSH, the session reads end of file, not the caller's input.
        null = os.open(os.devnull, os.O_RDONLY)
        os.dup2(null, 0)
        os.close(null)
    if (
        separate is not None
        and "-t" not in options
        and host in data["loopback_holders"]
        and remote
    ):
        return _loopback_separate(
            state, host, command, args, separate, stdin_is_null=stdin_is_null
        )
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
        return _loopback(_loopback_home(state, host), command)
    return 255


def _loopback_home(state, host):
    short = state.root / "h" / host
    if (short / ".short-state").is_file():
        return short
    return state.root / "hosts" / host / "home"


def _loopback_env(home):
    env = {
        "HOME": str(home),
        "PATH": f"{home / 'bin'}:{home / '.local/bin'}",
        "LC_ALL": "C",
        "PYTHONDONTWRITEBYTECODE": "1",
        "TMPDIR": str(home / "tmp"),
        "XDG_RUNTIME_DIR": str(home / "run"),
        "XDG_CACHE_HOME": str(home / ".cache"),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "XDG_STATE_HOME": str(
            home / ("s" if (home / ".short-state").exists() else ".local/state")
        ),
        "TUNNELHOLDER_TEST": "1",
    }
    for variable in (
        "TUNNELHOLDER_TEST_WAIT",
        "TUNNELHOLDER_TEST_START",
        "TUNNELHOLDER_TEST_NETNS",
        "TUNNELHOLDER_TEST_LOCK_INTERVAL",
    ):
        if value := os.environ.get(variable):
            env[variable] = value
    return env


def _loopback(home, command):
    env = _loopback_env(home)
    # Cancellation of the loopback session goes directly to the agent command.
    os.chdir(home)
    os.execve("/bin/sh", ["/bin/sh", "-c", command], env)


def _forward_input(fd):
    with os.fdopen(fd, "wb") as destination:
        try:
            while chunk := os.read(0, 65536):
                destination.write(chunk)
                destination.flush()
        except BrokenPipeError:
            pass


def _loopback_separate(state, host, command, args, reply, *, stdin_is_null):
    home = _loopback_home(state, host)
    hung_up = False

    def hangup(*_):
        nonlocal hung_up
        hung_up = True

    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, hangup)
    with subprocess.Popen(
        ["/bin/sh", "-c", command],
        env={**_loopback_env(home), **reply.get("environment", {})},
        cwd=home,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    ) as child:
        try:
            state.record(
                "ssh",
                args,
                agent_pid=child.pid,
                ssh_pid=os.getpid(),
                stdin_is_null=stdin_is_null,
            )
            input_fd = os.dup(child.stdin.fileno())
            child.stdin.close()
            Thread(target=_forward_input, args=(input_fd,), daemon=True).start()
            streams = {child.stdout: sys.stdout.buffer, child.stderr: sys.stderr.buffer}
            while streams:
                gate = reply.get("close_stdout")
                if child.stdout in streams and (
                    hung_up or (gate and (state.root / gate).is_file())
                ):
                    child.stdout.close()
                    del streams[child.stdout]
                    state.record(
                        "ssh", args, event="channel-closed", agent_pid=child.pid
                    )
                ready, _, _ = select.select(list(streams), [], [], 0.02)
                for source in ready:
                    written = streams[source]
                    if data := os.read(source.fileno(), 65536):
                        if hung_up:
                            # Drain stderr so the agent can exit cleanly.
                            continue
                        try:
                            written.write(data)
                            written.flush()
                        except BrokenPipeError:
                            # Closing the reader tells the agent the client is gone.
                            source.close()
                            del streams[source]
                    else:
                        del streams[source]
            status = child.wait(timeout=10)
            state.record(
                "ssh", args, event="agent-exit", agent_pid=child.pid, status=status
            )
            return status if status >= 0 else 128 - status
        finally:
            if child.poll() is None:
                child.kill()


_FILE_TOOLS = {"chmod", "mkdir", "mktemp", "mv", "rm", "tee"}


def _sudo(state, args):
    index = 0
    while index < len(args) and args[index] == "-n":
        index += 1
    command = args[index:]
    if command == ["-v"]:
        replies = state.load()["replies"]
        key = " ".join(["sudo", *args])
        reply = replies.get(key, {})
        password_required = replies.get("sudo -v", {}).get("password_required")
        if reply.get("password_required", password_required):
            variables = (*_PROMPT_DISPLAY, "SUDO_ASKPASS", "SSH_ASKPASS_REQUIRE")
            state.record(
                "sudo",
                args,
                event="password-required",
                environment={
                    key: os.environ[key] for key in variables if key in os.environ
                },
                stdin_is_null=_null_stdin(),
            )
            if index:
                print("sudo: a password is required", file=sys.stderr)
            elif not _password_prompt(state, "sudo", args, "SUDO_ASKPASS"):
                print(_SUDO_TERMINAL_REQUIRED, file=sys.stderr)
            return 1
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
    if (
        reply.get("require_default_sigterm")
        and signal.getsignal(signal.SIGTERM) != signal.SIG_DFL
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
        "environment": {
            "VPNGATEWAY": reply.get("vpn_gateway", "198.51.100.22"),
            "INTERNAL_IP4_DNS": reply.get("vpn_dns", ""),
        },
        "dns_hook": "--no-host-names" in (_option(args, "--script") or ""),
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
            if setup["dns_hook"] and not reply.get("skip_disconnect"):
                process["disconnect"] = setup
        elif not namespace_mode:
            data["interfaces"][device] = "UP"
            _add_default_route(data, setup)
        if pid_file:
            _write_pid(pid_file, pid, reply)
        if namespace_mode:
            _play_helper(state, data, pid, setup["script"], reply)

    state.update(mutate)
    return _wait_for_gate(state, reply) or _reply(reply)


def _write_pid(path, pid, reply):
    # Model the permissions visible to the holder when root opens the file.
    other = 0o644 & ~reply.get("umask", 0o022) & 0o007
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, other << 6)
    with os.fdopen(fd, "w", encoding="ascii") as stream:
        stream.write(f"{pid}\n")


def _openvpn_log(log, message):
    with Path(log).open("a", encoding="utf-8") as stream:
        stream.write(message + "\n")


def _openvpn(state, args):
    if args == ["--version"]:
        state.record("openvpn", args)
        return _reply(
            state.load()["replies"].get(
                "openvpn --version",
                {
                    "stdout": "OpenVPN 2.6.14 x86_64-pc-linux-gnu [SSL (OpenSSL)] "
                    "[LZO] [LZ4] [EPOLL] [MH/PKTINFO] [AEAD] [DCO]\n"
                },
            )
        )
    if args[:1] == ["--test-management"]:
        return _openvpn_management(state, args[1], int(args[2]))
    if _option(args, "--config") != "stdin":
        state.record("openvpn", args)
        return 2
    state.record("openvpn", args, sys.stdin.read())
    reply = state.load()["replies"].get("openvpn", {})
    device = _option(args, "--dev")
    pid_file = _option(args, "--writepid")
    log = _option(args, "--log-append")
    socket_path = _option(args, "--management")
    for path in (pid_file, log, socket_path):
        if path and not Path(path).resolve().is_relative_to(state.home.resolve()):
            return 2
    if not (device and pid_file and log):
        return 2
    if reply.get("code", 0):
        _openvpn_log(log, reply.get("stderr", "").rstrip("\n"))
        return reply["code"]
    setup = {
        "home": str(state.home),
        "device": device,
        "script": _option(args, "--up"),
        "default_route": bool(reply.get("default_route")),
        "openvpn_log": log,
        "environment": {
            "dev": device,
            "tun_mtu": "1500",
            "ifconfig_local": reply.get("address", "10.8.0.2"),
        },
    }

    def create(data):
        executable = str(Path(sys.argv[0]).resolve())
        pid = state.start_process(data, [executable, *args])
        process = data["processes"][pid]
        process["pgrp"] = os.getpgrp()
        if reply.get("auth_failed"):
            _openvpn_log(log, "AUTH: Received control message: AUTH_FAILED")
            state._end_process(data, pid)
            if reply.get("no_pid"):
                Path(pid_file).unlink(missing_ok=True)
            else:
                _write_pid(pid_file, pid, reply)
        else:
            _write_pid(pid_file, pid, reply)
        return pid

    pid = state.update(create)
    if reply.get("auth_failed") or reply.get("connect") == "never":
        return 0
    if socket_path and "--management-query-passwords" in args:
        _spawn_management(state, pid, socket_path, setup, reply)
    else:
        _openvpn_setup(state, pid, setup, reply)
    return 0


def _openvpn_setup(state, pid, setup, reply):
    if helper := setup.get("namespace"):

        def activate(data):
            if namespace := data["namespaces"].get(helper):
                namespace.update(
                    device=setup["device"],
                    routes=setup["routes"],
                    default=setup["default"],
                )

        state.update(activate)
    elif "setup_after" in reply:

        def schedule(data):
            if process := data["processes"].get(pid):
                process["setup"] = {**setup, "after": reply["setup_after"]}

        state.update(schedule)
    else:
        _set_up(state, pid, setup)


def _spawn_management(state, pid, path, setup, reply):
    entry = {"home": str(state.home), "setup": setup, "reply": reply}

    def register(data):
        data["management_workers"][pid] = entry

    def unregister(data):
        data["management_workers"].pop(pid, None)

    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(path)
            listener.listen()
            state.update(register)
            # The scripted credentials stay in the stand-in's state file.
            subprocess.Popen(
                [
                    state.home / "bin" / "openvpn",
                    "--test-management",
                    pid,
                    str(listener.fileno()),
                ],
                pass_fds=(listener.fileno(),),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
    except OSError:
        state.signal([pid], "TERM")
        state.update(unregister)
        raise


def _openvpn_management(state, pid, fd):
    listener = socket.socket(fileno=fd)
    entry = state.load()["management_workers"][pid]
    reply, setup = entry["reply"], entry["setup"]
    try:
        with listener:
            _serve_openvpn(state, pid, listener, setup, reply)
    finally:
        state.update(lambda data: data["management_workers"].pop(pid, None))
    return 0


def _serve_openvpn(state, pid, listener, setup, reply):
    username = reply.get("username", "user")
    passwords = reply.get("password", "secret")
    if isinstance(passwords, str):
        passwords = [passwords]
    replies = reply.get("management_lines", [])
    question = ">PASSWORD:Need 'Auth' username/password"
    rejected = ">PASSWORD:Verification Failed: 'Auth'"
    greeting = (
        ">INFO:OpenVPN Management Interface Version 5 -- type 'help' for more info"
    )
    connection = None
    index = 0
    pending = True
    ask_at = None
    received = b""
    answers = {}

    def send(*lines):
        connection.sendall(("\n".join(lines) + "\n").encode("utf-8"))

    def marker(name):
        path = state.home / name
        if path.is_file():
            path.unlink()
            return True
        return False

    try:
        while pid in state.load()["processes"]:
            try:
                if connection is None:
                    if not select.select([listener], [], [], 0.05)[0]:
                        continue
                    connection, _ = listener.accept()
                    connection.settimeout(0.2)
                    send(greeting, *replies)
                    if pending:
                        send(question)
                if not pending:
                    if ask_at is None and marker("reject-token"):
                        ask_at = time.monotonic() + 1
                        send(rejected)
                    if (ask_at is not None and time.monotonic() >= ask_at) or marker(
                        "ask-again"
                    ):
                        ask_at = None
                        pending = True
                        send(question)
                if not select.select([connection], [], [], 0.05)[0]:
                    continue
                data = connection.recv(4096)
                if not data:
                    raise EOFError
                received += data
                while b"\n" in received:
                    raw, received = received.split(b"\n", 1)
                    line = raw.decode("utf-8")
                    args = shlex.split(line)
                    if (
                        len(args) != 3
                        or args[0] not in ("username", "password")
                        or args[1] != "Auth"
                    ):
                        send("ERROR: Unsupported command")
                        continue
                    field, _, value = args
                    expected = (
                        username
                        if field == "username"
                        else passwords[min(index, len(passwords) - 1)]
                    )
                    matched = value == expected
                    state.record(
                        "openvpn-management",
                        [field, "matched" if matched else "rejected"],
                        line,
                    )
                    answers[field] = matched
                    if pending and len(answers) == 2:
                        if not all(answers.values()):
                            _openvpn_log(
                                setup["openvpn_log"],
                                "AUTH: Received control message: AUTH_FAILED",
                            )
                            state.signal([pid], "TERM")
                            send(rejected)
                            return
                        if not index and (
                            setup.get("script") or setup.get("namespace")
                        ):
                            _openvpn_setup(state, pid, setup, reply)
                        pending = False
                        index += 1
                        answers.clear()
                        send(
                            "SUCCESS: 'Auth' username entered, but not yet verified",
                            "SUCCESS: 'Auth' password entered, but not yet verified",
                        )
            except (OSError, EOFError):
                if connection is not None:
                    connection.close()
                    connection = None
                received = b""
                answers.clear()
    finally:
        if connection is not None:
            connection.close()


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
        _write_ready(ready, helper, start)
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


def _write_ready(ready, helper, start):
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


def _netns_openvpn(state, args):
    payload = sys.stdin.read()
    state.record("netns", args, payload)
    if len(args) != 4 or args[2] != "--ready":
        return 2
    settings = json.loads(payload)
    ready = Path(args[3])
    device = settings["device"]
    executable = Path(settings["program"])
    command = settings["arguments"]
    pid_file = _option(command, "--writepid")
    log = _option(command, "--log-append")
    socket_path = _option(command, "--management")
    home = state.home.resolve()
    if not (device and ready.is_absolute() and pid_file and log):
        return 2
    if not all(
        Path(path).resolve().is_relative_to(home)
        for path in (ready, executable, pid_file, log, socket_path)
        if path
    ):
        return 2
    reply = state.load()["replies"].get("netns openvpn", {})
    stopped = False

    def stop(_sig, _frame):
        nonlocal stopped
        stopped = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    deadline = time.monotonic() + reply.get("ready_after", 0)
    while not stopped and (
        reply.get("helper") == "none" or time.monotonic() < deadline
    ):
        time.sleep(0.05)
    if stopped:
        return 0
    if reply.get("auth_failed"):
        _openvpn_log(log, "AUTH: Received control message: AUTH_FAILED")
        return 1
    if code := reply.get("code"):
        _openvpn_log(log, reply.get("stderr", "").rstrip("\n"))
        return code
    routes = {
        command[index + 1]: {
            "dev": device,
            "host": command[index + 2] == "255.255.255.255",
        }
        for index, word in enumerate(command)
        if word == "--route"
    }

    def create(data):
        helper = state.start_process(data, [sys.argv[0], *args])
        pid = state.start_process(data, [str(executable), *command])
        data["processes"][pid].update(helper=helper, namespace_openvpn=True)
        data["namespaces"][helper] = {
            "openvpn": pid,
            "device": None,
            "routes": {},
            "default": [],
        }
        return helper, pid, str(data["processes"][helper]["start_time"])

    helper, pid, start = state.update(create)
    try:
        _write_pid(pid_file, pid, reply)
        setup = {
            "namespace": helper,
            "device": device,
            "routes": reply.get("routes", routes),
            "default": reply.get("default", []),
            "openvpn_log": log,
        }
        if reply.get("connect") != "never":
            if socket_path and "--management-query-passwords" in command:
                _spawn_management(state, pid, socket_path, setup, reply)
            else:
                _openvpn_setup(state, pid, setup, reply)
        _write_ready(ready, helper, start)
        while not stopped and pid in state.load()["processes"]:
            time.sleep(0.05)
    finally:
        state.signal([pid], "TERM")
    return 0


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
    if args[:1] == ["openvpn"]:
        return _netns_openvpn(state, args)
    state.record("netns", args)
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
    fields, unknown = getopt.getopt(options, "", ["address=", "probe=", "dns"])
    if unknown:
        return 2
    routes, probes, dns = {}, [], {}
    for flag, value in fields:
        if flag == "--dns":
            # The real helper asks, so a test sets the outcome it wants to see.
            dns = {"dns": namespace["dns"]} if namespace.get("dns") else {}
        elif flag == "--address":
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
                **dns,
            }
        )
    )
    return 0


def _run_script(setup, *, reason="connect", **streams):
    home = Path(setup["home"])
    env = {
        **os.environ,
        "HOME": str(home),
        "PATH": str(home / "bin"),
        "TUNDEV": setup["device"],
        **setup.get("environment", {}),
        "reason": reason,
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
        code = 0
        if setup["script"]:
            code = _run_script(
                setup, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL
            )
        if code and (setup.get("openvpn_log") or setup.get("dns_hook")):
            if log := setup.get("openvpn_log"):
                _openvpn_log(log, "OpenVPN's up hook failed")
            state.signal([pid], "TERM")
        else:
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
    if os.environ.get("reason") == "disconnect":
        return 0
    values = iter(args)
    hosts = []
    for value in values:
        if value == "--name":
            next(values)
        elif value not in {"-v", "--no-fork", "--no-ns-hosts", "--no-host-names"}:
            hosts.append(value)

    def mutate(data):
        reply = data["replies"].get("vpn-slice", {})
        if reply.get("code", 0):
            # It fails before it brings the device up.
            return reply
        if interface in data["interfaces"]:
            data["interfaces"][interface] = "UP"
        for host in hosts:
            if host not in reply.get("skip_hosts", []):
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
        case ["route", ("replace" | "add") as action, host, *details]:
            data = state.load()
            reply = data["replies"].get(f"ip route {action}", {})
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
            target = host.removesuffix("/32")

            def install(data):
                routes = data["routes"]
                if action == "add" and (target in routes or f"{target}/32" in routes):
                    return False
                routes[target] = " ".join(details)
                return True

            if not reply.get("skip") and not state.update(install):
                print("RTNETLINK answers: File exists", file=sys.stderr)
                return 2
            return _reply(reply)
        case ["route", "del", host, "dev", device]:
            reply = state.load()["replies"].get("ip route del", {})
            if reply.get("code", 0) or reply.get("skip"):
                return _reply(reply)

            def remove(data):
                target = host.removesuffix("/32")
                if data["routes"].get(target) != f"dev {device}":
                    return False
                del data["routes"][target]
                return True

            return 0 if state.update(remove) else 2
        case ["route", "get", host]:
            data = state.load()
            if reply := data["replies"].get("ip route get"):
                return _reply(reply)
            routes = data["routes"]
            details = routes.get(host)
            if details is None:
                details = routes.get("default")
                for prefix, route in data.get("subnets", {}).items():
                    if ip_address(host) in ip_network(prefix):
                        details = route
                        break
            if details is None:
                print("ip: RTNETLINK answers: Network is unreachable", file=sys.stderr)
                return 2
            details = details.splitlines()[0]
            route_type, _, rest = details.partition(" ")
            if route_type in {"local", "broadcast"}:
                print(route_type, host, rest)
            else:
                print(host, details)
            return 0
        case ["route", "show", selector] if selector.endswith("/32"):
            for target, route in state.load()["routes"].items():
                if target.removesuffix("/32") == selector.removesuffix("/32"):
                    print(target, route)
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
        case ["addr", "replace", address, "dev", device]:

            def replace_address(data):
                if device not in data["interfaces"]:
                    return 1
                data["addresses"][device] = address
                return 0

            return state.update(replace_address)
        case ["link", "set", "dev", device, "mtu", _, "up"]:

            def set_link(data):
                if device not in data["interfaces"]:
                    return 1
                data["interfaces"][device] = "UP"
                return 0

            return state.update(set_link)
        case ["link", "set", "dev", device, "alias", alias]:

            def set_alias(data):
                if device not in data["interfaces"]:
                    return 1
                if alias:
                    data["aliases"][device] = alias
                else:
                    data["aliases"].pop(device, None)
                return 0

            return state.update(set_alias)
        case ["-j", "-d", "link", "show", "dev", device]:
            data = state.load()
            link = {"ifname": device}
            if kind := data.get("link_kinds", {}).get(device):
                link["linkinfo"] = {"info_kind": kind}
            print(json.dumps([link]))
            return 0
        case ["link", "show", device] | ["link", "show", "dev", device]:
            data = state.load()
            status = data["interfaces"].get(device)
            if status is not None:
                print(f"2: {device}: <{status}> mtu 1500 state {status}")
                if alias := data["aliases"].get(device):
                    print(f"    alias {alias}")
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


def _pending_reply(state, args, reply):
    code = _reply(reply)
    if reply.get("wait_for"):
        sys.stdout.flush()
        sys.stderr.flush()
        state.record(
            Path(sys.argv[0]).name,
            args,
            event="waiting",
            pid=os.getpid(),
            sudo_pid=os.getppid(),
        )
        return _wait_for_gate(state, reply) or code
    return code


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

            return _pending_reply(state, args, state.update(change))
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

            return _pending_reply(state, args, state.update(change))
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
    "openvpn": _openvpn,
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
    # These handlers log after deciding whether they read test input.
    if program not in {"ssh", "openconnect", "openvpn", "netns"}:
        state.record(program, args)
    handler = _HANDLERS[program]
    try:
        return handler(state, args)
    except (getopt.GetoptError, re.error) as error:
        if program == "ssh":
            state.record(program, args)
        print(error, file=sys.stderr)
        return 2
