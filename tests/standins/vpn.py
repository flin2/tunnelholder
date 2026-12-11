"""Run two real tunnel helpers over a datagram socket pair."""

import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path

from tunnelholder.tunnel import netns

ADDRESSES = {"a": "10.99.0.1", "b": "10.99.0.2"}


def device(side):
    return f"th-{side}"


def _start(stack, args, **kwargs):
    process = subprocess.Popen(args, **kwargs)
    stack.callback(_stop, process)
    return process


def _stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
    process.wait()


@contextmanager
def vpn(home, env):
    """Yield the sleeper, both helpers, and the environment used to start them."""
    env = {
        **env,
        "TUNNELHOLDER_TEST": "1",
        "TUNNELHOLDER_TEST_NETNS": "real",
    }
    with ExitStack() as processes:
        sleeper = _start(
            processes,
            [
                sys.executable,
                "-c",
                "import time; time.sleep(600)",
                "--script-tun",
                "--pid-file",
                str(home / "openconnect.pid"),
            ],
            env=env,
        )
        ready_dir = netns.ready_path("a", env).parent
        ready_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        helpers = {}
        with ExitStack() as sockets:
            endpoints = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
            for side, peer, endpoint in zip("ab", "ba", endpoints, strict=True):
                sockets.enter_context(endpoint)
                with (home / f"{side}.log").open("w", encoding="utf-8") as log:
                    helpers[side] = _start(
                        processes,
                        [
                            sys.executable,
                            "-m",
                            "tunnelholder",
                            "agent",
                            "namespace",
                            side,
                            ADDRESSES[peer],
                            "--device",
                            device(side),
                            "--ready",
                            str(netns.ready_path(side, env)),
                        ],
                        env={
                            **env,
                            "VPNFD": str(endpoint.fileno()),
                            "VPNPID": str(sleeper.pid),
                            "INTERNAL_IP4_ADDRESS": ADDRESSES[side],
                            "INTERNAL_IP4_MTU": "1400",
                        },
                        pass_fds=(endpoint.fileno(),),
                        stderr=log,
                    )
        deadline = time.monotonic() + 10
        for side, process in helpers.items():
            ready = netns.ready_path(side, env)
            while not ready.is_file():
                if process.poll() is not None or time.monotonic() >= deadline:
                    detail = (home / f"{side}.log").read_text().strip()
                    raise RuntimeError(f"Helper {side} did not become ready. {detail}")
                time.sleep(0.02)
        yield sleeper, helpers, env


def _interrupt(_signal, _frame):
    raise KeyboardInterrupt


def main():
    signal.signal(signal.SIGTERM, _interrupt)
    with tempfile.TemporaryDirectory(prefix="vpn-", dir=Path.cwd()) as directory:
        home = Path(directory)
        (home / ".tunnelholder-test-home").touch()
        (home / "run").mkdir(mode=0o700)
        env = {
            "HOME": str(home),
            "PATH": os.environ["PATH"],
            "XDG_RUNTIME_DIR": str(home / "run"),
            "XDG_STATE_HOME": str(home / "state"),
            "TMPDIR": os.environ.get("TMPDIR", str(home)),
        }
        try:
            with vpn(home, env) as (sleeper, helpers, _):
                print(f"Stand-in VPN PID {sleeper.pid}", flush=True)
                for side, helper in helpers.items():
                    print(
                        f"Helper {side} PID {helper.pid}, address {ADDRESSES[side]}",
                        flush=True,
                    )
                while all(helper.poll() is None for helper in helpers.values()):
                    time.sleep(0.2)
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
