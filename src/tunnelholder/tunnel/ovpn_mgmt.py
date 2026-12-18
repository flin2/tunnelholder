"""Exchange credentials with OpenVPN over its private management socket."""

import socket
import time


class Rejected(Exception):
    """OpenVPN reported that the credentials were refused."""


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("OpenVPN management exchange timed out.")
    return remaining


def connect(path, deadline, alive):
    """Connect before the deadline while the OpenVPN process is alive."""
    while alive():
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(_remaining(deadline))
            sock.connect(str(path))
            if not alive():
                raise EOFError("OpenVPN exited before the management exchange.")
            sock.settimeout(None)
            return sock
        except (FileNotFoundError, ConnectionRefusedError):
            sock.close()
            time.sleep(min(0.05, _remaining(deadline)))
        except BaseException:
            sock.close()
            raise
    raise EOFError("OpenVPN exited before its management socket was ready.")


def lines(sock, *, deadline=None):
    """Yield complete lines without reading ahead into the next exchange."""
    line = bytearray()
    original_timeout = sock.gettimeout()
    while True:
        if deadline is not None:
            sock.settimeout(_remaining(deadline))
        try:
            byte = sock.recv(1)
        finally:
            if deadline is not None:
                sock.settimeout(original_timeout)
        if not byte:
            return
        if byte == b"\n":
            yield line.rstrip(b"\r").decode("utf-8", errors="replace")
            line.clear()
        else:
            line.extend(byte)
            if len(line) > 65536:
                raise OSError("OpenVPN sent an oversized management line.")


def question(line):
    prefix = ">PASSWORD:Need 'Auth' username/password"
    return line == prefix or line.startswith(prefix + " SC:")


def refused(line):
    return line == ">PASSWORD:Verification Failed: 'Auth'"


def token(line):
    return line.startswith(">PASSWORD:Auth-Token:")


def quote(value):
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def answer(sock, username, password, deadline):
    """Send the two Auth commands and wait for both acknowledgements."""
    if any(char in username or char in password for char in "\r\n\0"):
        raise ValueError("OpenVPN credentials must occupy one line.")
    original_timeout = sock.gettimeout()
    command = f'username "Auth" {quote(username)}\npassword "Auth" {quote(password)}\n'
    sock.settimeout(_remaining(deadline))
    try:
        sock.sendall(command.encode("utf-8"))
    finally:
        sock.settimeout(original_timeout)
    successes = 0
    for line in lines(sock, deadline=deadline):
        if refused(line):
            raise Rejected
        if line.startswith("ERROR:"):
            raise OSError("OpenVPN refused a management command.")
        if line.startswith("SUCCESS:"):
            successes += 1
            if successes == 2:
                return
    raise EOFError("OpenVPN closed its management connection before acknowledging.")
