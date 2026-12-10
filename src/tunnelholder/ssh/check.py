"""Check the installed SSH configuration against the rendered aliases."""

import glob
import os
import re
import shlex
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path
from typing import TYPE_CHECKING

from .. import output, paths, run
from ..config import Config
from ..errors import ActionFailed, Problem, Unhealthy
from .keys import _agent_socket
from .render import INCLUDE_LINE, INCLUDE_LINES, RenderedAlias, render, render_text

if TYPE_CHECKING:
    from ..cli import Context

_SYSTEM_CONFIG = Path("/etc/ssh/ssh_config")
_INSTALL_FIX = "Run th ssh install."
_DIRECTIVE = re.compile(r"^\s*([^\s=#]+)(?:\s*=\s*|\s+|$)(.*)$")
_ENVIRONMENT = re.compile(r"\$\{([^}]+)\}")
_ROUTE_OPTIONS = (
    "hostname",
    "port",
    "proxyjump",
    "proxycommand",
    "controlpath",
    "controlmaster",
    "controlpersist",
    "forwardagent",
)
_KEY_OPTIONS = (
    "identityfile",
    "certificatefile",
    "identitiesonly",
    "addkeystoagent",
    "pubkeyauthentication",
)
# Older spellings that OpenSSH still accepts, under the keyword ssh -G prints.
_SPELLINGS = {
    "identityfile2": "identityfile",
    "dsaauthentication": "pubkeyauthentication",
}


@dataclass(frozen=True)
class _Directive:
    file: Path
    line: int
    keyword: str
    words: tuple[str, ...]
    blocks: tuple[tuple[str, ...], ...]

    @property
    def location(self) -> str:
        return f"{self.file}:{self.line}"


def ssh_problems(config: Config, env: Mapping[str, str]) -> list[Problem]:
    """Return all SSH configuration failures without writing output."""
    return [result for result in _checks(config, env) if isinstance(result, Problem)]


def require_ssh_healthy(config: Config, env: Mapping[str, str]) -> None:
    """Raise with every SSH configuration failure."""
    problems = ssh_problems(config, env)
    if problems:
        raise Unhealthy(problems)


def ssh_check(ctx: "Context") -> None:
    """Print passing checks and report all failures together."""
    problems = []
    for result in _checks(ctx.config, ctx.env):
        if isinstance(result, Problem):
            problems.append(result)
        else:
            output.out(result)
    if problems:
        raise Unhealthy(problems)


def _checks(config: Config, env: Mapping[str, str]) -> Iterator[str | Problem]:
    user_config = paths.ssh_config_path(env)
    generated = paths.ssh_include_path(env)
    reference = render_text(config, env).encode("utf-8")
    yield _include_check(user_config)

    try:
        installed = _read_config(generated)
    except FileNotFoundError:
        yield Problem(
            "ssh-not-installed", f"{generated} is not installed.", _INSTALL_FIX
        )
    except OSError as error:
        yield Problem(
            "ssh-installed-file", f"Cannot read {generated}: {error}", _INSTALL_FIX
        )
    else:
        if installed == reference:
            yield f"ok   {generated} matches the generated configuration"
        else:
            yield Problem(
                "ssh-drift",
                f"{generated} differs from the current rendering.",
                _INSTALL_FIX,
            )

    _, explicit_config = run.ssh_command((), env)
    roots = [user_config]
    if not explicit_config:
        roots.append(_SYSTEM_CONFIG)
    try:
        generated = generated.resolve()
    except (OSError, RuntimeError):
        # The installed-file check has already reported an unreadable target.
        pass
    directives = []
    for root in roots:
        for item in _read_directives(root, root.parent, generated, env):
            if isinstance(item, Problem):
                yield item
            else:
                directives.append(item)

    for alias in render(config, env):
        problems = list(_alias_problems(alias, config, env, reference, directives))
        if problems:
            yield from problems
        else:
            yield f"ok   {alias.name} has the expected effective SSH configuration"


def _read_config(path: Path) -> bytes:
    if path.exists() and not path.is_file():
        raise OSError("Expected a regular file.")
    return path.read_bytes()


def _include_check(path: Path) -> str | Problem:
    try:
        content = _read_config(path)
    except FileNotFoundError:
        return Problem(
            "ssh-include",
            f"{path} is missing. Expected {INCLUDE_LINE!r} first.",
            _INSTALL_FIX,
        )
    except OSError as error:
        return Problem("ssh-include", f"Cannot read {path}: {error}", _INSTALL_FIX)
    for number, line in enumerate(BytesIO(content), 1):
        if not line.strip() or line.lstrip().startswith(b"#"):
            continue
        if line in INCLUDE_LINES:
            return f"ok   {path}:{number} has the generated Include first"
        return Problem(
            "ssh-include",
            f"{path}:{number} must start with {INCLUDE_LINE!r}.",
            _INSTALL_FIX,
        )
    return Problem(
        "ssh-include",
        f"{path} has no active line. Expected {INCLUDE_LINE!r} first.",
        _INSTALL_FIX,
    )


def _read_directives(
    path: Path,
    base: Path,
    generated: Path,
    env: Mapping[str, str],
    enclosing: tuple[tuple[str, ...], ...] = (),
    stack: tuple[Path, ...] = (),
) -> Iterator[_Directive | Problem]:
    # Name files as reached; resolve only to skip the generated file and stop cycles.
    try:
        resolved = path.resolve()
        if resolved == generated or resolved in stack or not path.is_file():
            return
        lines = path.read_bytes()
    except (OSError, RuntimeError, ValueError) as error:
        yield Problem(
            "ssh-read-config",
            f"Cannot inspect {path}: {error}",
            f"Check that {path} is readable.",
        )
        return

    blocks = enclosing
    for number, line in enumerate(BytesIO(lines), 1):
        match = _DIRECTIVE.match(os.fsdecode(line).rstrip("\r\n"))
        if match is None:
            continue
        keyword, body = match.groups()
        keyword = keyword.lower()
        keyword = _SPELLINGS.get(keyword, keyword)
        try:
            words = tuple(shlex.split(body, comments=True))
        except ValueError:
            # The effective ssh invocation reports invalid configuration syntax.
            continue
        if keyword == "host":
            blocks = (*enclosing, words)
        elif keyword == "match":
            blocks = enclosing
        elif keyword == "include":
            for word in words:
                pattern = _include_pattern(word, base, env)
                if pattern is not None:
                    for included in sorted(glob.glob(pattern)):
                        yield from _read_directives(
                            Path(included),
                            base,
                            generated,
                            env,
                            blocks,
                            (*stack, resolved),
                        )
            continue
        yield _Directive(path, number, keyword, words, blocks)


def _include_pattern(word: str, base: Path, env: Mapping[str, str]) -> str | None:
    try:
        pattern = _ENVIRONMENT.sub(lambda match: env[match[1]], word)
    except KeyError:
        return None
    if pattern == "~" or pattern.startswith("~/"):
        pattern = str(paths._home(env)) + pattern[1:]
    elif pattern.startswith("~"):
        pattern = os.path.expanduser(pattern)
        if pattern.startswith("~"):
            return None
    return os.path.join(base, pattern)


def _host_block_matches(patterns: tuple[str, ...], name: str) -> bool:
    # ssh lowercases the host name and matches Host patterns with case.
    matched = False
    for pattern in patterns:
        negated = pattern.startswith("!")
        if negated:
            pattern = pattern[1:]
        regex = re.escape(pattern).replace(r"\*", ".*").replace(r"\?", ".")
        if re.fullmatch(regex, name.lower()) is not None:
            if negated:
                return False
            matched = True
    return matched


def _agent_disabled(values: list[str], env: Mapping[str, str], alias: str) -> bool:
    if values == ["none"]:
        return True
    # ssh reads the variable a whole $NAME names when it connects, as keys does.
    if len(values) != 1 or not values[0].startswith("$"):
        return False
    try:
        _agent_socket(values[0], env, alias)
    except ActionFailed:
        return True
    return False


def _without_none(values: list[str]) -> list[str]:
    # ssh skips IdentityFile none, without case, when it loads identities.
    return [value for value in values if value.lower() != "none"]


def _effective_options(
    command: list[str],
    env: Mapping[str, str],
    alias: str,
    reference: bytes | None = None,
) -> dict[str, list[str]] | Problem:
    source = (
        "the rendered configuration"
        if reference is not None
        else "your SSH configuration"
    )
    fix = (
        _INSTALL_FIX
        if reference is not None
        else "Fix the SSH error and run th ssh check."
    )
    try:
        result = run.run(
            command,
            env=env,
            input=reference or b"",
            timeout=15,
            check=False,
            text=False,
        )
    except ActionFailed as error:
        problem = error.problems[0]
        return Problem(problem.code, f"{alias}: {problem.message}", problem.fix or fix)
    except OSError as error:
        return Problem("ssh-effective", f"{alias}: cannot run ssh -G: {error}", fix)
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", errors="replace").strip()
        message = f"{alias}: ssh -G failed for {source} (exit {result.returncode})."
        return Problem("ssh-effective", f"{message} {detail}".rstrip(), fix)
    values: dict[str, list[str]] = {}
    for line in os.fsdecode(result.stdout).splitlines():
        key, space, value = line.partition(" ")
        if space:
            values.setdefault(key, []).append(value)
    return values


def _alias_problems(
    alias: RenderedAlias,
    config: Config,
    env: Mapping[str, str],
    reference: bytes,
    directives: list[_Directive],
) -> Iterator[Problem]:
    name = alias.name
    duplicate_locations = dict.fromkeys(
        item.location
        for item in directives
        if item.keyword == "host"
        and any(word.casefold() == name.casefold() for word in item.words)
    )
    for location in duplicate_locations:
        yield Problem(
            "ssh-duplicate-host",
            f"{name}: duplicate Host stanza at {location}.",
            "Remove that stanza or rename its host.",
        )

    command, _ = run.ssh_command(["-G", "--", name], env)
    effective = _effective_options(command, env, name)
    expected = _effective_options(
        ["ssh", "-F", "/dev/stdin", "-G", "--", name], env, name, reference
    )
    if isinstance(effective, Problem):
        yield effective
    if isinstance(expected, Problem):
        yield expected
    if isinstance(effective, Problem) or isinstance(expected, Problem):
        return

    hostname = effective.get("hostname", [])
    expected_hostname = expected.get("hostname", [])
    if [host.casefold() for host in hostname] == [name.casefold()] and [
        host.casefold() for host in expected_hostname
    ] != [name.casefold()]:
        yield Problem(
            "ssh-missing-alias",
            f"{name}: missing from the effective SSH configuration. "
            f"hostname expected {expected_hostname!r}, got {hostname!r}.",
            _INSTALL_FIX,
        )
        return

    options = {keyword.lower() for keyword, _ in alias.options}
    keyed = (
        alias.origin.kind == "destination"
        and config.destinations[alias.origin.name].key is not None
    )
    compared = list(_ROUTE_OPTIONS)
    if "user" in options:
        compared.append("user")
    agent_disabled = _agent_disabled(effective.get("identityagent", []), env, name)
    if keyed:
        compared.extend(_KEY_OPTIONS)
        if "identityagent" in options or agent_disabled:
            compared.append("identityagent")

    for option in compared:
        wanted = expected.get(option, [])
        actual = effective.get(option, [])
        if option == "identityfile":
            wanted, actual = _without_none(wanted), _without_none(actual)
        disabled_agent = option == "identityagent" and agent_disabled
        if wanted == actual and not disabled_agent:
            continue
        locations = dict.fromkeys(
            item.location
            for item in directives
            if item.keyword == option
            and all(_host_block_matches(block, name) for block in item.blocks)
            and not (
                option == "identityfile"
                and item.words[:1]
                and (item.words[0] in wanted or item.words[0].lower() == "none")
            )
        )
        source = (
            f"See {', '.join(locations)}."
            if locations
            else "The effective value comes from outside the files read."
        )
        expected_value = repr(wanted)
        if disabled_agent and (
            "identityagent" not in options or _agent_disabled(wanted, env, name)
        ):
            expected_value = "an enabled agent"
        yield Problem(
            "ssh-option",
            f"{name}: {option} expected {expected_value}, got {actual!r}. {source}",
            f"Correct {option} for {name} and run th ssh check."
            if locations
            else f"Correct the source of {option} for {name} and rerun th ssh install.",
        )
