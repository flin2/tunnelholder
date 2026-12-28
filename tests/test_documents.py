"""Keep the public instructions and examples aligned with the CLI and schema."""

import json
import re
import shlex
from collections import Counter
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import unquote, urlsplit

import pytest
from test_action_output import ACTION_FIELDS
from test_report_output import (
    _DATA_FIELDS,
    _ENVELOPE_FIELDS,
    _PROBLEM_CODES,
    _PROBLEM_FIELDS,
    _PROGRAM_FIELDS,
)

from tunnelholder import cli, paths
from tunnelholder.config.schema import FIELDS, ComputedDefault
from tunnelholder.errors import TunnelHolderError

ROOT = Path(__file__).resolve().parents[1]
PAGES = (
    ROOT / "README.md",
    ROOT / "SECURITY.md",
    *sorted((ROOT / "docs").rglob("*.md")),
)
FENCE = re.compile(
    r"^[ \t]*(?P<marker>`{3,}|~{3,})(?P<info>[^\n]*)\n(?P<body>.*?)"
    r"^[ \t]*(?P=marker)[ \t]*$",
    re.MULTILINE | re.DOTALL,
)
COMMAND_LINE = re.compile(
    r"^[ \t]*(?:\$[ \t]+)?(?:th|tunnelholder)(?=[ \t]|$)"
    r"(?P<args>(?:[^\n\\]|\\\n|\\[^\n])*)$",
    re.MULTILINE,
)
INLINE_CODE = re.compile(
    r"(?<!`)(?P<ticks>`+)(?!`)(?P<body>[^\n]+?)(?<!`)(?P=ticks)(?!`)"
)
LINK = re.compile(
    r"\]\(\s*(?:<([^>]+)>|([^\s)]+))[^\n)]*\)"
    r"|^[ \t]*\[[^\]\n]+\]:[ \t]*(?:<([^>]+)>|(\S+))",
    re.MULTILINE,
)


def _document_commands(source: str) -> Iterator[tuple[int, str, re.Match[str]]]:
    for fence in FENCE.finditer(source):
        for match in COMMAND_LINE.finditer(fence["body"]):
            line = source.count("\n", 0, fence.start("body") + match.start()) + 1
            yield line, match[0].strip(), match

    prose = FENCE.sub(lambda fence: "\n" * fence[0].count("\n"), source)
    for span in INLINE_CODE.finditer(prose):
        command = span["body"].strip()
        if command.startswith(("th ", "tunnelholder ")):
            line = prose.count("\n", 0, span.start()) + 1
            match = COMMAND_LINE.fullmatch(command)
            assert match is not None, f"Line {line}: invalid command {command!r}"
            yield line, command, match


def _document_command_args(match: re.Match[str]) -> list[str]:
    args = shlex.split(match["args"].replace("\\\n", ""), comments=True)
    if args[-2:-1] == [">"]:
        return args[:-2]  # The shell handles a trailing stdout redirect.
    return args


def assert_document_commands(path: Path) -> None:
    """Resolve TunnelHolder commands in both fenced blocks and inline code."""
    source = path.read_text(encoding="utf-8")
    commands = tuple(command for command in cli.COMMANDS if not command.hidden)
    parser = cli.build_parser(commands)
    checked_help = set()
    for line, command, match in _document_commands(source):
        location = f"{path}:{line}: {command}"
        try:
            args = _document_command_args(match)
            parsed, unknown = parser.parse_known_args(args)
        except (ValueError, TunnelHolderError) as error:
            pytest.fail(f"{location}: {error}")
        except SystemExit as result:
            # Help and version exit the parser without dispatching a command.
            assert result.code == 0, location
            help_args = tuple(
                arg for arg in args if arg not in {"-h", "--help", "--version"}
            )
        else:
            assert not unknown, f"{location}: unknown arguments {unknown!r}"
            help_args = tuple(parsed._command_parser.command.name.split())
        if help_args not in checked_help:
            assert cli.main([*help_args, "--help"], commands=commands) == 0, location
            checked_help.add(help_args)


@pytest.mark.parametrize("path", PAGES, ids=lambda path: str(path.relative_to(ROOT)))
def test_document_commands(path):
    assert_document_commands(path)


def _reference_tables(section: str, column: str) -> Iterator[tuple[str, Counter[str]]]:
    lines = section.splitlines()
    for index, line in enumerate(lines):
        if line != f"| {column} | Meaning |":
            continue
        label = lines[index - 1] or lines[index - 2]
        assert lines[index + 1] == "| --- | --- |", f"Invalid table at {label}"
        rows: Counter[str] = Counter()
        for row in lines[index + 2 :]:
            if not row.startswith("|"):
                break
            match = re.fullmatch(r"\| `([^`]+)` \| .+ \|", row)
            assert match is not None, f"Invalid table row {row!r}"
            rows[match[1]] += 1
        yield label, rows


def test_json_reference():
    source = (ROOT / "docs/json.md").read_text(encoding="utf-8")
    markdown = FENCE.sub("", source)
    public_commands = tuple(command for command in cli.COMMANDS if not command.hidden)
    parser = cli.build_parser(public_commands)
    options = {
        flag: {
            command.name
            for command in cli.COMMANDS
            if any(option.flag == flag for option in command.options)
        }
        for flag in ("--json", "--no-input")
    }

    no_input = set()
    for _, _, match in _document_commands(source):
        args = _document_command_args(match)
        if "--no-input" in args:
            parsed = parser.parse_args(args)
            assert parsed.no_input
            no_input.add(parsed._command_parser.command.name)
    assert no_input == options["--no-input"]

    expected = {
        "The envelope": {"envelope": _ENVELOPE_FIELDS, "problems[]": _PROBLEM_FIELDS},
        "config check": {"data": {"path"}},
        **ACTION_FIELDS,
    }
    for command, arrays in _DATA_FIELDS.items():
        expected[command] = {
            "data": set(arrays),
            **{f"data.{key}[]": fields for key, fields in arrays.items()},
        }
    expected["status"]["data.tunnels[]"] = _DATA_FIELDS["status"]["tunnels"] | {
        "password_helper"
    }
    expected["status"]["data.tunnels[].destinations[]"] = {
        "name",
        "host",
        "port",
        "optional",
        "result",
    }
    expected["doctor"].update(
        {
            "data.places[]": _DATA_FIELDS["doctor"]["places"] | {"namespace"},
            "data.places[].programs[]": _PROGRAM_FIELDS,
            "data.places[].namespace": {"available", "reason", "detail"},
        }
    )

    sections = re.split(r"^### (.+)$", markdown, flags=re.MULTILINE)
    documented = {}
    for heading, section in zip(sections[1::2], sections[2::2], strict=True):
        command = heading
        if heading != "The envelope":
            span = INLINE_CODE.fullmatch(heading)
            assert span is not None and span["body"].startswith("th "), heading
            parsed = parser.parse_args(shlex.split(span["body"])[1:])
            assert parsed.json, heading
            command = parsed._command_parser.command.name
        assert command not in documented, f"Duplicate JSON heading for {command}"

        tables = {}
        for label, rows in _reference_tables(section, "Field"):
            object_path = re.search(r"`([^`]+)`[^`]*$", label)
            assert object_path is not None, f"Missing JSON object path at {label}"
            assert object_path[1] not in tables, f"Duplicate JSON table at {label}"
            tables[object_path[1]] = rows
        documented[command] = tables

    assert documented.keys() - {"The envelope"} == options["--json"]
    assert documented == {
        command: {path: Counter(fields) for path, fields in tables.items()}
        for command, tables in expected.items()
    }
    [(_, codes)] = _reference_tables(markdown, "Code")
    assert codes == Counter(_PROBLEM_CODES)


def test_configuration_field_table():
    text = (ROOT / "docs/configuration.md").read_text(encoding="utf-8")
    header = "| Table | Field | Kinds | Required | Default | Meaning |"
    lines = iter(text.splitlines())
    assert any(line == header for line in lines), "Missing configuration field table"
    next(lines)  # Markdown column separator.
    actual = []
    for line in lines:
        if not line.startswith("|"):
            break
        table, field, kinds, required, default, _meaning = (
            cell.strip() for cell in line.strip("|").split("|")
        )
        actual.append((table, field, kinds, required, default))

    tables = {
        "top": "Top level",
        "holder": "`[holder.NAME]`",
        "tunnel": "`[tunnel.NAME]`",
        "destination": "`[destination.NAME]`",
        "key": "`[key.NAME]`",
        "ssh": "`[ssh]`",
    }
    computed = {
        ComputedDefault.ONLY_HOLDER: "The only holder, if present",
        ComputedDefault.INTERFACE: "`th-NAME`",
        ComputedDefault.ROUTES: (
            '`["direct"]` without a tunnel, otherwise `[default_holder]`'
        ),
        ComputedDefault.SSH_PERSIST: "From `[ssh].persist`",
    }
    expected = []
    for row in FIELDS:
        default = row.default
        if isinstance(default, ComputedDefault):
            display = computed[default]
        elif default is None:
            display = "Unset"
        else:
            display = f"`{json.dumps(default)}`"
        kinds = ", ".join(f"`{kind}`" for kind in row.kinds) or "All"
        expected.append(
            (tables[row.table], f"`{row.field}`", kinds, row.required, display)
        )
    assert Counter(actual) == Counter(expected)


@pytest.fixture
def document_env(th_env):
    env, _ = th_env
    profile = Path(env["HOME"]) / "vpn/office.ovpn"
    profile.parent.mkdir()
    profile.write_bytes((ROOT / "tests/data/ovpn/nordvpn.ovpn").read_bytes())
    return env


@pytest.mark.parametrize(
    "path", sorted((ROOT / "examples").glob("*.toml")), ids=lambda path: path.name
)
def test_example_configuration(path, document_env, run_th):
    config = paths.config_path(document_env)
    config.parent.mkdir(parents=True)
    config.write_bytes(path.read_bytes())
    result = run_th("config", "check")
    assert result.returncode == 0, result.stderr


def _complete_config_blocks() -> Iterator[tuple[Path, int, str]]:
    # An opening fence labeled exactly "toml" is a complete, copyable config.
    # Use "toml fragment" for examples that require other tables.
    for path in PAGES:
        source = path.read_text(encoding="utf-8")
        for fence in FENCE.finditer(source):
            if fence["info"].strip() == "toml":
                yield path, source.count("\n", 0, fence.start()) + 1, fence["body"]


@pytest.mark.parametrize(
    "location, content",
    [
        pytest.param(f"{path}:{line}", content, id=f"{path.relative_to(ROOT)}:{line}")
        for path, line, content in _complete_config_blocks()
    ],
)
def test_document_configuration(location, content, document_env, run_th):
    config = paths.config_path(document_env)
    config.parent.mkdir(parents=True)
    config.write_text(content, encoding="utf-8")
    result = run_th("config", "check")
    assert result.returncode == 0, f"{location}: {result.stderr}"


def _heading_ids(path: Path) -> set[str]:
    markdown = FENCE.sub("", path.read_text(encoding="utf-8"))
    slugs = set()
    for heading in re.findall(r"^#{1,6}[ \t]+(.+)$", markdown, flags=re.MULTILINE):
        slug = re.sub(r"[^\w -]", "", heading.lower()).replace(" ", "-")
        identifier = slug
        index = 1
        while identifier in slugs:
            identifier = f"{slug}-{index}"
            index += 1
        slugs.add(identifier)
    return slugs


@pytest.mark.parametrize("path", PAGES, ids=lambda path: str(path.relative_to(ROOT)))
def test_document_links(path):
    markdown = FENCE.sub("", path.read_text(encoding="utf-8"))
    repository_blob = "https://github.com/flin2/tunnelholder/blob/main/"
    for match in LINK.finditer(markdown):
        target = next(group for group in match.groups() if group is not None)
        parts = urlsplit(target)
        if target.startswith(repository_blob):
            repo_path = unquote(parts.path.split("/blob/main/", 1)[1])
            linked = ROOT / repo_path
            assert linked.resolve().is_relative_to(ROOT) and linked.is_file(), (
                f"{path}: broken link to {target!r}"
            )
        elif parts.scheme or parts.netloc:
            continue
        else:
            linked = path.parent / unquote(parts.path) if parts.path else path
            assert linked.exists(), f"{path}: broken link to {target!r}"
        if parts.fragment and linked.suffix == ".md":
            assert unquote(parts.fragment) in _heading_ids(linked), (
                f"{path}: missing heading for {target!r}"
            )
