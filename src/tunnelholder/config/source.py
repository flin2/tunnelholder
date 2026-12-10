"""Locate declarations in TOML that has already been parsed."""

import re
import tomllib

# Preserve quoted tokens so their contents cannot be mistaken for delimiters.
_TOKEN = re.compile(
    r'"""(?:\\[\s\S]|[^\\])*?"{3,5}'
    r"|'''[\s\S]*?'{3,5}"
    r'|"(?:\\.|[^"\\])*"'
    r"|'[^']*'"
    r"|\#[^\n]*|[ \t\r]+|[\n.=,{}\[\]]"
    r"""|[^\s#"'\[\].=,{}]+"""
)


def declaration_offsets(text: str) -> dict[tuple[str, ...], int]:
    """Index keys and tables, including dotted keys and inline tables.

    Mapping order alone loses the order between interleaved table declarations.
    TOML syntax and values have already been checked by tomllib.
    """
    tokens = [
        match
        for match in _TOKEN.finditer(text)
        if not match[0].startswith("#") and match[0].strip("\t\r ")
    ]
    offsets: dict[tuple[str, ...], int] = {}

    def read_key(index: int, parent: tuple[str, ...]) -> tuple[int, tuple[str, ...]]:
        while True:
            token = tokens[index]
            key = token[0]
            if key.startswith(("'", '"')):
                key = next(iter(tomllib.loads(f"{key} = 0")))
            parent = (*parent, key)
            offsets.setdefault(parent, token.start())
            index += 1
            if tokens[index][0] != ".":
                return index, parent
            index += 1

    def read_value(index: int, parent: tuple[str, ...]) -> int:
        if tokens[index][0] == "{":
            index += 1
            while tokens[index][0] != "}":
                if tokens[index][0] in {",", "\n"}:
                    index += 1
                    continue
                equals, key = read_key(index, parent)
                index = read_value(equals + 1, key)
            return index + 1

        depth = 0
        while index < len(tokens):
            token = tokens[index][0]
            if depth == 0 and token in {"\n", ",", "}"}:
                break
            if token in {"[", "{"}:
                depth += 1
            elif token in {"]", "}"}:
                depth -= 1
            index += 1
        return index

    parent: tuple[str, ...] = ()
    index = 0
    while index < len(tokens):
        token = tokens[index][0]
        if token == "\n":
            index += 1
        elif token == "[":
            array = tokens[index + 1][0] == "["
            index, parent = read_key(index + (2 if array else 1), ())
            index += 2 if array else 1
        else:
            equals, key = read_key(index, parent)
            index = read_value(equals + 1, key)
    return offsets
