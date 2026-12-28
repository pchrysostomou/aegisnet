"""``domain/`` is handed what it needs and never fetches it (ARCHITECTURE §1).

The import contracts keep out the other layers and the packages for the database, the queue and the
network. The standard library can reach a file, a socket or the clock too, and this keeps that out.
"""

from __future__ import annotations

import ast

import pytest

from tests.conftest import REPO_ROOT

pytestmark = pytest.mark.unit

DOMAIN = REPO_ROOT / "backend" / "src" / "aegisnet" / "domain"

MAY_IMPORT = {
    *("__future__", "collections", "contextlib", "dataclasses", "enum", "functools", "typing"),
    *("base64", "binascii", "hashlib", "hmac", "json", "re", "unicodedata", "urllib.parse"),
    *("bisect", "datetime", "ipaddress", "itertools", "math", "statistics", "types", "uuid"),
    *("aegisnet", "pydantic", "secrets"),
}
"""``secrets`` is the one that is not a function of its input: a new token, code or salt has to
come from somewhere. The import contracts say which parts of ``aegisnet``."""

MAY_NOT_CALL = {"now", "utcnow", "today", "uuid1", "open", "input", "eval", "exec", "__import__"}


def _reaches_out(source: str) -> set[str]:
    """What a module uses that could read the clock, a file or the network."""
    found: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            found.add(str(node.module))
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute | ast.Name):
            name = node.func.attr if isinstance(node.func, ast.Attribute) else node.func.id
            if name in MAY_NOT_CALL:
                found.add(f"{name}()")
    return {name for name in found if not {name, name.split(".")[0]} & MAY_IMPORT}


def test_the_domain_reads_no_clock_no_file_and_no_network() -> None:
    modules = {path: _reaches_out(path.read_text("utf-8")) for path in DOMAIN.rglob("*.py")}
    assert len(modules) > 30
    assert {str(path.relative_to(DOMAIN)): found for path, found in modules.items() if found} == {}


@pytest.mark.parametrize(
    "source",
    [
        "import os",
        "from socket import socket",
        "from pathlib import Path",
        "import urllib.request",
        "from urllib import request",
        "import sqlalchemy",
        "started = datetime.now(tz=UTC)",
        "text = open(name).read()",
    ],
)
def test_the_check_finds_what_it_is_for(source: str) -> None:
    assert _reaches_out(source)
