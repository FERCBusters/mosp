"""Edits made from a version that has moved on are refused, by one check.

mosp.services.concurrency.require_version is the one check that a record is
still at the version its editor read, and stale the refusal for a save that
learns otherwise. The sweep below refuses a version compared by hand in mosp,
and proves it would catch one.
"""

import ast

import pytest

from mosp.services.concurrency import require_version, stale
from mosp.services.errors import DomainError
from tests.source_tree import SOURCES, name_in

# Versions compared for other reasons: a pending second factor's enrolment
# against the account's factor version, and the cached feature state against
# the stored configuration's version.
NOT_AN_EDIT = {("security/mfa.py", "pending"), ("services/features.py", "state")}


def test_a_stale_version_is_refused():
    require_version(3, 3, "story")
    for expected in (2, 4, None):
        with pytest.raises(DomainError) as refused:
            require_version(3, expected, "story")
        assert (refused.value.status_code, refused.value.detail) == (
            409,
            "This story changed. Reload before saving.",
        )
    raced = stale("configuration")
    assert (raced.status_code, raced.detail) == (
        409,
        "This configuration changed. Reload before saving.",
    )


def _is_version(side: ast.AST) -> bool:
    """A record's version, or the version an editor says they read."""
    for node in ast.walk(side):
        name = (
            node.attr
            if isinstance(node, ast.Attribute)
            else node.id
            if isinstance(node, ast.Name)
            else ""
        )
        if name in {"version", "content_version"} or (
            "expected" in name and "version" in name
        ):
            return True
    return False


def _version_compares(source: str) -> list[str]:
    """The functions that compare a version, by name."""
    found = []
    for function in ast.walk(ast.parse(source)):
        if not isinstance(function, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        for node in ast.walk(function):
            if (
                isinstance(node, ast.Compare)
                and any(isinstance(op, ast.Eq | ast.NotEq) for op in node.ops)
                and any(_is_version(side) for side in (node.left, *node.comparators))
            ):
                found.append(function.name)
    return found


def test_versions_are_compared_only_by_the_shared_check():
    compared = {
        (str(name_in(path, SOURCES)), function)
        for path in sorted(SOURCES.rglob("*.py"))
        if name_in(path, SOURCES).as_posix() != "services/concurrency.py"
        for function in _version_compares(path.read_text(encoding="utf-8"))
    }
    assert compared == NOT_AN_EDIT


def test_the_sweep_finds_a_version_compared_by_hand():
    source = """
def save(row, payload):
    if row.version != payload.expected_version:
        raise Conflict()


def put(current, version):
    if current == version:
        return


def newer(row, other):
    return row.version > other.version
"""
    assert _version_compares(source) == ["save", "put"]
