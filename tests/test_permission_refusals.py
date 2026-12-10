"""A caller without a permission is refused in one wording.

mosp.security.route_policy.missing_permission words every refusal for a
missing permission, "events.read permission required": the middleware's
gated writes and prefix rules use it, and so does
mosp.security.permissions.permission_refused, the refusal an application's
own checks raise. The sweep below refuses the wording written out anywhere
else, and proves it would catch it.
"""

import ast

from mosp.security.permissions import permission_refused
from mosp.security.route_policy import PrefixRule, missing_permission
from tests.source_tree import SOURCES, name_in

WORDING = "permission required"


def test_a_refusal_names_the_permissions_the_check_needed():
    assert missing_permission("events.read") == "events.read permission required"
    assert missing_permission("risk.read", "risk.manage") == (
        "risk.read or risk.manage permission required"
    )
    refused = permission_refused("events.read")
    assert (refused.status_code, refused.detail) == (
        403,
        "events.read permission required",
    )
    assert permission_refused("risk.read", "risk.manage").detail == (
        "risk.read or risk.manage permission required"
    )


def test_a_prefix_rule_words_its_refusal_alike_unless_it_says_more():
    assert PrefixRule("/v1/a", ("a.run", "a.admin")).refusal() == (
        missing_permission("a.run", "a.admin")
    )
    assert PrefixRule("/v1/a", ("a.run",), "Ask an auditor").refusal() == (
        "Ask an auditor"
    )


def _worded(source: str) -> list[tuple[str, int]]:
    """Text ending in the refusal's wording, by enclosing function and line."""
    found = []
    tree = ast.parse(source)
    scopes: list[tuple[str, ast.AST]] = [("<module>", tree)]
    scopes += [
        (node.name, node)
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
    ]
    seen: set[int] = set()
    # Innermost scopes first, so each text is named by its own function.
    for name, scope in reversed(scopes):
        for node in ast.walk(scope):
            if id(node) in seen:
                continue
            text = None
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                text = node.value
            elif isinstance(node, ast.JoinedStr) and node.values:
                last = node.values[-1]
                if isinstance(last, ast.Constant):
                    text = str(last.value)
                seen.update(id(part) for part in node.values)
            if text is not None and text.rstrip().endswith(WORDING):
                found.append((name, node.lineno))
            seen.add(id(node))
    return sorted(found, key=lambda item: item[1])


def test_the_wording_is_written_only_by_the_shared_helper():
    found = {
        (str(name_in(path, SOURCES)), function)
        for path in sorted(SOURCES.rglob("*.py"))
        for function, _ in _worded(path.read_text(encoding="utf-8"))
    }
    assert found == {("security/route_policy.py", "missing_permission")}


def test_the_sweep_finds_the_wording_written_by_hand():
    source = """
REFUSAL = "events.read permission required"


def refuse(code):
    return JSONResponse({"detail": f"{code} permission required"}, status_code=403)


def explain():
    \"\"\"Says which permission required, then stops.\"\"\"
    return "Ask an administrator"
"""
    assert _worded(source) == [("<module>", 2), ("refuse", 6)]
