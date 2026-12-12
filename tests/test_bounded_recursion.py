"""Every recursive function in mosp has a reviewed depth bound.

A walk over a request, a collected record or a document from outside that
recurses once for each level of nesting stops at the interpreter's recursion
limit with an error its callers do not expect, so each one stops at a bound
first. Functions that call each other recurse as surely as one that calls
itself, so a cycle of calls within a module counts too.
"""

import ast
import textwrap

from tests.source_tree import SOURCES, name_in


def recursive_functions(tree: ast.Module, prefix: str = "") -> set[str]:
    """The functions of a module that can call themselves again, directly or
    through other functions of the same module."""
    calls: dict[str, set[str]] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            calls.setdefault(node.name, set()).update(
                sub.func.id
                for sub in ast.walk(node)
                if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name)
            )
    found = set()
    for start in calls:
        seen: set[str] = set()
        waiting = [name for name in calls[start] if name in calls]
        while waiting:
            name = waiting.pop()
            if name not in seen:
                seen.add(name)
                waiting.extend(other for other in calls[name] if other in calls)
        if start in seen:
            found.add(prefix + start)
    return found


# Every recursive function and why its depth is bounded. A new one fails the
# inventory below until it is reviewed.
REVIEWED_RECURSION = {
    "security/redaction.py:_redact_embedded_json": (
        "JSON embedded in text draws on one MAX_DEPTH budget for the whole value"
    ),
    "security/redaction.py:redact_obj": "stops at MAX_DEPTH",
    "security/redaction.py:redact_str": (
        "reaches redact_obj only through the embedded-JSON budget"
    ),
    "security/redaction.py:walk": "stops at MAX_DEPTH",
    "security/regex.py:_can_be_empty": "patterns written in code",
    "security/regex.py:_one_character": "patterns written in code",
    "security/regex.py:check": (
        "supplied patterns are at most 512 characters; code patterns are the"
        " applications' own"
    ),
    "security/svg.py:_copy": (
        "parse_untrusted_xml refuses documents nested past MAX_ELEMENT_DEPTH"
    ),
    "security/svg.py:_copy_children": (
        "parse_untrusted_xml refuses documents nested past MAX_ELEMENT_DEPTH"
    ),
}


def test_every_recursive_function_has_a_reviewed_depth_bound():
    found = set()
    for path in sorted(SOURCES.rglob("*.py")):
        rel = name_in(path, SOURCES).as_posix()
        found |= recursive_functions(ast.parse(path.read_text()), rel + ":")
    assert found == set(REVIEWED_RECURSION)


def test_the_inventory_finds_direct_and_mutual_recursion():
    # The sanitiser's walk once had no bound: two functions, each calling the
    # other for every level of the tree.
    source = textwrap.dedent(
        """
        def copy(element):
            holder = []
            copy_children(element, holder)
            return holder

        def copy_children(element, holder):
            for child in element:
                holder.extend(copy(child))

        def walk(value):
            return [walk(item) for item in value]

        def leaf(value):
            return str(value)

        def caller(value):
            return leaf(value) + str(len(value))
        """
    )
    assert recursive_functions(ast.parse(source)) == {"copy", "copy_children", "walk"}
