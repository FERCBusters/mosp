"""Parent changes in a tree: unknown parents and cycles are refused, under a
lock that serialises the table's parent changes."""

import threading

import pytest
from sqlalchemy import event, text
from sqlalchemy.orm import Session

from mosp.services.errors import DomainError
from mosp.services.hierarchy import (
    hierarchy_lock_key,
    lock_hierarchy,
    refuse_sibling_name,
    validate_parent,
)
from tests.testapp.models import TreeNode, User

LOCK = "pg_advisory_xact_lock"


def _tree(db):
    """top › middle › leaf, and beside beside them."""
    top = TreeNode(name="top")
    beside = TreeNode(name="beside")
    db.add_all([top, beside])
    db.flush()
    middle = TreeNode(name="middle", parent_id=top.id)
    db.add(middle)
    db.flush()
    leaf = TreeNode(name="leaf", parent_id=middle.id)
    db.add(leaf)
    db.flush()
    return top, middle, leaf, beside


def _refusal(call):
    with pytest.raises(DomainError) as refused:
        call()
    return refused.value.status_code, refused.value.detail


def test_a_known_parent_or_the_top_level_is_accepted(db):
    top, middle, leaf, beside = _tree(db)
    validate_parent(db, TreeNode, None)
    validate_parent(db, TreeNode, None, leaf.id)
    validate_parent(db, TreeNode, leaf.id)
    validate_parent(db, TreeNode, beside.id, top.id)
    validate_parent(db, TreeNode, top.id, beside.id)


def test_a_record_cannot_sit_inside_itself_or_its_own_records(db):
    top, middle, leaf, _ = _tree(db)
    cycle = (400, "Parent relationship would contain a cycle")
    assert _refusal(lambda: validate_parent(db, TreeNode, top.id, top.id)) == cycle
    assert _refusal(lambda: validate_parent(db, TreeNode, leaf.id, top.id)) == cycle
    assert _refusal(lambda: validate_parent(db, TreeNode, middle.id, top.id)) == cycle


def test_an_unknown_parent_is_refused(db):
    _tree(db)
    missing = (400, "Unknown parent")
    assert _refusal(lambda: validate_parent(db, TreeNode, 999_999)) == missing


def test_a_cycle_already_stored_ends_the_walk(db):
    # A tree already damaged (here by a direct write) cannot loop forever.
    a, b = TreeNode(name="a"), TreeNode(name="b")
    db.add_all([a, b])
    db.flush()
    a.parent_id, b.parent_id = b.id, a.id
    db.flush()
    other = TreeNode(name="other")
    db.add(other)
    db.flush()
    assert _refusal(lambda: validate_parent(db, TreeNode, a.id, other.id)) == (
        400,
        "Parent relationship would contain a cycle",
    )


def test_the_lock_is_taken_before_any_parent_is_read(db):
    top, _, leaf, _ = _tree(db)
    statements = []

    def record(conn, cursor, statement, parameters, context, executemany):
        statements.append((statement, parameters))

    engine = db.get_bind().engine
    event.listen(engine, "before_cursor_execute", record)
    try:
        validate_parent(db, TreeNode, leaf.id, None)
    finally:
        event.remove(engine, "before_cursor_execute", record)
    assert LOCK in statements[0][0]
    assert statements[0][1] == {
        "space": 75431020,
        "table": hierarchy_lock_key(TreeNode),
    }
    assert sum(LOCK in statement for statement, _ in statements) == 1


def test_each_table_has_its_own_stable_lock_key():
    key = hierarchy_lock_key(TreeNode)
    assert key == hierarchy_lock_key(TreeNode)
    assert key != hierarchy_lock_key(User)
    assert -(2**31) <= key < 2**31


def test_concurrent_parent_changes_wait_for_each_other(schema_engine_for_module):
    """Two transactions moving records of one table run one after another."""
    with Session(schema_engine_for_module) as setup:
        a, b = TreeNode(name="race-a"), TreeNode(name="race-b")
        setup.add_all([a, b])
        setup.commit()
        a_id, b_id = a.id, b.id
    first = Session(schema_engine_for_module)
    second = Session(schema_engine_for_module)
    try:
        # The first puts a under b and holds the lock, uncommitted.
        validate_parent(first, TreeNode, b_id, a_id)
        first.query(TreeNode).filter(TreeNode.id == a_id).update({"parent_id": b_id})
        outcome = {}

        def move_b_under_a():
            try:
                validate_parent(second, TreeNode, a_id, b_id)
                outcome["result"] = "accepted"
            except DomainError as refused:
                outcome["result"] = refused.detail

        waiter = threading.Thread(target=move_b_under_a)
        waiter.start()
        waiter.join(timeout=0.5)
        # Without the lock the second would already have accepted b under a.
        assert waiter.is_alive()
        first.commit()
        waiter.join(timeout=10)
        assert outcome == {"result": "Parent relationship would contain a cycle"}
    finally:
        second.rollback()
        first.close()
        second.close()
        with Session(schema_engine_for_module) as cleanup:
            cleanup.execute(
                text("DELETE FROM tree_nodes WHERE name IN ('race-a', 'race-b')")
            )
            cleanup.commit()


def test_lock_hierarchy_alone_takes_the_lock(db):
    lock_hierarchy(db, TreeNode)
    held = db.execute(
        text(
            "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' "
            "AND classid = 75431020 AND pid = pg_backend_pid()"
        )
    ).scalar()
    assert held == 1


def test_a_name_a_sibling_has_is_refused_in_any_case(db):
    top, middle, leaf, beside = _tree(db)
    taken = (409, "A folder with that name is already here")
    # At the top level, where the parent is none, and inside a record.
    assert _refusal(lambda: refuse_sibling_name(db, TreeNode, "TOP", None)) == taken
    assert (
        _refusal(lambda: refuse_sibling_name(db, TreeNode, "Leaf", middle.id)) == taken
    )
    # A record keeps its own name, and the same name elsewhere is free.
    refuse_sibling_name(db, TreeNode, "top", None, top.id)
    refuse_sibling_name(db, TreeNode, "leaf", top.id)
    refuse_sibling_name(db, TreeNode, "middle", None)
    # Moving a record next to one of its name is refused too.
    assert (
        _refusal(lambda: refuse_sibling_name(db, TreeNode, "beside", None, leaf.id))
        == taken
    )
    assert _refusal(
        lambda: refuse_sibling_name(db, TreeNode, "top", None, label="node")
    ) == (409, "A node with that name is already here")
