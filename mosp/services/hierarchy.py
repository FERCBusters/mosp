"""Parent changes in a tree of records, such as folders or an organisation chart.

A tree's model has an ``id`` and a ``parent_id`` naming another row of the
same table, or none at the top. Every parent change goes through
``validate_parent``, which serialises the table's parent changes under a
transaction-scoped advisory lock before walking up from the new parent, so two
concurrent moves cannot together form a cycle that neither would alone. A
tree whose siblings have distinct names checks a name with
``refuse_sibling_name`` after ``validate_parent``, under the same lock.
"""

import hashlib
from typing import Any

from sqlalchemy import func, text
from sqlalchemy.orm import Session

from mosp.services.errors import DomainError

# The first key of every hierarchy lock; the second names the table. The
# two-key form never conflicts with MOSP's and the applications' single-key
# advisory locks.
_HIERARCHY_LOCK_SPACE = 75431020


def hierarchy_lock_key(model: Any) -> int:
    """The table's stable second lock key: a signed 32-bit digest of its name."""
    digest = hashlib.sha256(model.__tablename__.encode("utf-8")).digest()
    return int.from_bytes(digest[:4], "big", signed=True)


def lock_hierarchy(db: Session, model: Any) -> None:
    """Serialise parent changes in ``model``'s table until the transaction ends."""
    db.execute(
        text("SELECT pg_advisory_xact_lock(:space, :table)"),
        {"space": _HIERARCHY_LOCK_SPACE, "table": hierarchy_lock_key(model)},
    )


def validate_parent(
    db: Session, model: Any, parent_id: Any, node_id: Any = None
) -> None:
    """Refuse a parent that is unknown or that would put ``node_id`` inside itself.

    ``parent_id`` is the proposed parent (None for the top level) and
    ``node_id`` the record being moved (None for a new record). The lock stays
    held until the caller's transaction ends, so the caller writes the new
    parent in the same transaction.
    """
    lock_hierarchy(db, model)
    seen = {node_id} if node_id is not None else set()
    current = parent_id
    while current is not None:
        if current in seen:
            raise DomainError(400, "Parent relationship would contain a cycle")
        seen.add(current)
        # Columns, not objects, so a parent changed while this waited on the
        # lock is read as it is now.
        row = db.query(model.parent_id).filter(model.id == current).first()
        if row is None:
            raise DomainError(400, "Unknown parent")
        current = row[0]


def refuse_sibling_name(
    db: Session,
    model: Any,
    name: str,
    parent_id: Any,
    node_id: Any = None,
    *,
    label: str = "folder",
) -> None:
    """Refuse ``name`` where another record under ``parent_id`` has it, in any case.

    Call after ``validate_parent``, whose lock serialises the table's changes,
    so two records cannot take one name together. ``node_id`` is the record
    being renamed or moved, which may keep its own name.
    """
    sibling = db.query(model.id).filter(
        func.lower(model.name) == func.lower(name),
        model.parent_id.is_(None)
        if parent_id is None
        else model.parent_id == parent_id,
    )
    if node_id is not None:
        sibling = sibling.filter(model.id != node_id)
    if sibling.first() is not None:
        raise DomainError(409, f"A {label} with that name is already here")
