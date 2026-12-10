"""One check that a record is still at the version its editor read.

A record that two people may edit at once carries a version, which each
change raises. A change names the version it was made from, and is refused
when the record has moved on, so the second of two editors reloads instead of
silently replacing the first's work.
"""

from __future__ import annotations

from mosp.services.errors import DomainError


def stale(noun: str) -> DomainError:
    """The refusal for a change made from a version that has moved on, for a
    save that learns of it another way: two first saves racing to insert the
    same row, one of which the database refuses."""
    return DomainError(409, f"This {noun} changed. Reload before saving.")


def require_version(current: int, expected: int | None, noun: str) -> None:
    """Refuse the change unless the record's ``current`` version is the one
    its editor read, ``expected``.

    Take the record's row lock first, so overlapping changes run in turn and
    each checks the version the previous one left.
    """
    if expected is None or current != expected:
        raise stale(noun)
