"""Route guards: the signed-in callers a permission check admits.

An application makes each guard once, from its own access check, and routes
take the signed-in account from it as a dependency.
"""

from __future__ import annotations

from collections.abc import Callable

from fastapi import Depends, Request
from sqlalchemy.orm import Session

from mosp.host.db import get_db
from mosp.host.models import User
from mosp.security.auth import require_authenticated
from mosp.security.permissions import permission_refused


def guard_with(require: Callable[[Session, User], None]) -> Callable[..., User]:
    """A route dependency admitting a signed-in caller whom ``require``, a
    domain's own access check, does not refuse."""

    def guard(request: Request, db: Session = Depends(get_db)) -> User:
        user = require_authenticated(request)
        require(db, user)
        return user

    return guard


def permission_guard(
    check: Callable[[Session, User], bool], *codes: str
) -> Callable[..., User]:
    """A route dependency admitting a signed-in caller ``check`` admits, and
    refusing anyone else as lacking ``codes``."""

    def require(db: Session, user: User) -> None:
        if not check(db, user):
            raise permission_refused(*codes)

    return guard_with(require)
