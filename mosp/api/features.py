"""Each route's feature requirements, checked within the normal dependency
path: after the request is authenticated, before the handler runs.

``DomainRoute`` adds ``enforce_features`` to every route of an application
that declares a feature catalogue (``hooks.features``). The catalogue's
``routes`` names the features a matched route needs; a route needing a
feature that is off answers 404, the same for administrators. The check
adds availability and grants no permission.
"""

from __future__ import annotations

from fastapi import Depends, Request
from sqlalchemy.orm import Session

from mosp.host.db import get_db
from mosp.services.features import catalogue, state


def enforce_features(request: Request, db: Session = Depends(get_db)) -> None:
    routes = catalogue().routes
    if routes is None:
        return
    needed = frozenset(
        routes(request.scope["route"], request.path_params, request.query_params)
    )
    if needed:
        state(db).require(*needed)
