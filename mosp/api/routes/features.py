"""Administrators' installation feature settings (``mosp.services.features``).

An application that declares a feature catalogue includes this router; the
route policy keeps ``/v1/admin/features`` to administrators, and each route
checks the role again.
"""

from __future__ import annotations

from fastapi import Depends, Request
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from mosp.api.errors import json_object
from mosp.api.routing import Router
from mosp.host.db import get_db
from mosp.security.auth import require_admin
from mosp.services import features

router = Router()


@router.get("/v1/admin/features")
def get_features(_=Depends(require_admin), db: Session = Depends(get_db)):
    return features.state(db).admin()


@router.put("/v1/admin/features")
async def update_features(
    request: Request, user=Depends(require_admin), db: Session = Depends(get_db)
):
    payload = await json_object(request)
    return await run_in_threadpool(
        features.update, db, user, payload.get("version"), payload.get("changes")
    )
