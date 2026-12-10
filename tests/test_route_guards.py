"""Route guards admit the signed-in callers a permission check admits.

mosp.api.guards makes a route dependency from an application's own access
check: permission_guard refuses whoever the check does not admit, naming the
permissions it needed, and guard_with lets the check refuse in its own words.
Both hand the route the signed-in account, on the request's database session.
"""

from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from mosp.api.guards import guard_with, permission_guard
from tests.testapp.models import User


def test_a_permission_guard_admits_whom_its_check_admits(site):
    refused = site.client(site.user("audits.read"))
    response = refused.get("/v1/ledgers")
    assert (response.status_code, response.json()) == (
        403,
        {"detail": "ledgers.read permission required"},
    )
    reader = site.user("ledgers.read")
    response = site.client(reader).get("/v1/ledgers")
    assert (response.status_code, response.json()) == (
        200,
        {"reader": reader.username},
    )
    admin = site.user(role="admin")
    assert site.client(admin).get("/v1/ledgers").json() == {"reader": admin.username}


def test_a_guard_lets_the_check_refuse_in_its_own_words(site):
    response = site.client(site.user("ledgers.read")).get("/v1/audits/current")
    assert (response.status_code, response.json()) == (
        404,
        {"detail": "Audit not found"},
    )
    for code in ("audits.read", "audits.manage"):
        viewer = site.user(code)
        response = site.client(viewer).get("/v1/audits/current")
        assert response.json() == {"viewer": viewer.username}


def test_a_guard_refuses_a_request_without_a_signed_in_account():
    checked = []

    def check(db, user):
        checked.append(user)
        return True

    request = SimpleNamespace(state=SimpleNamespace())
    for guard in (permission_guard(check, "x.read"), guard_with(check)):
        with pytest.raises(HTTPException) as refused:
            guard(request, db=None)
        assert refused.value.status_code == 401
    assert checked == []


def test_a_guard_hands_its_check_the_signed_in_account_and_the_session():
    seen = []

    def check(db, user):
        seen.append((db, user))
        return True

    session = object()
    account = User(username="someone", role="normal", is_active=True)
    request = SimpleNamespace(state=SimpleNamespace(user=account))
    assert permission_guard(check, "x.read")(request, db=session) is account
    assert seen == [(session, account)]
