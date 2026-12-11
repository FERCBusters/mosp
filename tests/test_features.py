"""Installation features: one catalogue per application, one state, one check.

The test application declares ledgers (with exports, and an archive under
them) and audits, lets its deployment turn features off, and gates its ledger,
audit and record routes on them. These tests hold the shared contract:
defaults and parents, versioned saves kept as revisions, a state checked once
per session, routes that answer 404 for everyone while their feature is off,
and a deployment ceiling an administrator cannot lift. The sweep at the end
refuses the refusal's wording written anywhere else in mosp.
"""

import ast
import uuid
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from types import SimpleNamespace

import pytest
from sqlalchemy import event
from sqlalchemy.orm import Session, sessionmaker

from mosp.api.errors import DomainRoute
from mosp.api.features import enforce_features
from mosp.services import features
from mosp.services.errors import DomainError
from mosp.services.features import Feature, FeatureCatalogue
from tests.assembled import unsafe
from tests.source_tree import SOURCES, name_in
from tests.testapp import hooks as testapp_hooks
from tests.testapp.config import settings
from tests.testapp.models import (
    ManagedConfiguration,
    ManagedConfigurationRevision,
    User,
)

CATALOGUE = testapp_hooks.FEATURES
DISABLED = {"detail": "This feature is disabled by an administrator."}
INVALID = {
    "detail": "Supply a configuration version and known boolean feature settings."
}


def compiled(document, version=1):
    return features.compile_state(CATALOGUE, version, document)


# -- the catalogue and the state it gives ------------------------------------


def test_every_feature_is_on_until_saved_and_follows_its_parents():
    assert all(dict(compiled({}, 0).effective).values())
    off = compiled({"ledgers": False, "ledger_archive": True})
    assert not off.enabled("ledger_exports")
    assert not off.enabled("ledger_archive")
    assert off.enabled("audits")
    # A child's own setting is kept while its parent is off.
    assert dict(off.configured)["ledger_archive"] is True
    restored = compiled({**dict(off.configured), "ledgers": True})
    assert restored.enabled("ledger_archive")
    assert not compiled({"ledger_exports": False}).enabled("ledger_archive")


@pytest.mark.parametrize(
    ("listed", "refusal"),
    [
        ((Feature("Ledgers", "Ledgers"),), "lower-case identifier"),
        ((Feature("ledger-exports", "Exports"),), "lower-case identifier"),
        ((Feature("a", "A"), Feature("a", "A again")), "listed twice"),
        ((Feature("b", "B", "a"), Feature("a", "A")), "comes before its parent"),
        (
            (Feature("a", "A"), Feature("c", "C"), Feature("b", "B", "a")),
            "outside its parent's block",
        ),
    ],
)
def test_a_catalogue_lists_each_feature_within_its_parent_block(listed, refusal):
    with pytest.raises(ValueError, match=refusal):
        FeatureCatalogue(listed)


def test_a_child_may_follow_its_siblings_and_their_children():
    catalogue = FeatureCatalogue(
        (
            Feature("a", "A"),
            Feature("b", "B", "a"),
            Feature("c", "C", "b"),
            Feature("d", "D", "a"),
            Feature("e", "E"),
        )
    )
    assert catalogue.keys == {"a", "b", "c", "d", "e"}


def test_a_kind_of_record_belongs_to_a_defined_feature():
    with pytest.raises(ValueError, match=r"Unknown features for records: \['b'\]"):
        FeatureCatalogue((Feature("a", "A"),), entities={"thing": "b"})


@pytest.mark.parametrize(
    "document",
    [{"ledgers": "false"}, {"unknown": False}, [], {"ledgers": 0}, None],
)
def test_a_stored_configuration_that_is_not_one_fails_closed(document):
    with pytest.raises(DomainError) as refused:
        compiled(document)
    assert (refused.value.status_code, refused.value.detail) == (
        503,
        "Feature configuration is unavailable.",
    )


def test_an_unknown_key_is_refused_whatever_the_settings():
    for document in ({}, {"ledgers": False}):
        state = compiled(document)
        for read in (state.enabled, state.require):
            with pytest.raises(ValueError, match="^Unknown feature$"):
                read("telepathy")
        # A refused key in a list refuses the whole requirement.
        with pytest.raises(ValueError, match="^Unknown feature$"):
            state.require("audits", "telepathy")
    with pytest.raises(ValueError, match="^Unknown feature$"):
        features.enabled("telepathy")


def test_pages_read_what_applies_and_administrators_read_everything():
    state = compiled({"ledger_exports": False}, version=4)
    enabled = {
        "ledgers": True,
        "ledger_exports": False,
        "ledger_archive": False,
        "audits": True,
    }
    assert state.public() == {"version": 4, "enabled": enabled}
    assert state.admin() == {
        "version": 4,
        "enabled": enabled,
        "configured": {**dict.fromkeys(enabled, True), "ledger_exports": False},
        "deployment": dict.fromkeys(enabled, True),
        "items": [
            {
                "key": "ledgers",
                "label": "Ledgers",
                "parent": None,
                "setting": "TESTAPP_FEATURE_LEDGERS",
            },
            {
                "key": "ledger_exports",
                "label": "Ledger exports",
                "parent": "ledgers",
                "setting": "TESTAPP_FEATURE_LEDGER_EXPORTS",
            },
            {
                "key": "ledger_archive",
                "label": "Archived ledgers",
                "parent": "ledger_exports",
                "setting": "TESTAPP_FEATURE_LEDGER_ARCHIVE",
            },
            {
                "key": "audits",
                "label": "Audits",
                "parent": None,
                "setting": "TESTAPP_FEATURE_AUDITS",
            },
        ],
    }
    # Without a deployment ceiling, no setting is named.
    plain = features.compile_state(FeatureCatalogue(CATALOGUE.features), 0, {})
    assert {item["setting"] for item in plain.admin()["items"]} == {None}


# -- saving -------------------------------------------------------------------


def test_only_administrators_read_and_save_settings_with_csrf(site):
    admin = site.client(site.user(role="admin"))
    reader = site.client(site.user("ledgers.read"))
    for client, status in ((site.client(), 401), (reader, 403)):
        assert client.get("/v1/admin/features").status_code == status
        refused = client.put(
            "/v1/admin/features",
            json={"version": 0, "changes": {"audits": False}},
            headers=unsafe(client) if client is reader else {},
        )
        assert refused.status_code == status
    payload = {"version": 0, "changes": {"ledgers": False, "ledger_archive": False}}
    refused = admin.put("/v1/admin/features", json=payload)
    assert (refused.status_code, refused.json()) == (
        403,
        {"detail": "CSRF token missing or invalid"},
    )
    saved = admin.put("/v1/admin/features", json=payload, headers=unsafe(admin))
    assert saved.status_code == 200, saved.text
    assert saved.json()["version"] == 1
    assert saved.json()["configured"]["ledger_exports"] is True
    assert saved.json()["enabled"]["ledger_exports"] is False
    assert admin.get("/v1/admin/features").json() == saved.json()


def test_a_save_from_an_older_version_is_refused_and_each_save_is_kept(site):
    admin = site.client(site.user(role="admin"))
    first = {"version": 0, "changes": {"audits": False}}
    saved = admin.put("/v1/admin/features", json=first, headers=unsafe(admin))
    assert saved.status_code == 200
    stale = admin.put("/v1/admin/features", json=first, headers=unsafe(admin))
    assert (stale.status_code, stale.json()) == (
        409,
        {"detail": "This feature configuration changed. Reload before saving."},
    )
    second = {"version": 1, "changes": {"ledger_exports": False}}
    saved = admin.put("/v1/admin/features", json=second, headers=unsafe(admin))
    assert saved.json()["configured"] == {
        "ledgers": True,
        "ledger_exports": False,
        "ledger_archive": True,
        "audits": False,
    }
    revisions = (
        site.db.query(ManagedConfigurationRevision)
        .filter_by(name="features")
        .order_by(ManagedConfigurationRevision.version)
        .all()
    )
    assert [(r.version, r.document) for r in revisions] == [
        (
            1,
            {
                "ledgers": True,
                "ledger_exports": True,
                "ledger_archive": True,
                "audits": False,
            },
        ),
        (2, saved.json()["configured"]),
    ]
    row = site.db.get(ManagedConfiguration, "features")
    assert (row.version, row.document) == (2, saved.json()["configured"])


@pytest.mark.parametrize(
    "payload",
    [
        {"version": 0, "changes": {"audits": 0}},
        {"version": 0, "changes": {"audits": "false"}},
        {"version": 0, "changes": {"unknown": False}},
        {"version": 0, "changes": {}},
        {"version": 0, "changes": ["audits"]},
        {"version": -1, "changes": {"audits": False}},
        {"version": True, "changes": {"audits": False}},
        {"version": "0", "changes": {"audits": False}},
        {"changes": {"audits": False}},
    ],
)
def test_invalid_settings_do_not_write(site, payload):
    admin = site.client(site.user(role="admin"))
    response = admin.put("/v1/admin/features", json=payload, headers=unsafe(admin))
    assert (response.status_code, response.json()) == (422, INVALID)
    assert site.db.get(ManagedConfiguration, "features") is None
    assert site.db.query(ManagedConfigurationRevision).count() == 0


def test_concurrent_first_saves_have_one_winner(schema_engine_for_module):
    engine = schema_engine_for_module
    with Session(engine) as db:
        user = User(
            username="features-race-" + uuid.uuid4().hex,
            login_key="features-race-" + uuid.uuid4().hex,
            password_hash="unused-synthetic-test-hash",
            role="admin",
            is_active=True,
        )
        db.add(user)
        db.commit()
        user_id = user.id
    start = Barrier(2)

    def save(key):
        with Session(engine) as db:
            actor = db.get(User, user_id)
            start.wait(timeout=10)
            try:
                return features.update(db, actor, 0, {key: False})["version"]
            except DomainError as error:
                return error.status_code

    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            assert sorted(pool.map(save, ["audits", "ledgers"])) == [1, 409]
        with Session(engine) as db:
            assert db.get(ManagedConfiguration, "features").version == 1
            assert db.query(ManagedConfigurationRevision).count() == 1
    finally:
        with Session(engine) as db:
            db.query(ManagedConfigurationRevision).delete()
            db.query(ManagedConfiguration).delete()
            db.query(User).filter_by(id=user_id).delete()
            db.commit()


# -- the state each session reads ---------------------------------------------


def test_a_session_reads_the_stored_version_once_and_sees_every_save(
    schema_engine_for_module,
):
    engine = schema_engine_for_module
    with Session(engine) as other:
        assert features.state(other).enabled("audits")
    row = ManagedConfiguration(name="features", version=1, document={"audits": False})
    with Session(engine) as db:
        db.add(row)
        db.commit()
    statements = []

    def count(conn, cursor, statement, parameters, context, executemany):
        statements.append(statement)

    event.listen(engine, "before_cursor_execute", count)
    try:
        with Session(engine) as other:
            assert not features.state(other).enabled("audits")
        statements.clear()
        with Session(engine) as other:
            assert not features.state(other).enabled("audits")
            assert not features.state(other).enabled("audits")
        assert len(statements) == 1
        assert "managed_configurations.version" in statements[0]
        assert "managed_configurations.document" not in statements[0]
        statements.clear()
        with Session(engine) as other:
            features.state(other)
            features.state(other, refresh=True)
        assert len(statements) == 2
    finally:
        event.remove(engine, "before_cursor_execute", count)
    with Session(engine) as db:
        stored = db.get(ManagedConfiguration, "features")
        stored.document, stored.version = {"audits": True}, 2
        db.commit()
    with Session(engine) as other:
        assert features.state(other).enabled("audits")
    with Session(engine) as db:
        db.query(ManagedConfiguration).delete()
        db.commit()


def test_a_session_reads_again_when_the_catalogue_changes(db, hook):
    assert features.state(db).catalogue is CATALOGUE
    other = FeatureCatalogue((Feature("solo", "Solo"),))
    hook(features=lambda: other)
    assert features.state(db).catalogue is other
    assert features.state(db).enabled("solo")


def test_background_work_reads_in_a_session_of_its_own(
    schema_engine_for_module, monkeypatch
):
    from tests.testapp import db as testapp_db

    monkeypatch.setattr(
        testapp_db, "SessionLocal", sessionmaker(bind=schema_engine_for_module)
    )
    assert features.enabled("ledgers")
    with Session(schema_engine_for_module) as db:
        db.add(
            ManagedConfiguration(
                name="features", version=1, document={"ledgers": False}
            )
        )
        db.commit()
    try:
        assert not features.enabled("ledger_archive")
        assert features.enabled("audits")
    finally:
        with Session(schema_engine_for_module) as db:
            db.query(ManagedConfiguration).delete()
            db.commit()


def test_a_kind_of_record_needs_its_feature(db):
    admin = User(username="a", login_key="a", password_hash="x", role="admin")
    db.add(admin)
    db.flush()
    features.require_entity(db, "ledger_entry")
    features.update(db, admin, 0, {"ledgers": False})
    assert not features.enabled("ledgers", db)
    with pytest.raises(DomainError) as refused:
        features.require_entity(db, "ledger_entry")
    assert (refused.value.status_code, refused.value.detail) == (
        404,
        DISABLED["detail"],
    )
    # A kind that belongs to no feature is always available.
    features.require_entity(db, "note")


# -- routes ---------------------------------------------------------------------


def _switch_off(site, admin, **changes):
    response = admin.put(
        "/v1/admin/features",
        json={
            "version": features.state(site.db, refresh=True).version,
            "changes": changes,
        },
        headers=unsafe(admin),
    )
    assert response.status_code == 200, response.text


@pytest.mark.parametrize(
    ("changes", "path"),
    [
        ({"ledgers": False}, "/v1/ledgers"),
        ({"ledgers": False}, "/v1/ledgers/export"),
        ({"ledger_exports": False}, "/v1/ledgers/export"),
        ({"ledger_archive": False}, "/v1/ledgers/export?archived=1"),
        ({"audits": False}, "/v1/audits/current"),
        ({"ledgers": False}, "/v1/records/LEDGER_ENTRY/1"),
        ({"audits": False}, "/v1/records/audit/1"),
    ],
)
def test_a_route_whose_feature_is_off_answers_404_even_to_administrators(
    site, changes, path
):
    admin = site.client(site.user(role="admin"))
    assert admin.get(path).status_code == 200
    _switch_off(site, admin, **changes)
    response = admin.get(path)
    assert (response.status_code, response.json()) == (404, DISABLED)


def test_routes_without_a_feature_and_other_features_stay_available(site):
    admin = site.client(site.user(role="admin"))
    _switch_off(site, admin, ledger_archive=False, audits=False)
    assert admin.get("/v1/ledgers/export").status_code == 200
    assert admin.get("/v1/records/note/1").status_code == 200
    assert admin.get("/v1/things").status_code == 200
    # Settings stay reachable, so a feature can be turned back on.
    assert admin.get("/v1/admin/features").status_code == 200


def test_the_feature_check_follows_sign_in(site):
    admin = site.client(site.user(role="admin"))
    anonymous = site.client()
    assert anonymous.get("/v1/shared/ledgers/abc").json() == {"shared": "abc"}
    _switch_off(site, admin, ledgers=False)
    # Someone signed out is asked to sign in, and learns nothing of features.
    assert anonymous.get("/v1/ledgers").status_code == 401
    # A public route that needs a feature that is off answers 404 to anyone.
    response = anonymous.get("/v1/shared/ledgers/abc")
    assert (response.status_code, response.json()) == (404, DISABLED)


def _domain_routes(routes):
    for route in routes:
        if isinstance(route, DomainRoute):
            yield route
        elif hasattr(route, "original_router"):
            yield from _domain_routes(route.original_router.routes)


def test_every_route_carries_the_check_while_features_are_declared(hook):
    from tests.testapp.main import app

    routes = list(_domain_routes(app.routes))
    assert len(routes) > 20
    for route in routes:
        assert any(d.dependency is enforce_features for d in route.dependencies), (
            route.path
        )
    hook(features=lambda: None)
    plain = DomainRoute("/v1/plain", lambda: None)
    assert not any(d.dependency is enforce_features for d in plain.dependencies)


def test_a_catalogue_without_routes_leaves_routes_to_check_themselves(db, hook):
    hook(features=lambda: FeatureCatalogue((Feature("solo", "Solo"),)))
    request = SimpleNamespace(scope={}, path_params={}, query_params={})
    assert enforce_features(request, db) is None
    assert "mosp_features" not in db.info


def test_an_application_without_features_has_nothing_to_switch(db, hook):
    hook(features=lambda: None)
    assert features.catalogue() is features.NO_FEATURES
    assert features.state(db).admin()["items"] == []


# -- the deployment's ceiling ---------------------------------------------------


def test_the_deployment_can_turn_a_feature_off_for_good(site, monkeypatch):
    monkeypatch.setattr(settings, "feature_audits", False)
    admin = site.client(site.user(role="admin"))
    config = admin.get("/v1/admin/features").json()
    assert config["deployment"]["audits"] is False
    assert config["configured"]["audits"] is True
    assert config["enabled"]["audits"] is False
    assert admin.get("/v1/audits/current").status_code == 404
    assert not features.enabled("audits")
    refused = admin.put(
        "/v1/admin/features",
        json={"version": 0, "changes": {"audits": True}},
        headers=unsafe(admin),
    )
    assert (refused.status_code, refused.json()) == (
        409,
        {
            "detail": "This deployment turns audits off "
            "(TESTAPP_FEATURE_AUDITS=false); it cannot be turned on here."
        },
    )
    # Turning it off is still saved, for when the deployment allows it again.
    _switch_off(site, admin, audits=False)
    monkeypatch.setattr(settings, "feature_audits", True)
    config = admin.get("/v1/admin/features").json()
    assert (config["deployment"]["audits"], config["enabled"]["audits"]) == (
        True,
        False,
    )


def test_without_a_ceiling_deployment_settings_change_nothing(db, hook, monkeypatch):
    monkeypatch.setattr(settings, "feature_audits", False)
    hook(features=lambda: FeatureCatalogue(CATALOGUE.features))
    assert features.deployment_allows("audits")
    assert features.state(db).enabled("audits")


# -- one home -------------------------------------------------------------------


def _refusals(source: str) -> list[int]:
    return sorted(
        node.lineno
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and "feature is disabled" in node.value
    )


def test_availability_is_refused_only_by_the_shared_state():
    found = {
        str(name_in(path, SOURCES))
        for path in sorted(SOURCES.rglob("*.py"))
        if _refusals(path.read_text(encoding="utf-8"))
    }
    assert found == {"services/features.py"}


def test_the_sweep_finds_a_refusal_written_by_hand():
    source = """
def guard(enabled):
    if not enabled:
        raise HTTPException(404, "This feature is disabled by an administrator.")
"""
    assert _refusals(source) == [4]
