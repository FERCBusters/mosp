"""The test application's hooks: its route policy, measured fields and
installation features. A test installs others through the ``hook`` fixture."""

from mosp.security.regex import scan_pattern
from mosp.security.route_policy import PrefixRule, RouteCodes, RoutePolicy, RouteSet
from mosp.services.features import Feature, FeatureCatalogue

ISSUED = scan_pattern(r"tst_[A-Za-z0-9]{8}")

POLICY = RoutePolicy(
    public=RouteSet({"GET": ("/health", "/v1/shared/ledgers/{token}")}),
    self_service=RouteSet(
        {method: ("/v1/me/preferences",) for method in ("PUT", "PATCH")}
    ),
    object_checked=RouteSet({"POST": ("/v1/notes/{note_id}",)}),
    gated=RouteCodes({("POST", "/v1/gated"): "gated.write"}),
    prefix_rules=(PrefixRule("/v1/reports", ("reports.run",)),),
    admin_prefixes=("/v1/admin", "/v1/users"),
    token_reads=RouteSet({"GET": ("/v1/things",)}),
    unaudited_public_reads=frozenset({"/health"}),
)


# Measured facts whose names hold a sensitive-key substring.
MEASURED = {
    "posture.password_required": "boolean",
    "posture.password_required_configured": "boolean",
    "posture.password_delay_seconds": "count",
    "posture.signatures_age_days": "count",
    "posture.signatures_updated": "timestamp",
}


def measured_fields():
    return MEASURED


def route_policy():
    return POLICY


# The kinds of record each feature holds, by every name they go by.
RECORDS = {"ledger": "ledgers", "ledger_entry": "ledgers", "audit": "audits"}


def feature_routes(route, params, query):
    """Ledger routes need ledgers (a ledger shared by link too), their exports
    and archive their own features as well, audit routes need audits, and a
    route naming a kind of record needs that record's feature."""
    path = route.path
    needed = set()
    if path.startswith(("/v1/ledgers", "/v1/shared/ledgers")):
        needed.add("ledgers")
    if path.startswith("/v1/ledgers/export"):
        needed.add("ledger_exports")
    if query.get("archived") == "1":
        needed.add("ledger_archive")
    if path.startswith("/v1/audits"):
        needed.add("audits")
    kind = RECORDS.get(str(params.get("kind") or "").lower())
    if kind:
        needed.add(kind)
    return needed


FEATURES = FeatureCatalogue(
    (
        Feature("ledgers", "Ledgers"),
        Feature("ledger_exports", "Ledger exports", "ledgers"),
        Feature("ledger_archive", "Archived ledgers", "ledger_exports"),
        Feature("audits", "Audits"),
    ),
    routes=feature_routes,
    entities=RECORDS,
    deployment_settings=True,
)


def features():
    return FEATURES
