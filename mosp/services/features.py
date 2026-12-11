"""Installation features: the optional areas of an application, which its
administrators switch on and off for everyone.

An application declares its features through ``hooks.features`` as a
``FeatureCatalogue``: each feature's key, label and the feature it sits under.
A feature is available while its own setting is on and its parent is
available; a setting nobody has saved is on. Where the catalogue lets the
deployment decide (``deployment_settings``), a ``feature_<key>`` setting the
deployment turns off is a ceiling as well: the feature stays off whatever is
saved, and an administrator cannot turn it on.

A feature that is off answers 404 on the routes that need it (the catalogue's
``routes``), the same for administrators, and the application skips its
background work and hides its pages. Availability grants no permission:
permissions remain independently authoritative, and records are kept while a
feature is off.

Administrators save settings on ``/v1/admin/features`` (``mosp.api.routes.
features``), each save naming the configuration version it was made from;
every saved version is kept as a revision. The settings live in the
application's ``ManagedConfiguration`` row named ``features`` and its
``ManagedConfigurationRevision`` rows.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from threading import RLock
from typing import Any
from weakref import WeakKeyDictionary

from sqlalchemy import Connection, Engine, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from mosp import host
from mosp.host import hooks
from mosp.services.concurrency import require_version, stale
from mosp.services.errors import DomainError

CONFIG_NAME = "features"
DISABLED = "This feature is disabled by an administrator."
UNAVAILABLE = "Feature configuration is unavailable."
INVALID_CHANGE = "Supply a configuration version and known boolean feature settings."
_NOUN = "feature configuration"
_SESSION_KEY = "mosp_features"

# The features a matched route needs, from the route, its resolved path
# parameters and its query parameters.
RouteRequirements = Callable[[Any, Mapping[str, Any], Mapping[str, Any]], Iterable[str]]


@dataclass(frozen=True)
class Feature:
    """One switchable area: its stable API key, its label on the admin page,
    and the feature it sits under, if any."""

    key: str
    label: str
    parent: str | None = None


@dataclass(frozen=True, eq=False)
class FeatureCatalogue:
    """An application's features, in the order the admin page lists them:
    each child follows its parent, within its parent's block."""

    features: tuple[Feature, ...]
    # The features each matched route needs (default: none, so routes check
    # availability themselves).
    routes: RouteRequirements | None = None
    # The feature each kind of record belongs to, by every name it goes by.
    entities: Mapping[str, str] = field(default_factory=dict)
    # Whether the deployment's feature_<key> settings are a ceiling.
    deployment_settings: bool = False

    def __post_init__(self) -> None:
        seen: dict[str, str | None] = {}
        previous: str | None = None
        for feature in self.features:
            key, parent = feature.key, feature.parent
            if not key.isidentifier() or key != key.lower():
                raise ValueError(f"A feature key is a lower-case identifier: {key!r}")
            if key in seen:
                raise ValueError(f"Feature {key!r} is listed twice")
            if parent is not None:
                if parent not in seen:
                    raise ValueError(f"Feature {key!r} comes before its parent")
                if previous != parent and parent not in _ancestors(seen, previous):
                    raise ValueError(
                        f"Feature {key!r} is listed outside its parent's block"
                    )
            seen[key] = parent
            previous = key
        unknown = set(self.entities.values()) - set(seen)
        if unknown:
            raise ValueError(f"Unknown features for records: {sorted(unknown)}")

    @property
    def keys(self) -> frozenset[str]:
        return frozenset(feature.key for feature in self.features)


def _ancestors(parents: Mapping[str, str | None], key: str | None) -> set[str]:
    found: set[str] = set()
    parent = None if key is None else parents.get(key)
    while parent is not None:
        found.add(parent)
        parent = parents.get(parent)
    return found


NO_FEATURES = FeatureCatalogue(())


def catalogue() -> FeatureCatalogue:
    """The application's catalogue (``hooks.features``), or none at all."""
    return hooks.features() or NO_FEATURES


def setting_name(key: str) -> str:
    """The environment variable of a feature's deployment ceiling."""
    return f"{host.name().upper()}_FEATURE_{key.upper()}"


def deployment_allows(key: str) -> bool:
    """Whether the deployment leaves a feature available: always, unless the
    catalogue lets its feature_<key> settings decide and one is off."""
    return _allows(catalogue(), key)


def _allows(features: FeatureCatalogue, key: str) -> bool:
    if not features.deployment_settings:
        return True
    from mosp.host.config import settings

    return bool(getattr(settings, f"feature_{key}", True))


@dataclass(frozen=True)
class FeatureState:
    catalogue: FeatureCatalogue
    version: int
    configured: tuple[tuple[str, bool], ...]
    effective: tuple[tuple[str, bool], ...]
    deployment: tuple[tuple[str, bool], ...]

    def enabled(self, key: str) -> bool:
        """Whether ``key`` is available; an unknown key is refused."""
        if key not in self.catalogue.keys:
            raise ValueError("Unknown feature")
        return dict(self.effective)[key]

    def require(self, *keys: str) -> None:
        """Refuse with 404 unless every one of ``keys`` is available."""
        if any(not self.enabled(key) for key in keys):
            raise DomainError(404, DISABLED)

    def public(self) -> dict[str, Any]:
        """What a signed-in account's pages read to show or hide areas."""
        return {"version": self.version, "enabled": dict(self.effective)}

    def admin(self) -> dict[str, Any]:
        """The admin page's view: what is saved, what applies, what the
        deployment allows, and each feature with its parent."""
        settings = self.catalogue.deployment_settings
        return {
            **self.public(),
            "configured": dict(self.configured),
            "deployment": dict(self.deployment),
            "items": [
                {
                    "key": feature.key,
                    "label": feature.label,
                    "parent": feature.parent,
                    "setting": setting_name(feature.key) if settings else None,
                }
                for feature in self.catalogue.features
            ],
        }


def compile_state(
    features: FeatureCatalogue, version: int, document: object
) -> FeatureState:
    """The state a stored document gives; a document that is not one fails
    closed (503) rather than guess."""
    if (
        not isinstance(document, dict)
        or set(document) - features.keys
        or any(type(value) is not bool for value in document.values())
    ):
        raise DomainError(503, UNAVAILABLE)
    configured = {f.key: document.get(f.key, True) for f in features.features}
    deployment = {f.key: _allows(features, f.key) for f in features.features}
    effective: dict[str, bool] = {}
    for feature in features.features:
        effective[feature.key] = (
            configured[feature.key]
            and deployment[feature.key]
            and (feature.parent is None or effective[feature.parent])
        )
    return FeatureState(
        features,
        version,
        tuple(configured.items()),
        tuple(effective.items()),
        tuple(deployment.items()),
    )


# One immutable state per live database engine. No account, secret or
# authorisation decision is cached; each session checks the stored version
# once, so every process sees a saved change at once.
_cache: WeakKeyDictionary[Engine | Connection, FeatureState] = WeakKeyDictionary()
_cache_lock = RLock()


def state(db: Session, *, refresh: bool = False) -> FeatureState:
    """The installation's features for this session."""
    from mosp.host.models import ManagedConfiguration

    features = catalogue()
    held = db.info.get(_SESSION_KEY)
    if not refresh and held is not None and held.catalogue is features:
        return held
    version = db.scalar(
        select(ManagedConfiguration.version).where(
            ManagedConfiguration.name == CONFIG_NAME
        )
    )
    engine = db.get_bind()
    deployment = tuple((f.key, _allows(features, f.key)) for f in features.features)
    with _cache_lock:
        cached = _cache.get(engine)
    if (
        cached is None
        or cached.catalogue is not features
        or cached.version != (version or 0)
        or cached.deployment != deployment
    ):
        row = (
            db.execute(
                select(
                    ManagedConfiguration.version, ManagedConfiguration.document
                ).where(ManagedConfiguration.name == CONFIG_NAME)
            ).first()
            if version is not None
            else None
        )
        cached = (
            compile_state(features, row.version, row.document)
            if row
            else compile_state(features, 0, {})
        )
        with _cache_lock:
            _cache[engine] = cached
    db.info[_SESSION_KEY] = cached
    return cached


def enabled(key: str, db: Session | None = None) -> bool:
    """Whether ``key`` is available now, in ``db`` or (for background work
    outside a request) in a session of its own."""
    features = catalogue()
    if key not in features.keys:
        raise ValueError("Unknown feature")
    if not _allows(features, key):
        return False
    if db is not None:
        return state(db).enabled(key)
    from mosp.host.db import SessionLocal

    with SessionLocal() as session:
        return state(session).enabled(key)


def require_entity(db: Session, name: str) -> None:
    """Refuse with 404 when the feature a kind of record belongs to is off;
    a kind that belongs to none is always available."""
    key = catalogue().entities.get(name)
    if key:
        state(db).require(key)


def update(db: Session, user: Any, version: object, changes: object) -> dict[str, Any]:
    """Save an administrator's changes against the version they started from,
    and keep the saved version as a revision."""
    from mosp.host.models import ManagedConfiguration, ManagedConfigurationRevision

    features = catalogue()
    if (
        type(version) is not int
        or version < 0
        or not isinstance(changes, dict)
        or not changes
        or set(changes) - features.keys
        or any(type(value) is not bool for value in changes.values())
    ):
        raise DomainError(422, INVALID_CHANGE)
    for key, on in changes.items():
        if on and not _allows(features, key):
            raise DomainError(
                409,
                f"This deployment turns {key} off ({setting_name(key)}=false); "
                "it cannot be turned on here.",
            )
    row = (
        db.query(ManagedConfiguration)
        .filter_by(name=CONFIG_NAME)
        .with_for_update()
        .one_or_none()
    )
    require_version(row.version if row else 0, version, _NOUN)
    document = dict(
        compile_state(features, version, row.document if row else {}).configured
    )
    document.update(changes)
    updated = compile_state(features, version + 1, document)
    if row is None:
        row = ManagedConfiguration(
            name=CONFIG_NAME,
            document=document,
            version=updated.version,
            updated_by=user.id,
        )
        db.add(row)
    else:
        row.document, row.version, row.updated_by = document, updated.version, user.id
    db.add(
        ManagedConfigurationRevision(
            name=CONFIG_NAME,
            document=document,
            version=updated.version,
            updated_by=user.id,
        )
    )
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise stale(_NOUN) from None
    db.info.pop(_SESSION_KEY, None)
    with _cache_lock:
        _cache.pop(db.get_bind(), None)
    return updated.admin()
