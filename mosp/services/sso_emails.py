from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from mosp import host
from mosp.core.datetime_utils import utc_now_naive as now
from mosp.core.email_address import compared_mailbox, single_mailbox
from mosp.core.valkey import get_valkey
from mosp.host import hooks
from mosp.host.config import settings
from mosp.host.models import SsoEmailChallenge, User, UserIdentity, UserSsoEmail
from mosp.security.encoding import digest
from mosp.security.rate_limit import fixed_window_allow
from mosp.security.sessions import get_session
from mosp.services import mailer, text
from mosp.services.context import ChangeContext
from mosp.services.errors import DomainError
from mosp.services.security_notifications import enqueue, queue_email


class Address(BaseModel):
    email: str = Field(min_length=3, max_length=256)


class Proof(BaseModel):
    token: str = Field(min_length=20, max_length=128)


class IdentityRef(BaseModel):
    id: int = Field(ge=1)


def clean_email(value):
    """A linking address: one mailbox, compared without regard to case."""
    email = text.clean_email(value)
    if not email:
        raise DomainError(400, "Invalid email address")
    return compared_mailbox(email)


def lock_user(db, user):
    current = (
        db.query(User)
        .filter(User.id == user.id)
        .populate_existing()
        .with_for_update()
        .one()
    )
    if not current.is_active:
        raise DomainError(403, "Account is inactive")
    return current


def recent_signin(session_id, user):
    session = get_session(get_valkey(), session_id) or {}
    try:
        age = (
            datetime.now(timezone.utc) - datetime.fromisoformat(session["created_at"])
        ).total_seconds()
        valid = session.get("user_id") == str(user.id) and 0 <= age <= 300
    except (KeyError, TypeError, ValueError):
        valid = False
    if not valid:
        raise DomainError(
            403,
            "Sign out and sign in again, then manage SSO email addresses and "
            "sign-in identities within five minutes",
        )


def limit(user):
    allowed, _ = fixed_window_allow(
        get_valkey(), f"{host.name()}:rl:sso-email:{user.id}", 5, 3600, fail_closed=True
    )
    if not allowed:
        raise DomainError(429, "Too many verification requests; try again later")


def claimed_elsewhere(db, user, email):
    """Whether another account uses the address as its email or linking address.

    An account's email is the address the application mails it at
    (``mailer.user_email``): its email field, or an email username where the
    field holds no address."""
    address = db.get(UserSsoEmail, email)
    other_primary = (
        db.query(User.id)
        .filter(User.id != user.id, func.lower(func.trim(User.email)) == email)
        .first()
    )
    other_username = any(
        single_mailbox(other.email) is None and single_mailbox(other.username)
        for other in db.query(User).filter(
            User.id != user.id, func.lower(func.trim(User.username)) == email
        )
    )
    return bool(
        (address and address.user_id != user.id) or other_primary or other_username
    )


def available(db, user, email):
    if claimed_elsewhere(db, user, email):
        raise DomainError(409, "This address cannot be linked to this account")
    return db.get(UserSsoEmail, email)


def list_addresses(*, user, db: Session):
    return {
        "smtp_configured": mailer.smtp_configured(),
        "primary_email": user.email,
        "addresses": [
            {"email": a.email, "verified_at": a.verified_at.isoformat()}
            for a in db.query(UserSsoEmail)
            .filter(UserSsoEmail.user_id == user.id)
            .order_by(UserSsoEmail.email)
            .all()
        ],
    }


def request_address(
    *, payload: Address, context: ChangeContext, user, db: Session, session_id: str
):
    if not mailer.smtp_configured():
        raise DomainError(
            503, "SMTP must be configured before verifying SSO email addresses"
        )
    if urlsplit(settings.public_base_url).scheme != "https":
        raise DomainError(
            503,
            f"An HTTPS {host.env('PUBLIC_BASE_URL')} is required for verification emails",
        )
    recent_signin(session_id, user)
    limit(user)
    user = lock_user(db, user)
    email = clean_email(payload.email)
    own = db.get(UserSsoEmail, email)
    if own and own.user_id == user.id:
        return {"ok": True, "already_verified": True}
    if db.query(UserSsoEmail).filter(UserSsoEmail.user_id == user.id).count() >= 10:
        raise DomainError(
            400, "Remove an address before adding more than ten SSO email addresses"
        )
    token = secrets.token_urlsafe(32)
    # One outstanding link per account; requesting another invalidates the old link.
    db.query(SsoEmailChallenge).filter(SsoEmailChallenge.user_id == user.id).delete(
        synchronize_session=False
    )
    db.add(
        SsoEmailChallenge(
            token_hash=digest(token),
            user_id=user.id,
            email=email,
            expires_at=now() + timedelta(minutes=30),
            mfa_version=user.mfa_version,
            password_digest=digest(user.password_hash),
        )
    )
    # An address another account uses gets the same answer and the same
    # replaced link, so a request reveals nothing about other accounts. Only a
    # free address is sent its link; confirmation checks the address again.
    if not claimed_elsewhere(db, user, email):
        queue_email(
            db,
            user_id=user.id,
            recipient=email,
            subject=f"Verify your {host.title()} SSO email address",
            body=f"You requested to add {email} to {host.title()} account {user.username}.\n\n"
            f"While signed into that {host.title()} account, open this link and confirm:\n"
            f"{settings.public_base_url}{hooks.page('sso_email')}#token={token}\n\n"
            "This link expires in 30 minutes and works once. If you did not request it, ignore this email.",
        )
    db.commit()
    return {"ok": True}


def confirm_address(*, payload: Proof, context: ChangeContext, user, db: Session):
    user = lock_user(db, user)
    row = (
        db.query(SsoEmailChallenge)
        .filter(
            SsoEmailChallenge.token_hash == digest(payload.token),
            SsoEmailChallenge.user_id == user.id,
        )
        .with_for_update()
        .one_or_none()
    )
    if (
        not row
        or row.expires_at <= now()
        or row.mfa_version != user.mfa_version
        or row.password_digest != digest(user.password_hash)
    ):
        raise DomainError(400, "Verification link is invalid or expired")
    existing = available(db, user, row.email)
    if not existing:
        db.add(UserSsoEmail(email=row.email, user_id=user.id, verified_at=now()))
    email = row.email
    enqueue(db, user, "sso-email-added", ip=context.client_ip)
    db.delete(row)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise DomainError(
            409, "This address cannot be linked to this account"
        ) from None
    return {"ok": True, "email": email}


def remove_address(
    *, payload: Address, context: ChangeContext, user, db: Session, session_id: str
):
    recent_signin(session_id, user)
    user = lock_user(db, user)
    email = clean_email(payload.email)
    db.query(SsoEmailChallenge).filter(
        SsoEmailChallenge.user_id == user.id, SsoEmailChallenge.email == email
    ).delete(synchronize_session=False)
    removed = (
        db.query(UserSsoEmail)
        .filter(UserSsoEmail.user_id == user.id, UserSsoEmail.email == email)
        .delete(synchronize_session=False)
    )
    if removed:
        enqueue(db, user, "sso-email-removed", ip=context.client_ip)
    db.commit()
    return {"ok": True}


def linked_identities(db, user):
    """The account's sign-in identities from SSO providers.

    A directory account's LDAP identity is the directory's to manage, so it is
    neither listed nor removable here.
    """
    return db.query(UserIdentity).filter(
        UserIdentity.user_id == user.id, UserIdentity.provider != "ldap"
    )


def list_identities(*, user, db: Session):
    return {
        "identities": [
            {
                "id": i.id,
                "provider": i.provider,
                "email": i.email,
                "name": i.display_name or i.preferred_username,
                "linked_at": i.created_at.isoformat(),
                "last_used_at": i.updated_at.isoformat(),
            }
            for i in linked_identities(db, user).order_by(
                UserIdentity.created_at, UserIdentity.id
            )
        ]
    }


def remove_identity(
    *, payload: IdentityRef, context: ChangeContext, user, db: Session, session_id: str
):
    """Unlink one of the account's sign-in identities and end every session.

    The account's sessions do not record which identity opened them, so all of
    them end. The linking address the identity was linked through goes too,
    as does every pending address proof: while the account keeps an address
    the provider reports as verified, the identity would link again at its
    next sign-in. The account's only way to sign in is not removed. The notice
    names the addresses and identities left, so the holder can review them.
    """
    from mosp.security.mfa import signs_in_without_sso

    recent_signin(session_id, user)
    user = lock_user(db, user)
    identity = (
        linked_identities(db, user)
        .filter(UserIdentity.id == payload.id)
        .with_for_update()
        .one_or_none()
    )
    if identity is None:
        return {"ok": True}
    others = linked_identities(db, user).filter(UserIdentity.id != identity.id)
    if not signs_in_without_sso(user) and not others.count():
        raise DomainError(
            409,
            "This identity is the account's only way to sign in; link another "
            "before removing it",
        )
    db.query(SsoEmailChallenge).filter(SsoEmailChallenge.user_id == user.id).delete(
        synchronize_session=False
    )
    if identity.email:
        db.query(UserSsoEmail).filter(
            UserSsoEmail.user_id == user.id, UserSsoEmail.email == identity.email
        ).delete(synchronize_session=False)
    removed = identity.email or identity.preferred_username or identity.subject
    db.delete(identity)
    db.flush()
    addresses = [
        a.email
        for a in db.query(UserSsoEmail)
        .filter(UserSsoEmail.user_id == user.id)
        .order_by(UserSsoEmail.email)
    ]
    remaining = [
        f"{i.provider}: {i.email or i.preferred_username or i.subject}"
        for i in others.order_by(UserIdentity.created_at, UserIdentity.id)
    ]
    detail = (
        f"Identity removed: {removed}\n"
        f"Linking addresses still on the account: {', '.join(addresses) or 'none'}\n"
        f"Sign-in identities still linked: {', '.join(remaining) or 'none'}"
    )
    user.session_version += 1
    enqueue(db, user, "sso-identity-removed", ip=context.client_ip, detail=detail)
    db.commit()
    return {"ok": True, "addresses": addresses, "identities": remaining}
