"""Translate expected service failures at the HTTP boundary."""

import json
import logging
import math
from functools import partial

import anyio
from fastapi import HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from sqlalchemy.exc import DataError

from mosp.api.forms import parse_form
from mosp.host import hooks
from mosp.security.json_shape import MAX_DEPTH, json_depth
from mosp.security.redaction import storable
from mosp.security.route_policy import policy_path
from mosp.services.errors import DomainError

logger = logging.getLogger(__name__)


async def domain_error_response(request: Request, error: DomainError):
    return JSONResponse(
        status_code=error.status_code,
        content={"detail": error.detail},
        headers=error.headers,
    )


async def validation_error_response(request: Request, error: RequestValidationError):
    """Name the invalid fields without echoing submitted values.

    Submitted values can contain credentials, and some (non-finite numbers or
    deeply nested documents) cannot be encoded in a JSON response at all.
    """
    detail = []
    for item in error.errors()[:50]:
        location = [
            part if isinstance(part, int) else str(part)[:128]
            for part in tuple(item.get("loc") or ())[:16]
        ]
        detail.append(
            {
                "type": str(item.get("type") or "")[:64],
                "loc": location,
                "msg": str(item.get("msg") or "")[:500],
            }
        )
    return JSONResponse(status_code=422, content={"detail": detail})


def _non_finite(_constant):
    raise ValueError("non-finite number")


def _finite_float(text):
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("non-finite number")
    return value


def decode_json_body(body: bytes, max_values: int | None = None):
    """Decode a request body as standard JSON that the application can store.

    Non-finite numbers and excessive nesting are rejected, as is a document
    holding more than ``max_values`` values: the route's model is checked on
    the event loop, at a cost for each value. NUL characters, which PostgreSQL
    text and JSON values cannot hold, become replacement characters.
    """
    try:
        value = json.loads(body, parse_constant=_non_finite, parse_float=_finite_float)
    except (ValueError, RecursionError):
        raise HTTPException(400, "Request body must be valid JSON") from None
    # The value count is measured first, so it also bounds the depth walk.
    if (
        max_values is not None
        and json_depth(value, max_values, max_values=max_values) is None
    ):
        raise HTTPException(413, "Request body holds too many values")
    if json_depth(value, MAX_DEPTH) is None:
        raise HTTPException(400, "Request body is nested too deeply")
    return storable(value) if b"\\u0000" in body else value


async def json_object(request: Request) -> dict:
    """The request body as a JSON object, for handlers that parse it themselves."""
    value = await request.json()
    if not isinstance(value, dict):
        raise HTTPException(400, "Request body must be a JSON object")
    return value


async def _strict_json(request: Request):
    if not hasattr(request, "_json"):
        body = await request.body()
        if len(body) > hooks.json_body_limit(policy_path(request)):
            raise HTTPException(413, "Request body too large")
        # Decoding runs in a worker thread, where the shape checks and NUL
        # replacement share the interpreter with the event loop. The size
        # limit bounds the C decoder, which holds the interpreter lock; the
        # value limit bounds the model check that follows on the event loop.
        request._json = await anyio.to_thread.run_sync(
            decode_json_body, body, hooks.json_value_limit(policy_path(request))
        )
    return request._json


class DomainRoute(APIRoute):
    """Every route's error contract and strict body parsing, with the
    application's per-route dependencies (``hooks.route_dependencies``) and,
    where it declares features (``hooks.features``), their check, so routers
    mounted on their own in adapter tests behave as in the app."""

    def __init__(self, *args, **kwargs):
        from fastapi import Depends

        dependencies = list(kwargs.pop("dependencies", None) or ())
        required_everywhere = list(hooks.route_dependencies())
        if hooks.features() is not None:
            from mosp.api.features import enforce_features

            required_everywhere.append(enforce_features)
        for required in required_everywhere:
            if not any(dep.dependency is required for dep in dependencies):
                dependencies.append(Depends(required))
        super().__init__(*args, dependencies=dependencies, **kwargs)

    def get_route_handler(self):
        handler = super().get_route_handler()

        async def handle(request):
            # Parsed only when a handler reads the body, after earlier checks,
            # and in a worker thread, whether the handler or FastAPI reads it.
            request.json = partial(_strict_json, request)
            request.form = partial(parse_form, request)
            try:
                return await handler(request)
            except DomainError as error:
                raise HTTPException(
                    error.status_code, error.detail, headers=error.headers
                ) from None
            except DataError as error:
                # PostgreSQL refused a value for its column type, such as an
                # out-of-range number. The transaction is rolled back; the log
                # names the database error class without the statement values.
                logger.warning(
                    "Database rejected a request value: %s",
                    type(getattr(error, "orig", error)).__name__,
                )
                raise HTTPException(400, "A request value cannot be stored") from None
            except OverflowError:
                # Date or number arithmetic on a request value left its range.
                logger.warning("Request value out of range in %s", self.path)
                raise HTTPException(400, "A request value is out of range") from None

        return handle
