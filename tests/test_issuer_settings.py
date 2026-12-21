"""Tests for the issuer settings and the consumer /meta issuer fields (T9)."""

import logging

import httpx
import pytest
from auth_sdk_m8.core.exceptions import ConfigurationError
from fastapi import APIRouter
from pydantic import ValidationError

from fastapi_m8 import (
    AppLifecycle,
    IssuerCompatibilityError,
    IssuerRequirement,
    _issuer_gate,
    create_app,
)
from fastapi_m8._app import _build_issuer_compat_validator
from fastapi_m8._issuer import raise_minimum
from fastapi_m8.config import MAX_ISSUER_CHECK_SECONDS
from tests.conftest import make_settings

JWKS = "http://auth:8000/api/.well-known/jwks.json"
REQ = IssuerRequirement(
    service="issuer-svc",
    minimum_supported=">=2.2.0,<3.0.0",
    recommended_minimum="2.4.0",
)

# ── settings ─────────────────────────────────────────────────────────────────


def test_issuer_settings_defaults() -> None:
    """Defaults are the recorded T1 values and the flag is off."""
    s = make_settings()
    assert s.ALLOW_UNSUPPORTED_ISSUER is False
    assert s.ISSUER_MIN_SUPPORTED_VERSION is None
    assert s.ISSUER_CHECK_DEADLINE_SECONDS == 30
    assert s.ISSUER_CHECK_ATTEMPT_TIMEOUT_SECONDS == 5
    assert MAX_ISSUER_CHECK_SECONDS == 120


@pytest.mark.parametrize("deadline", [1, 60, MAX_ISSUER_CHECK_SECONDS])
def test_deadline_accepts_values_up_to_the_cap(deadline: int) -> None:
    """Any deadline from 1 s to the cap is accepted."""
    s = make_settings(
        ISSUER_CHECK_DEADLINE_SECONDS=deadline, ISSUER_CHECK_ATTEMPT_TIMEOUT_SECONDS=1
    )
    assert s.ISSUER_CHECK_DEADLINE_SECONDS == deadline


@pytest.mark.parametrize(
    "field", ["ISSUER_CHECK_DEADLINE_SECONDS", "ISSUER_CHECK_ATTEMPT_TIMEOUT_SECONDS"]
)
@pytest.mark.parametrize("value", [0, -1, MAX_ISSUER_CHECK_SECONDS + 1, 3600])
def test_timing_knobs_are_capped(field: str, value: int) -> None:
    """A knob outside 1..120 s is refused, so the retry stays bounded (E4)."""
    with pytest.raises(ValidationError, match=field):
        make_settings(**{field: value})


def test_attempt_timeout_may_not_exceed_the_deadline() -> None:
    """One attempt cannot outlast the whole deadline."""
    with pytest.raises(ValidationError, match="ISSUER_CHECK_ATTEMPT_TIMEOUT_SECONDS"):
        make_settings(
            ISSUER_CHECK_DEADLINE_SECONDS=10, ISSUER_CHECK_ATTEMPT_TIMEOUT_SECONDS=11
        )


@pytest.mark.parametrize("value", ["not-a-version", "2.4.0 ; rm", ">=2.4.0"])
def test_min_supported_version_must_be_one_version(value: str) -> None:
    """ISSUER_MIN_SUPPORTED_VERSION is a single PEP 440 version."""
    with pytest.raises(ValidationError, match="ISSUER_MIN_SUPPORTED_VERSION"):
        make_settings(ISSUER_MIN_SUPPORTED_VERSION=value)


def test_min_supported_version_accepts_a_version() -> None:
    """A plain version is kept as given."""
    assert (
        make_settings(ISSUER_MIN_SUPPORTED_VERSION="2.4.0").ISSUER_MIN_SUPPORTED_VERSION
        == "2.4.0"
    )


# ── raise_minimum (C-07, E5) ─────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("declared", "minimum", "effective"),
    [
        (">=2.2.0,<3.0.0", "2.4.0", ">=2.4.0,<3.0.0"),
        (">=2.2.0,<3.0.0", "2.2.0", ">=2.2.0,<3.0.0"),
        (">2.2.0,<3.0.0", "2.5.1", ">=2.5.1,<3.0.0"),
        (">=2.2.0,!=2.3.0,<3.0.0", "2.4.0", ">=2.4.0,!=2.3.0,<3.0.0"),
        ("~=2.2", "2.4.0", ">=2.4.0,~=2.2"),
        (">=2.2.0,<3.0.0", "2.4.0rc1", ">=2.4.0rc1,<3.0.0"),
    ],
)
def test_raise_minimum_replaces_only_the_lower_bound(
    declared: str, minimum: str, effective: str
) -> None:
    """The override replaces >=/> and keeps every other specifier."""
    req = IssuerRequirement(service="issuer-svc", minimum_supported=declared)
    raised = raise_minimum(req, minimum)
    assert raised.minimum_supported == effective
    assert raised.service == "issuer-svc"


@pytest.mark.parametrize(
    ("minimum", "match"),
    [
        ("2.1.0", "lies outside the declared minimum_supported"),
        ("3.0.0", "lies outside the declared minimum_supported"),
        ("3.1.0", "lies outside the declared minimum_supported"),
        ("not-a-version", "is not a PEP 440 version"),
        ("2." + "0" * 200, "at most 128 characters"),
    ],
)
def test_raise_minimum_never_lowers_or_lifts_past_the_range(
    minimum: str, match: str
) -> None:
    """The environment may raise the floor, never lower it nor pass the upper bound (E5)."""
    with pytest.raises(ValueError, match=match):
        raise_minimum(REQ, minimum)


def test_raise_minimum_refuses_an_excluded_version() -> None:
    """A version the declaration excludes is outside the range."""
    req = IssuerRequirement(service="issuer-svc", minimum_supported=">=2.2.0,!=2.4.0")
    with pytest.raises(ValueError, match="lies outside"):
        raise_minimum(req, "2.4.0")


@pytest.mark.parametrize(
    ("minimum", "recommended"),
    [("2.3.0", "2.4.0"), ("2.4.0", "2.4.0"), ("2.6.0", "2.6.0")],
)
def test_raise_minimum_keeps_the_recommendation_inside_the_range(
    minimum: str, recommended: str
) -> None:
    """A recommendation below the new floor moves up to it."""
    assert raise_minimum(REQ, minimum).recommended_minimum == recommended


def test_raise_minimum_without_a_recommendation_keeps_none() -> None:
    """No recommendation stays no recommendation."""
    req = IssuerRequirement(service="issuer-svc", minimum_supported=">=2.2.0")
    assert raise_minimum(req, "2.4.0").recommended_minimum is None


# ── create_app wiring ────────────────────────────────────────────────────────


def _patch_issuer(monkeypatch: pytest.MonkeyPatch, version: str) -> None:
    body = {
        "service": "issuer-svc",
        "version": version,
        "api_version": "v1",
        "contract": {"name": "issuer-svc", "version": "1.0", "range": "^1.0.0"},
    }
    monkeypatch.setattr(
        _issuer_gate,
        "_default_client",
        lambda: httpx.AsyncClient(
            transport=httpx.MockTransport(lambda _r: httpx.Response(200, json=body))
        ),
    )


def _app(requirement: IssuerRequirement | None, **settings: object):  # type: ignore[no-untyped-def]
    return create_app(
        make_settings(JWKS_URI=JWKS, **settings),
        APIRouter(),
        lifecycle=AppLifecycle(issuer_requirement=requirement),
    )


def test_override_outside_the_declaration_refuses_create_app() -> None:
    """An override that would lower the floor stops the service at build time."""
    with pytest.raises(ConfigurationError, match="ISSUER_MIN_SUPPORTED_VERSION"):
        _app(REQ, ISSUER_MIN_SUPPORTED_VERSION="2.0.0")


def test_override_without_a_declaration_warns(caplog: pytest.LogCaptureFixture) -> None:
    """With nothing declared, the override has no effect, and says so."""
    with caplog.at_level(logging.WARNING):
        _app(None, ISSUER_MIN_SUPPORTED_VERSION="2.4.0")
    assert "ISSUER_MIN_SUPPORTED_VERSION is set but" in caplog.text


@pytest.mark.anyio
async def test_the_gate_judges_against_the_raised_floor(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """2.3.0 passes the declared floor but not the environment's 2.4.0."""
    _patch_issuer(monkeypatch, "2.3.0")
    app = _app(REQ, ISSUER_MIN_SUPPORTED_VERSION="2.4.0")
    with pytest.raises(IssuerCompatibilityError) as exc:
        async with app.router.lifespan_context(app):
            pass  # pragma: no cover - startup is refused
    assert exc.value.code == "issuer-version-unsupported"


@pytest.mark.anyio
async def test_allow_unsupported_issuer_setting_reaches_the_gate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """ALLOW_UNSUPPORTED_ISSUER=true starts against an unsupported version."""
    _patch_issuer(monkeypatch, "2.1.0")
    app = _app(REQ, ALLOW_UNSUPPORTED_ISSUER=True)
    async with app.router.lifespan_context(app):
        assert app.state.service_ready is True


@pytest.mark.anyio
async def test_timing_settings_reach_the_gate(monkeypatch: pytest.MonkeyPatch) -> None:
    """The deadline, attempt timeout and flag come from the settings."""
    seen = []

    async def capture(jwks_uri, requirement, policy, **_kw):  # type: ignore[no-untyped-def]
        seen.append((jwks_uri, requirement, policy))

    monkeypatch.setattr("fastapi_m8._app.check_issuer_compatibility", capture)
    settings = make_settings(
        JWKS_URI=JWKS,
        ISSUER_CHECK_DEADLINE_SECONDS=90,
        ISSUER_CHECK_ATTEMPT_TIMEOUT_SECONDS=7,
        ALLOW_UNSUPPORTED_ISSUER=True,
    )
    await _build_issuer_compat_validator(settings, REQ)()
    ((jwks, requirement, policy),) = seen
    assert (jwks, requirement) == (JWKS, REQ)
    assert policy.deadline_seconds == 90.0
    assert policy.attempt_timeout_seconds == 7.0
    assert policy.allow_unsupported is True
    assert policy.initial_backoff_seconds == 0.5


# ── consumer /meta (C-05, E22) ───────────────────────────────────────────────


async def _meta(app) -> dict:  # type: ignore[no-untyped-def]
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        response = await client.get("/api/meta")
    assert response.status_code == 200
    return response.json()


@pytest.mark.anyio
async def test_meta_without_a_declaration_carries_no_issuer_fields() -> None:
    """Undeclared or older consumers serve the same shape as before."""
    body = await _meta(_app(None))
    assert "issuer_minimum_supported" not in body["contract"]
    assert "issuer_recommended_minimum" not in body["contract"]


@pytest.mark.anyio
async def test_meta_publishes_the_declared_requirement() -> None:
    """A declared requirement is published on the consumer's /meta."""
    body = await _meta(_app(REQ))
    assert body["contract"]["issuer_minimum_supported"] == ">=2.2.0,<3.0.0"
    assert body["contract"]["issuer_recommended_minimum"] == "2.4.0"


@pytest.mark.anyio
async def test_meta_publishes_the_effective_requirement() -> None:
    """With an override, /meta shows the floor the gate actually enforces."""
    body = await _meta(_app(REQ, ISSUER_MIN_SUPPORTED_VERSION="2.5.0"))
    assert body["contract"]["issuer_minimum_supported"] == ">=2.5.0,<3.0.0"
    assert body["contract"]["issuer_recommended_minimum"] == "2.5.0"


@pytest.mark.anyio
async def test_meta_never_shows_the_override_flag() -> None:
    """ALLOW_UNSUPPORTED_ISSUER never appears on the public /meta (E22)."""
    body = await _meta(_app(REQ, ALLOW_UNSUPPORTED_ISSUER=True))
    assert "allow_unsupported" not in str(body).lower()
    assert body == await _meta(_app(REQ))


def test_build_service_meta_without_argument_is_unchanged() -> None:
    """Existing callers of build_service_meta() keep the old output."""
    meta = make_settings().build_service_meta()
    assert meta.contract.issuer_minimum_supported is None
    assert meta.contract.issuer_recommended_minimum is None
