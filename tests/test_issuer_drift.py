"""Tests for the issuer drift report (T21, C-10, E18, E21)."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import anyio
import httpx
import pytest
from asgi_lifespan import LifespanManager
from fastapi import APIRouter, FastAPI
from httpx import ASGITransport, AsyncClient

from fastapi_m8 import (
    AppLifecycle,
    HealthConfig,
    HealthStatus,
    IssuerRequirement,
    _issuer_drift,
    _issuer_gate,
    create_app,
)
from fastapi_m8._health import run_check
from fastapi_m8._issuer_drift import (
    ISSUER_DRIFT_CHECK_NAME,
    ISSUER_DRIFT_INTERVAL_SECONDS,
    ISSUER_REQUIREMENT_UNDECLARED,
    IssuerDriftReport,
)
from fastapi_m8._issuer_gate import IssuerCheckPolicy
from tests.conftest import make_secret, make_settings
from tests.test_issuer_gate import (
    JWKS,
    META,
    REQ,
    FakeClock,
    Handler,
    Recorder,
    ok,
    sequence,
    trickle,
)

pytestmark = pytest.mark.anyio

POLICY = IssuerCheckPolicy()
FLAG_POLICY = IssuerCheckPolicy(allow_unsupported=True)
HEALTH_CRED = make_secret("health")
DETAIL = {"X-Internal-Token": HEALTH_CRED}


def report(
    handler: Handler,
    *,
    requirement: IssuerRequirement | None = REQ,
    policy: IssuerCheckPolicy = POLICY,
) -> tuple[IssuerDriftReport, Recorder, FakeClock]:
    """Return a report over a mock transport and a fake clock."""
    clock = FakeClock()
    recorder = Recorder(handler, clock)
    drift = IssuerDriftReport(
        JWKS,
        requirement,
        policy,
        clock=clock,
        sleep=clock.sleep,
        client_factory=recorder,
    )
    return drift, recorder, clock


# ── the report on its own ────────────────────────────────────────────────────


async def test_report_before_any_verdict_is_degraded_and_undeclared() -> None:
    """With no verdict yet the report is unknown, never ok."""
    drift, _, _ = report(sequence(ok()))
    result = await drift()
    assert result.status is HealthStatus.DEGRADED
    assert result.meta == {
        "verdict": "unknown",
        "code": ISSUER_REQUIREMENT_UNDECLARED,
        "allow_unsupported_issuer": False,
    }


@pytest.mark.parametrize(
    ("response", "policy", "status", "verdict", "code"),
    [
        (ok(), POLICY, HealthStatus.OK, "compatible", None),
        (ok(version="2.3.0"), POLICY, HealthStatus.OK, "compatible", None),
        (
            httpx.Response(503),
            POLICY,
            HealthStatus.DEGRADED,
            "unknown",
            "issuer-unreachable",
        ),
        (
            ok(version=None),
            POLICY,
            HealthStatus.DEGRADED,
            "unknown",
            "issuer-meta-version-missing",
        ),
        (
            ok(version="2.1.0"),
            POLICY,
            HealthStatus.FAIL,
            "incompatible",
            "issuer-version-unsupported",
        ),
        (
            ok(version="2.1.0"),
            FLAG_POLICY,
            HealthStatus.DEGRADED,
            "incompatible",
            "issuer-version-unsupported",
        ),
        (
            ok(service="other-svc"),
            FLAG_POLICY,
            HealthStatus.FAIL,
            "incompatible",
            "issuer-identity-mismatch",
        ),
    ],
)
async def test_status_follows_the_verdict(
    response: httpx.Response,
    policy: IssuerCheckPolicy,
    status: HealthStatus,
    verdict: str,
    code: str | None,
) -> None:
    """ok / degraded / fail per verdict; the flag only softens a version miss."""
    drift, _, _ = report(sequence(response), policy=policy)
    await drift.refresh()
    result = await drift()
    assert result.status is status
    assert result.meta is not None
    assert result.meta["verdict"] == verdict
    assert result.meta["code"] == code
    assert result.meta["allow_unsupported_issuer"] is policy.allow_unsupported
    assert result.meta["expected"] == REQ.minimum_supported


async def test_below_recommended_is_ok_and_flagged() -> None:
    """A compatible issuer older than the recommendation stays ok, flagged."""
    drift, _, _ = report(sequence(ok(version="2.3.0")))
    await drift.refresh()
    result = await drift()
    assert result.status is HealthStatus.OK
    assert result.meta is not None
    assert result.meta["below_recommended"] is True
    # The SDK shows issuer strings repr-escaped (display_untrusted).
    assert result.meta["observed_version"] == "'2.3.0'"


async def test_the_check_is_named_and_does_no_io() -> None:
    """run_check names the result; a /health read never fetches."""
    drift, recorder, _ = report(sequence(ok()))
    for _ in range(5):
        result = await run_check(drift)
    assert result.name == ISSUER_DRIFT_CHECK_NAME
    assert drift.__name__ == ISSUER_DRIFT_CHECK_NAME
    assert recorder.requests == []


async def test_refresh_fetches_once_without_retry() -> None:
    """A re-check is one GET of the derived /meta URL, even when retryable."""
    drift, recorder, _ = report(sequence(httpx.Response(503)))
    await drift.refresh()
    assert [str(r.url) for r in recorder.requests] == [META]
    assert all(c.is_closed for c in recorder.clients)


async def test_a_trickled_recheck_is_cut_at_the_attempt_timeout() -> None:
    """A re-check against a body that never ends gives up in wall-clock time."""
    policy = IssuerCheckPolicy(attempt_timeout_seconds=0.2)
    drift, recorder, _ = report(trickle(), policy=policy)
    with anyio.fail_after(5):  # a regression fails here instead of hanging
        await drift.refresh()
    assert len(recorder.requests) == 1
    assert drift.verdict is not None
    assert drift.verdict.code == "issuer-unreachable"
    assert (await drift()).status is HealthStatus.DEGRADED


async def test_undeclared_report_never_fetches() -> None:
    """Without a requirement the report is disabled and shows undeclared (E18)."""
    drift, recorder, _ = report(sequence(ok()), requirement=None)
    drift.record(None)
    await drift.refresh()
    assert drift.enabled is False
    assert recorder.requests == []
    result = await drift()
    assert result.status is HealthStatus.DEGRADED
    assert result.meta is not None
    assert result.meta["code"] == ISSUER_REQUIREMENT_UNDECLARED
    assert result.meta["checked_seconds_ago"] == 0.0


async def test_checked_age_is_reported() -> None:
    """The detail says how old the verdict is."""
    drift, _, clock = report(sequence(ok()))
    await drift.refresh()
    clock.now += 42.25
    result = await drift()
    assert result.meta is not None
    assert result.meta["checked_seconds_ago"] == 42.2


async def test_refresh_never_raises(caplog: pytest.LogCaptureFixture) -> None:
    """An unexpected error keeps the last verdict and logs only its type."""
    drift, _, _ = report(sequence(ok()))
    await drift.refresh()

    def broken() -> httpx.AsyncClient:
        raise RuntimeError("secret-detail-not-logged")

    drift._client_factory = broken
    with caplog.at_level(logging.WARNING, logger="fastapi_m8._issuer_drift"):
        await drift.refresh()
    assert drift.verdict is not None and drift.verdict.compatible
    assert "issuer-drift check failed: RuntimeError" in caplog.text
    assert "secret-detail-not-logged" not in caplog.text


async def test_a_change_of_verdict_is_logged(caplog: pytest.LogCaptureFixture) -> None:
    """Drift to incompatible warns; recovery informs; no change is silent."""
    drift, _, _ = report(sequence(ok(), ok(version="2.1.0"), ok(version="2.1.0"), ok()))
    with caplog.at_level(logging.INFO, logger="fastapi_m8._issuer_drift"):
        await drift.refresh()
        assert caplog.records == []
        await drift.refresh()
        await drift.refresh()
        await drift.refresh()
    messages = [(r.levelno, r.getMessage()) for r in caplog.records]
    assert len(messages) == 2
    assert messages[0][0] == logging.WARNING
    assert "issuer-drift verdict=issuer-version-unsupported" in messages[0][1]
    assert "keeps running" in messages[0][1]
    assert messages[1][0] == logging.INFO
    assert "issuer-drift verdict=compatible" in messages[1][1]


class _Stop(Exception):
    """Ends the timer loop in a test."""


async def test_the_timer_sleeps_one_interval_before_each_recheck() -> None:
    """run(): sleep the interval, re-check, repeat."""
    drift, recorder, clock = report(sequence(ok()))
    calls = 0

    async def sleep(seconds: float) -> None:
        nonlocal calls
        calls += 1
        if calls > 3:
            raise _Stop
        await clock.sleep(seconds)

    drift._sleep = sleep
    with pytest.raises(_Stop):
        await drift.run()
    assert clock.sleeps == [ISSUER_DRIFT_INTERVAL_SECONDS] * 3
    assert len(recorder.requests) == 3


def test_the_interval_must_be_positive() -> None:
    """A zero or negative interval is a programming error."""
    with pytest.raises(ValueError, match="interval must be > 0"):
        IssuerDriftReport(JWKS, REQ, POLICY, interval_seconds=0)


async def test_an_untrusted_version_is_shown_escaped() -> None:
    """The issuer's version reaches the detail capped and escaped."""
    drift, _, _ = report(sequence(ok(version="2.5.0\r\nX-Evil: 1" + "9" * 200)))
    await drift.refresh()
    result = await drift()
    dumped = result.model_dump_json()
    assert "\r\n" not in dumped
    assert "X-Evil: 1" + "9" * 70 not in dumped


# ── create_app wiring ────────────────────────────────────────────────────────


def _patch_client(
    monkeypatch: pytest.MonkeyPatch, handler: Handler
) -> list[httpx.Request]:
    """Make the default client answer through *handler*; record each request."""
    seen: list[httpx.Request] = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return handler(request)

    monkeypatch.setattr(
        _issuer_gate,
        "_default_client",
        lambda: httpx.AsyncClient(transport=httpx.MockTransport(handle)),
    )
    return seen


def _app(requirement: IssuerRequirement | None = REQ, **settings: object) -> FastAPI:
    base: dict[str, object] = {
        "JWKS_URI": JWKS,
        "HEALTH_DETAIL_CREDENTIAL": HEALTH_CRED,
    }
    return create_app(
        make_settings(**{**base, **settings}),
        APIRouter(),
        health=HealthConfig(cache_ttl=0),
        lifecycle=AppLifecycle(issuer_requirement=requirement),
    )


@asynccontextmanager
async def _client(app: FastAPI) -> AsyncIterator[AsyncClient]:
    async with LifespanManager(app) as manager:
        async with AsyncClient(
            transport=ASGITransport(app=manager.app), base_url="http://test"
        ) as client:
            yield client


def _issuer_entry(body: dict) -> dict:
    return next(c for c in body["checks"] if c["name"] == ISSUER_DRIFT_CHECK_NAME)


async def test_health_bursts_do_not_refetch(monkeypatch: pytest.MonkeyPatch) -> None:
    """N rapid credentialed /health calls ⇒ no re-fetch inside the interval (E21)."""
    seen = _patch_client(monkeypatch, sequence(ok()))
    async with _client(_app()) as client:
        for _ in range(25):
            resp = await client.get("/api/health/", headers=DETAIL)
            assert resp.status_code == 200
        entry = _issuer_entry(resp.json())
    assert len(seen) == 1  # the startup gate only
    assert entry["status"] == "ok"
    assert entry["meta"]["verdict"] == "compatible"


async def test_a_downgraded_issuer_fails_within_one_interval(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An issuer swapped below the floor after startup shows FAIL; service runs."""
    monkeypatch.setattr(_issuer_drift, "ISSUER_DRIFT_INTERVAL_SECONDS", 0.05)
    seen = _patch_client(monkeypatch, sequence(ok(), ok(version="2.1.0")))
    async with _client(_app()) as client:
        first = await client.get("/api/health/", headers=DETAIL)
        assert _issuer_entry(first.json())["status"] == "ok"
        with anyio.fail_after(5):
            while len(seen) < 2:
                await anyio.sleep(0.01)
        resp = await client.get("/api/health/", headers=DETAIL)
        assert resp.status_code == 503
        entry = _issuer_entry(resp.json())
        assert entry["status"] == "fail"
        assert entry["meta"]["code"] == "issuer-version-unsupported"
        ping = await client.get("/api/ping")
        assert ping.status_code == 200


async def test_the_timer_stops_with_the_app(monkeypatch: pytest.MonkeyPatch) -> None:
    """Shutdown cancels the re-check timer."""
    monkeypatch.setattr(_issuer_drift, "ISSUER_DRIFT_INTERVAL_SECONDS", 0.02)
    seen = _patch_client(monkeypatch, sequence(ok()))
    async with _client(_app()):
        with anyio.fail_after(5):
            while len(seen) < 2:
                await anyio.sleep(0.01)
    stopped_at = len(seen)
    await anyio.sleep(0.1)
    assert len(seen) == stopped_at


async def test_ungated_health_is_unchanged(monkeypatch: pytest.MonkeyPatch) -> None:
    """The uncredentialed /health body is byte-identical with or without drift."""
    _patch_client(monkeypatch, sequence(ok(version="2.1.0")))
    without = create_app(make_settings(), APIRouter())
    async with _client(without) as client:
        before = (await client.get("/api/health/")).content
    flagged = _app(ALLOW_UNSUPPORTED_ISSUER=True)
    async with _client(flagged) as client:
        after = (await client.get("/api/health/")).content
    assert before == after == b'{"status":"ok"}'


async def test_the_flag_state_shows_in_the_detail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """ALLOW_UNSUPPORTED_ISSUER is visible in credentialed health (R11)."""
    _patch_client(monkeypatch, sequence(ok(version="2.1.0")))
    async with _client(_app(ALLOW_UNSUPPORTED_ISSUER=True)) as client:
        resp = await client.get("/api/health/", headers=DETAIL)
    assert resp.status_code == 200
    entry = _issuer_entry(resp.json())
    assert entry["status"] == "degraded"
    assert entry["meta"]["allow_unsupported_issuer"] is True
    assert entry["meta"]["code"] == "issuer-version-unsupported"


async def test_undeclared_consumer_reports_unknown_and_never_fetches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """JWKS_URI set, nothing declared: the detail says so (E18); no timer."""
    monkeypatch.setattr(_issuer_drift, "ISSUER_DRIFT_INTERVAL_SECONDS", 0.01)
    seen = _patch_client(monkeypatch, sequence(ok()))
    async with _client(_app(None)) as client:
        await anyio.sleep(0.05)
        resp = await client.get("/api/health/", headers=DETAIL)
    assert seen == []
    entry = _issuer_entry(resp.json())
    assert entry["status"] == "degraded"
    assert entry["meta"]["code"] == ISSUER_REQUIREMENT_UNDECLARED


async def test_no_jwks_uri_registers_no_report() -> None:
    """Without JWKS_URI the gate is skipped and no issuer check is listed."""
    app = create_app(
        make_settings(HEALTH_DETAIL_CREDENTIAL=HEALTH_CRED),
        APIRouter(),
        lifecycle=AppLifecycle(issuer_requirement=REQ),
    )
    async with _client(app) as client:
        resp = await client.get("/api/health/", headers=DETAIL)
    names = [c["name"] for c in resp.json()["checks"]]
    assert ISSUER_DRIFT_CHECK_NAME not in names
