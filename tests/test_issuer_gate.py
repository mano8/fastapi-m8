"""Tests for the issuer startup gate (T8): one test per branch of the contract."""

import logging
import time
from collections.abc import AsyncIterator, Callable

import anyio
import httpx
import pytest
from auth_sdk_m8.core.exceptions import ConfigurationError
from fastapi import APIRouter

from fastapi_m8 import (
    AppLifecycle,
    IssuerCompatibilityError,
    IssuerRequirement,
    _issuer_gate,
    create_app,
)
from fastapi_m8._issuer_gate import (
    IssuerCheckPolicy,
    _default_client,
    check_issuer_compatibility,
)
from tests.conftest import make_settings

pytestmark = pytest.mark.anyio

JWKS = "http://auth:8000/api/.well-known/jwks.json"
META = "http://auth:8000/api/meta"
REQ = IssuerRequirement(
    service="issuer-svc",
    minimum_supported=">=2.2.0,<3.0.0",
    recommended_minimum="2.4.0",
)
POLICY = IssuerCheckPolicy(
    deadline_seconds=30.0,
    attempt_timeout_seconds=5.0,
    initial_backoff_seconds=0.5,
    backoff_multiplier=2.0,
)
Handler = Callable[[httpx.Request], httpx.Response]


def meta_body(
    version: str | None = "2.5.0",
    service: str = "issuer-svc",
    contract_name: str = "issuer-svc",
) -> dict:
    """Return an issuer /meta document."""
    body: dict = {
        "service": service,
        "api_version": "v1",
        "contract": {"name": contract_name, "version": "1.0", "range": "^1.0.0"},
    }
    if version is not None:
        body["version"] = version
    return body


def ok(**kwargs: object) -> httpx.Response:
    """Return a 200 /meta answer."""
    return httpx.Response(200, json=meta_body(**kwargs))  # type: ignore[arg-type]


class FakeClock:
    """A monotonic clock that only moves when told, plus a matching sleep."""

    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


class Recorder:
    """A client factory over a mock transport that records each request."""

    def __init__(self, handler: Handler, clock: FakeClock, cost: float = 0.0) -> None:
        self.handler = handler
        self.clock = clock
        self.cost = cost
        self.requests: list[httpx.Request] = []
        self.clients: list[httpx.AsyncClient] = []

    def _handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        self.clock.now += self.cost
        return self.handler(request)

    def __call__(self) -> httpx.AsyncClient:
        client = httpx.AsyncClient(
            transport=httpx.MockTransport(self._handle),
            headers={"Authorization": "Bearer must-not-leak"},
        )
        self.clients.append(client)
        return client


def sequence(*responses: httpx.Response | Exception) -> Handler:
    """Answer each request with the next response, repeating the last one."""
    items = list(responses)

    def handler(request: httpx.Request) -> httpx.Response:
        item = items.pop(0) if len(items) > 1 else items[0]
        if isinstance(item, Exception):
            raise item
        return item

    return handler


async def run(
    handler: Handler,
    *,
    requirement: IssuerRequirement | None = REQ,
    policy: IssuerCheckPolicy = POLICY,
    jwks: str | None = JWKS,
    cost: float = 0.0,
) -> tuple[object, Recorder, FakeClock]:
    """Run the gate with a fake clock; return (verdict or exception, recorder, clock)."""
    clock = FakeClock()
    recorder = Recorder(handler, clock, cost)
    try:
        outcome: object = await check_issuer_compatibility(
            jwks,
            requirement,
            policy,
            clock=clock,
            sleep=clock.sleep,
            client_factory=recorder,
        )
    except ConfigurationError as exc:
        outcome = exc
    return outcome, recorder, clock


# ── skip and undeclared (E20, E18) ───────────────────────────────────────────


async def test_unset_jwks_uri_skips_with_a_warning(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """No JWKS issuer: the gate is skipped, loudly, and nothing is fetched (E20)."""
    with caplog.at_level(logging.WARNING):
        outcome, recorder, _ = await run(sequence(ok()), jwks=None)
    assert outcome is None
    assert recorder.clients == []
    assert "issuer-check-skipped" in caplog.text


async def test_undeclared_requirement_warns_and_starts(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """JWKS_URI set without a declaration warns on every boot and fetches nothing (E18)."""
    with caplog.at_level(logging.WARNING):
        outcome, recorder, _ = await run(sequence(ok()), requirement=None)
    assert outcome is None
    assert recorder.clients == []
    assert "issuer-requirement-undeclared" in caplog.text


@pytest.mark.parametrize(
    "jwks",
    [
        "http://auth:8000/api/jwks.json",
        "http://auth:8000/api/.well-known/jwks.json?x=1",
        "ftp://auth/api/.well-known/jwks.json",
    ],
)
async def test_jwks_uri_that_cannot_locate_meta_refuses_boot(jwks: str) -> None:
    """The /meta URL comes from JWKS_URI only; a non-conforming URI refuses boot (E15)."""
    outcome, recorder, _ = await run(sequence(ok()), jwks=jwks)
    assert isinstance(outcome, ConfigurationError)
    assert not isinstance(outcome, IssuerCompatibilityError)
    assert "JWKS_URI cannot locate the issuer /meta" in str(outcome)
    assert recorder.clients == []


# ── compatible ───────────────────────────────────────────────────────────────


async def test_compatible_issuer_starts(caplog: pytest.LogCaptureFixture) -> None:
    """A matching identity at a supported version starts the service."""
    with caplog.at_level(logging.INFO, logger="fastapi_m8._issuer_gate"):
        verdict, recorder, _ = await run(sequence(ok(version="2.5.0")))
    assert verdict.compatible  # type: ignore[attr-defined]
    assert not verdict.below_recommended  # type: ignore[attr-defined]
    assert [str(r.url) for r in recorder.requests] == [META]
    assert "issuer-check attempt=1" in caplog.text
    assert "verdict=compatible" in caplog.text


async def test_below_recommended_starts_with_a_warning(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Supported but older than the recommendation: start, and say so."""
    with caplog.at_level(logging.WARNING):
        verdict, _, _ = await run(sequence(ok(version="2.3.0")))
    assert verdict.compatible  # type: ignore[attr-defined]
    assert verdict.below_recommended  # type: ignore[attr-defined]
    assert "verdict=below-recommended" in caplog.text


async def test_the_request_carries_no_credentials_and_the_client_is_closed() -> None:
    """The gate's request drops the client's Authorization and closes its client (E16)."""
    _, recorder, _ = await run(sequence(ok()))
    (request,) = recorder.requests
    assert "authorization" not in request.headers
    assert request.headers["cache-control"] == "no-cache"
    assert all(client.is_closed for client in recorder.clients)


async def test_default_client_follows_no_redirect_and_uses_the_proxy_env() -> None:
    """The gate owns its client: no redirects, process proxy environment."""
    client = _default_client()
    try:
        assert client.follow_redirects is False
        assert client.trust_env is True
    finally:
        await client.aclose()


# ── retry and deadline (C-08, E4) ────────────────────────────────────────────


@pytest.mark.parametrize(
    "first",
    [
        httpx.Response(502),
        httpx.Response(503),
        httpx.Response(504),
        httpx.ConnectError("refused"),
        httpx.ReadTimeout("slow"),
    ],
    ids=["502", "503", "504", "connect-error", "timeout"],
)
async def test_retryable_failure_is_retried_until_the_issuer_answers(
    first: httpx.Response | Exception,
) -> None:
    """A not-yet-answering issuer is retried after a back-off."""
    verdict, recorder, clock = await run(sequence(first, first, ok()))
    assert verdict.compatible  # type: ignore[attr-defined]
    assert len(recorder.requests) == 3
    assert clock.sleeps == [0.5, 1.0]


async def test_deadline_reached_fails_closed_as_unreachable(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The retry stops at the wall-clock deadline and the boot is refused (E4)."""
    with caplog.at_level(logging.INFO, logger="fastapi_m8._issuer_gate"):
        outcome, recorder, clock = await run(sequence(httpx.Response(503)), cost=1.0)
    assert isinstance(outcome, IssuerCompatibilityError)
    assert outcome.code == "issuer-unreachable"
    assert clock.now <= POLICY.deadline_seconds
    assert clock.now == pytest.approx(POLICY.deadline_seconds)
    assert sum(clock.sleeps) + len(recorder.requests) * 1.0 == pytest.approx(clock.now)
    assert caplog.text.count("issuer-check attempt=") == len(recorder.requests)
    assert "verdict=issuer-unreachable" in caplog.text


async def test_no_attempt_or_pause_runs_past_the_deadline() -> None:
    """Each attempt's timeout and each pause fit in what is left of the deadline."""
    timeouts: list[float] = []
    clock = FakeClock()

    def handler(request: httpx.Request) -> httpx.Response:
        timeouts.append(request.extensions["timeout"]["read"])
        clock.now += 4.0
        return httpx.Response(502)

    policy = IssuerCheckPolicy(
        deadline_seconds=10.0, attempt_timeout_seconds=5.0, initial_backoff_seconds=3.0
    )
    with pytest.raises(IssuerCompatibilityError):
        await check_issuer_compatibility(
            JWKS,
            REQ,
            policy,
            clock=clock,
            sleep=clock.sleep,
            client_factory=lambda: httpx.AsyncClient(
                transport=httpx.MockTransport(handler)
            ),
        )
    # t=0: attempt (timeout 5) → t=4; pause 3 → t=7; attempt (timeout 3) → t=11 ≥ 10.
    assert timeouts == [5.0, 3.0]
    assert clock.sleeps == [3.0]


async def test_a_pause_that_reaches_the_deadline_ends_the_retry() -> None:
    """When a pause uses up the deadline, no further attempt starts."""
    policy = IssuerCheckPolicy(
        deadline_seconds=2.0, attempt_timeout_seconds=1.0, initial_backoff_seconds=5.0
    )
    outcome, recorder, clock = await run(
        sequence(httpx.Response(502)), policy=policy, cost=0.5
    )
    assert isinstance(outcome, IssuerCompatibilityError)
    assert len(recorder.requests) == 1
    assert clock.sleeps == [1.5]


# ── non-retryable refusals (E2, E14, E24) ────────────────────────────────────


@pytest.mark.parametrize(
    ("response", "code"),
    [
        (httpx.Response(404), "issuer-meta-invalid"),
        (httpx.Response(500), "issuer-meta-invalid"),
        (
            httpx.Response(302, headers={"Location": "http://evil/meta"}),
            "issuer-meta-invalid",
        ),
        (httpx.Response(200, content=b"not json"), "issuer-meta-invalid"),
        (httpx.Response(200, json=["a", "list"]), "issuer-meta-invalid"),
        (httpx.Response(200, json={"version": "2.5.0"}), "issuer-meta-invalid"),
        (ok(version=None), "issuer-meta-version-missing"),
        (ok(version="not-a-version"), "issuer-meta-version-missing"),
        (
            ok(service="media-service-m8", contract_name="media-service-m8"),
            "issuer-identity-mismatch",
        ),
        (ok(contract_name="other"), "issuer-identity-mismatch"),
        (ok(version="2.1.0"), "issuer-version-unsupported"),
        (ok(version="3.0.0"), "issuer-version-unsupported"),
    ],
)
async def test_each_refusal_fails_closed_without_retry(
    response: httpx.Response, code: str
) -> None:
    """Every non-compatible exit is distinct and refuses the boot by default (E2)."""
    outcome, recorder, clock = await run(sequence(response))
    assert isinstance(outcome, IssuerCompatibilityError)
    assert isinstance(outcome, ConfigurationError)
    assert outcome.code == code
    assert outcome.verdict.code == code
    assert code in str(outcome)
    assert len(recorder.requests) == 1
    assert clock.sleeps == []


async def test_identity_is_judged_before_the_version() -> None:
    """A sibling service at a passing version is still refused (E14)."""
    outcome, _, _ = await run(
        sequence(
            ok(
                version="2.5.0",
                service="media-service-m8",
                contract_name="media-service-m8",
            )
        )
    )
    assert isinstance(outcome, IssuerCompatibilityError)
    assert outcome.code == "issuer-identity-mismatch"


# ── the ALLOW_UNSUPPORTED_ISSUER override (C-06, E3) ─────────────────────────

ALLOW = IssuerCheckPolicy(allow_unsupported=True)


async def test_override_admits_an_unsupported_version_loudly(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The flag downgrades issuer-version-unsupported to a warning and starts."""
    with caplog.at_level(logging.WARNING):
        verdict, _, _ = await run(sequence(ok(version="2.1.0")), policy=ALLOW)
    assert verdict.code == "issuer-version-unsupported"  # type: ignore[attr-defined]
    assert "overridden by ALLOW_UNSUPPORTED_ISSUER" in caplog.text


@pytest.mark.parametrize(
    ("response", "code"),
    [
        (httpx.Response(503), "issuer-unreachable"),
        (httpx.Response(404), "issuer-meta-invalid"),
        (ok(version=None), "issuer-meta-version-missing"),
        (ok(service="other", contract_name="other"), "issuer-identity-mismatch"),
    ],
)
async def test_override_never_admits_any_other_failure(
    response: httpx.Response, code: str
) -> None:
    """Unreachable, malformed, unversioned and wrong-identity issuers still fail (E3)."""
    policy = IssuerCheckPolicy(deadline_seconds=1.0, allow_unsupported=True)
    outcome, _, _ = await run(sequence(response), policy=policy, cost=0.6)
    assert isinstance(outcome, IssuerCompatibilityError)
    assert outcome.code == code


# ── untrusted strings (E17) ──────────────────────────────────────────────────


async def test_issuer_strings_are_capped_and_escaped(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A hostile 10 kB, newline-bearing version never reaches a log line raw."""
    hostile = "9.9.9\nFORGED log line " + "x" * 10_000
    with caplog.at_level(logging.INFO):
        outcome, _, _ = await run(sequence(ok(version=hostile)))
    assert isinstance(outcome, IssuerCompatibilityError)
    assert "\nFORGED" not in caplog.text
    assert "\nFORGED" not in str(outcome)
    assert "x" * 1000 not in caplog.text
    assert "x" * 1000 not in str(outcome)


# ── policy ───────────────────────────────────────────────────────────────────


def test_default_policy_matches_the_recorded_values() -> None:
    """Deadline 30 s, 5 s per attempt, back-off from 0.5 s doubling, no override."""
    assert IssuerCheckPolicy() == IssuerCheckPolicy(30.0, 5.0, 0.5, 2.0, False)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"deadline_seconds": 0},
        {"attempt_timeout_seconds": -1},
        {"initial_backoff_seconds": -0.1},
        {"backoff_multiplier": 0.5},
    ],
)
def test_policy_refuses_values_that_break_the_deadline(kwargs: dict) -> None:
    """A non-positive deadline or timeout, or a shrinking back-off, is refused."""
    with pytest.raises(ValueError, match="issuer check"):
        IssuerCheckPolicy(**kwargs)


# ── create_app wiring ────────────────────────────────────────────────────────


def _patch_client(
    monkeypatch: pytest.MonkeyPatch, handler: Handler
) -> list[httpx.Request]:
    """Make the gate's default client answer through *handler*."""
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


def _app(order: list[str], requirement: IssuerRequirement | None, **settings: object):  # type: ignore[no-untyped-def]
    async def caller_validator() -> None:
        order.append("caller")

    return create_app(
        make_settings(JWKS_URI=JWKS, **settings),
        APIRouter(),
        lifecycle=AppLifecycle(
            issuer_requirement=requirement, startup_validators=[caller_validator]
        ),
    )


async def test_create_app_runs_the_gate_before_caller_validators(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The gate runs in the framework slot: after config health, before callers."""
    order: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        order.append("gate")
        return ok()

    seen = _patch_client(monkeypatch, handler)
    app = _app(order, REQ)
    async with app.router.lifespan_context(app):
        assert app.state.service_ready is True
    assert order == ["gate", "caller"]
    assert [str(r.url) for r in seen] == [META]


async def test_create_app_refuses_to_start_against_an_unsupported_issuer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A refused issuer aborts the lifespan before any caller validator runs."""
    order: list[str] = []
    _patch_client(monkeypatch, sequence(ok(version="2.1.0")))
    app = _app(order, REQ)
    with pytest.raises(IssuerCompatibilityError) as exc:
        async with app.router.lifespan_context(app):
            pass  # pragma: no cover - startup is refused
    assert exc.value.code == "issuer-version-unsupported"
    assert order == []


async def test_local_environment_does_not_skip_the_gate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Only an unset JWKS_URI skips the gate, never ENVIRONMENT=local (E20)."""
    order: list[str] = []
    _patch_client(monkeypatch, sequence(httpx.Response(404)))
    app = _app(order, REQ, ENVIRONMENT="local")
    with pytest.raises(IssuerCompatibilityError):
        async with app.router.lifespan_context(app):
            pass  # pragma: no cover - startup is refused


async def test_create_app_without_a_declaration_starts_and_fetches_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An undeclared consumer keeps starting as before (warning only)."""
    order: list[str] = []
    seen = _patch_client(monkeypatch, sequence(ok()))
    app = _app(order, None)
    async with app.router.lifespan_context(app):
        pass
    assert order == ["caller"]
    assert seen == []


# ── hostile bodies: the attempt bound holds in wall-clock time ────────────────


class TrickleStream(httpx.AsyncByteStream):
    """A body that sends one byte, then waits, forever."""

    def __init__(self, pause: float) -> None:
        self.pause = pause

    async def __aiter__(self) -> AsyncIterator[bytes]:
        while True:
            yield b" "
            await anyio.sleep(self.pause)


def trickle(pause: float = 0.05) -> Handler:
    """Answer 200 with a body that never ends (no httpx timeout fires on it)."""
    return lambda request: httpx.Response(200, stream=TrickleStream(pause))


async def test_a_trickled_body_is_cut_at_the_attempt_timeout() -> None:
    """A body that never ends is unreachable after the attempt timeout, retried."""
    policy = IssuerCheckPolicy(
        deadline_seconds=0.6, attempt_timeout_seconds=0.2, initial_backoff_seconds=0.1
    )
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return trickle()(request)

    start = time.monotonic()
    with anyio.fail_after(5):  # a regression fails here instead of hanging
        with pytest.raises(IssuerCompatibilityError) as exc:
            await check_issuer_compatibility(
                JWKS,
                REQ,
                policy,
                client_factory=lambda: httpx.AsyncClient(
                    transport=httpx.MockTransport(handler)
                ),
            )
    assert exc.value.code == "issuer-unreachable"
    assert "attempt exceeded 0.2 s" in exc.value.verdict.reason
    assert len(requests) >= 2
    assert time.monotonic() - start < 2.0


async def test_a_deeply_nested_body_is_invalid_not_a_crash() -> None:
    """JSON nested 60000 deep under the byte cap is issuer-meta-invalid.

    Python 3.12 and 3.13 decode it into a ``RecursionError``; 3.14 reports a
    decode error. Either way the gate refuses with a verdict, once.
    """
    outcome, recorder, _ = await run(
        sequence(httpx.Response(200, content=b"[" * 60000))
    )
    assert isinstance(outcome, IssuerCompatibilityError)
    assert outcome.code == "issuer-meta-invalid"
    assert len(recorder.requests) == 1


async def test_a_recursion_error_is_issuer_meta_invalid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A RecursionError while reading /meta is a verdict, never a crash."""

    async def nested(*args: object, **kwargs: object) -> object:
        raise RecursionError

    monkeypatch.setattr(_issuer_gate, "fetch_issuer_meta", nested)
    outcome, _, _ = await run(sequence(ok()))
    assert isinstance(outcome, IssuerCompatibilityError)
    assert outcome.code == "issuer-meta-invalid"
    assert "nested too deeply" in outcome.verdict.reason
