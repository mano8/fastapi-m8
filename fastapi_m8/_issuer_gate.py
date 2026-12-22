"""
The issuer compatibility gate run at startup.

When the service validates tokens against a JWKS issuer (``JWKS_URI`` set)
and declares an :class:`~fastapi_m8.IssuerRequirement`, the gate reads the
issuer's ``/meta`` before the service takes traffic and refuses to start
unless the issuer is the declared service at a supported version. The
``/meta`` URL comes from ``JWKS_URI`` alone.

The fetch, the parsing and the verdict are ``auth-sdk-m8``'s; this module owns
the retry deadline, the client, the logging and the fail-closed decision.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

import anyio
import httpx
from auth_sdk_m8.core.exceptions import ConfigurationError
from auth_sdk_m8.issuer.compatibility import (
    ISSUER_META_INVALID,
    ISSUER_UNREACHABLE,
    ISSUER_VERSION_UNSUPPORTED,
    IssuerCompatibility,
    IssuerFetchError,
    evaluate_issuer_compatibility,
)
from auth_sdk_m8.issuer.meta_client import (
    IssuerMetaResult,
    derive_issuer_meta_url,
    fetch_issuer_meta,
)

from fastapi_m8._issuer import IssuerRequirement

logger = logging.getLogger(__name__)

Clock = Callable[[], float]
Sleep = Callable[[float], Awaitable[None]]
ClientFactory = Callable[[], httpx.AsyncClient]


@dataclass(frozen=True, slots=True)
class IssuerCheckPolicy:
    """
    How long the gate waits for the issuer, and whether it may be overridden.

    Attributes
    ----------
    deadline_seconds
        Wall-clock budget for every attempt and back-off together.
    attempt_timeout_seconds
        Timeout of one ``/meta`` request; never more than what is left of the
        deadline.
    initial_backoff_seconds
        Pause after the first retryable failure.
    backoff_multiplier
        Factor applied to the pause after each further retryable failure.
    allow_unsupported
        ``ALLOW_UNSUPPORTED_ISSUER``: start with a warning when the issuer's
        version is outside the declared range. No other failure is affected.

    """

    deadline_seconds: float = 30.0
    attempt_timeout_seconds: float = 5.0
    initial_backoff_seconds: float = 0.5
    backoff_multiplier: float = 2.0
    allow_unsupported: bool = False

    def __post_init__(self) -> None:
        if self.deadline_seconds <= 0 or self.attempt_timeout_seconds <= 0:
            raise ValueError(
                "the issuer check deadline and attempt timeout must be > 0"
            )
        if self.initial_backoff_seconds < 0 or self.backoff_multiplier < 1:
            raise ValueError(
                "the issuer check back-off must be >= 0 with a multiplier >= 1"
            )


class IssuerCompatibilityError(ConfigurationError):
    """
    The issuer failed the startup gate.

    Attributes
    ----------
    code
        The verdict code, such as ``issuer-version-unsupported``.
    verdict
        The full verdict.

    """

    def __init__(self, verdict: IssuerCompatibility) -> None:
        self.code = verdict.code
        self.verdict = verdict
        super().__init__(
            f"{verdict.code}: {verdict.reason}. The service does not start "
            "against this token issuer."
        )


def _default_client() -> httpx.AsyncClient:
    """Return a client owned by the gate: no redirects, process proxy env."""
    return httpx.AsyncClient(follow_redirects=False, trust_env=True)


async def _fetch_once(
    url: str, client: httpx.AsyncClient, timeout: float
) -> IssuerMetaResult:
    """
    GET ``/meta`` once, within *timeout* seconds of wall-clock time.

    ``fetch_issuer_meta`` hands *timeout* to httpx, which applies it to each
    network operation, so a body trickled a byte at a time never trips it.
    The whole attempt is bounded here; running out is ``issuer-unreachable``
    (retryable). A body nested deeply enough to exhaust the JSON decoder's
    recursion is ``issuer-meta-invalid``, like any other body that is not a
    document.
    """
    try:
        with anyio.fail_after(timeout):
            return await fetch_issuer_meta(url, client=client, timeout=timeout)
    except TimeoutError:
        return IssuerFetchError(
            code=ISSUER_UNREACHABLE,
            retryable=True,
            reason=f"issuer /meta attempt exceeded {timeout:g} s",
        )
    except RecursionError:
        return IssuerFetchError(
            code=ISSUER_META_INVALID,
            retryable=False,
            reason="issuer /meta body is nested too deeply",
        )


async def _fetch_until_deadline(
    url: str,
    policy: IssuerCheckPolicy,
    client: httpx.AsyncClient,
    clock: Clock,
    sleep: Sleep,
) -> IssuerMetaResult:
    """
    GET ``/meta`` until it answers non-retryably or the deadline passes.

    The deadline is checked before each attempt and each pause, and neither
    runs past it. The first attempt always runs. When time runs out, the last
    retryable failure is returned.
    """
    start = clock()
    backoff = policy.initial_backoff_seconds
    attempt = 0
    while True:
        attempt += 1
        remaining = policy.deadline_seconds - (clock() - start)
        timeout = min(policy.attempt_timeout_seconds, max(remaining, 0.0))
        result = await _fetch_once(url, client, timeout)
        outcome = result.code if isinstance(result, IssuerFetchError) else "answered"
        logger.info("issuer-check attempt=%d url=%s outcome=%s", attempt, url, outcome)
        if not (isinstance(result, IssuerFetchError) and result.retryable):
            return result
        remaining = policy.deadline_seconds - (clock() - start)
        if remaining <= 0:
            return result
        await sleep(min(backoff, remaining))
        backoff *= policy.backoff_multiplier
        if clock() - start >= policy.deadline_seconds:
            return result


def _judge(
    result: IssuerMetaResult, requirement: IssuerRequirement
) -> IssuerCompatibility:
    """Turn one fetch result into a verdict against the declared requirement."""
    if isinstance(result, IssuerFetchError):
        meta, error = None, result
    else:
        meta, error = result, None
    return evaluate_issuer_compatibility(
        meta,
        expected_service=requirement.service,
        minimum_supported=requirement.minimum_supported,
        recommended_minimum=requirement.recommended_minimum,
        error=error,
    )


def _enforce(verdict: IssuerCompatibility, policy: IssuerCheckPolicy) -> None:
    """Log the verdict, then return to start or raise to refuse."""
    if verdict.compatible:
        if verdict.below_recommended:
            logger.warning("issuer-check verdict=below-recommended %s", verdict.reason)
        else:
            logger.info("issuer-check verdict=compatible %s", verdict.reason)
        return
    if verdict.code == ISSUER_VERSION_UNSUPPORTED and policy.allow_unsupported:
        logger.warning(
            "issuer-check verdict=%s overridden by ALLOW_UNSUPPORTED_ISSUER: %s. "
            "Starting against an unsupported issuer; remove the flag once the "
            "issuer is upgraded.",
            verdict.code,
            verdict.reason,
        )
        return
    logger.error("issuer-check verdict=%s %s", verdict.code, verdict.reason)
    raise IssuerCompatibilityError(verdict)


async def check_issuer_compatibility(
    jwks_uri: str | None,
    requirement: IssuerRequirement | None,
    policy: IssuerCheckPolicy,
    *,
    clock: Clock = time.monotonic,
    sleep: Sleep = anyio.sleep,
    client_factory: ClientFactory | None = None,
) -> IssuerCompatibility | None:
    """
    Run the gate once.

    Returns ``None`` when the gate is skipped (no ``JWKS_URI``, or no declared
    requirement), else the verdict the service starts with.

    Raises
    ------
    ConfigurationError
        ``JWKS_URI`` does not end with ``/.well-known/jwks.json`` or is
        otherwise unusable to locate ``/meta``.
    IssuerCompatibilityError
        The verdict refuses the issuer and no override applies.

    """
    if not jwks_uri:
        logger.warning(
            "issuer-check-skipped: JWKS_URI is unset, so there is no token "
            "issuer to check"
        )
        return None
    if requirement is None:
        logger.warning(
            "issuer-requirement-undeclared: JWKS_URI is set but the service "
            "declares no IssuerRequirement (AppLifecycle.issuer_requirement); "
            "the issuer's version is not checked"
        )
        return None
    try:
        url = derive_issuer_meta_url(jwks_uri)
    except ValueError as exc:
        raise ConfigurationError(
            f"JWKS_URI cannot locate the issuer /meta: {exc}"
        ) from exc
    async with (client_factory or _default_client)() as client:
        result = await _fetch_until_deadline(url, policy, client, clock, sleep)
    verdict = _judge(result, requirement)
    _enforce(verdict, policy)
    return verdict


__all__ = [
    "IssuerCheckPolicy",
    "IssuerCompatibilityError",
    "check_issuer_compatibility",
]
