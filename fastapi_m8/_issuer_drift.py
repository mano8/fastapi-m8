"""
The issuer drift report (``C-10``): the startup verdict, kept current.

The startup gate checks the token issuer once. An issuer downgraded or
replaced after a consumer boots would otherwise go unnoticed, so when the
gate runs ``create_app()`` registers an :class:`IssuerDriftReport` as a
health check and starts its timer:

* the timer re-reads the issuer's ``/meta`` once per interval (300 s), on its
  own schedule: ``/health`` traffic never triggers a fetch (``E21``);
* the check only reads the last verdict, so it is cheap and never blocks;
* the report never raises and never stops a running consumer: it is shown
  only in the ``/health`` detail, which is credentialed unless
  ``HealthConfig(detail_public=True)`` publishes every check's detail.

Status mapping: ``compatible`` is ``ok``; ``unknown`` (unreachable, invalid,
unversioned, or no declared requirement) is ``degraded``; ``incompatible`` is
``fail``, except a version outside the range admitted by
``ALLOW_UNSUPPORTED_ISSUER``, which is ``degraded``.
"""

from __future__ import annotations

import logging
import time
from typing import Any

import anyio
from auth_sdk_m8.issuer.compatibility import (
    ISSUER_VERSION_UNSUPPORTED,
    IssuerCompatibility,
)
from auth_sdk_m8.issuer.meta_client import derive_issuer_meta_url

from fastapi_m8 import _issuer_gate
from fastapi_m8._health import HealthCheckResult, HealthStatus
from fastapi_m8._issuer import IssuerRequirement
from fastapi_m8._issuer_gate import ClientFactory, Clock, IssuerCheckPolicy, Sleep

logger = logging.getLogger(__name__)

#: Seconds between two drift re-checks of the issuer's ``/meta`` (``T1``).
ISSUER_DRIFT_INTERVAL_SECONDS = 300.0
#: Health-check name under which the report appears in ``/health`` detail.
ISSUER_DRIFT_CHECK_NAME = "issuer_compatibility"
#: Verdict code shown when ``JWKS_URI`` is set but nothing is declared (E18).
ISSUER_REQUIREMENT_UNDECLARED = "issuer-requirement-undeclared"


class IssuerDriftReport:
    """
    A health check reporting the issuer verdict, re-checked on its own timer.

    Parameters
    ----------
    jwks_uri
        The service's ``JWKS_URI``; the issuer ``/meta`` URL derives from it.
    requirement
        The effective requirement, or ``None`` when the service declares
        none (the report then shows ``unknown`` and never fetches).
    policy
        The gate's policy: its attempt timeout bounds each re-check and its
        ``allow_unsupported`` flag is reported.
    interval_seconds
        Seconds between two re-checks.

    """

    def __init__(
        self,
        jwks_uri: str,
        requirement: IssuerRequirement | None,
        policy: IssuerCheckPolicy,
        *,
        interval_seconds: float = ISSUER_DRIFT_INTERVAL_SECONDS,
        clock: Clock = time.monotonic,
        sleep: Sleep = anyio.sleep,
        client_factory: ClientFactory | None = None,
    ) -> None:
        if interval_seconds <= 0:
            raise ValueError("the issuer drift interval must be > 0")
        self.__name__ = ISSUER_DRIFT_CHECK_NAME
        self.jwks_uri = jwks_uri
        self.requirement = requirement
        self.policy = policy
        self.interval_seconds = interval_seconds
        self._clock = clock
        self._sleep = sleep
        self._client_factory = client_factory
        self._verdict: IssuerCompatibility | None = None
        self._checked_at: float | None = None

    @property
    def verdict(self) -> IssuerCompatibility | None:
        """The last verdict, or ``None`` before the first one."""
        return self._verdict

    @property
    def enabled(self) -> bool:
        """Whether the timer re-checks anything (a requirement is declared)."""
        return self.requirement is not None

    def record(self, verdict: IssuerCompatibility | None) -> None:
        """Store *verdict* as the current one (the startup verdict first)."""
        previous = self._verdict
        self._verdict = verdict
        self._checked_at = self._clock()
        if verdict is None or previous is None or verdict.code == previous.code:
            return
        if verdict.compatible:
            logger.info("issuer-drift verdict=compatible %s", verdict.reason)
        else:
            logger.warning(
                "issuer-drift verdict=%s %s (report-only: the service keeps running)",
                verdict.code,
                verdict.reason,
            )

    async def refresh(self) -> None:
        """
        Re-read the issuer's ``/meta`` once and record the verdict.

        One attempt, bounded in wall-clock time by the policy's attempt
        timeout, no retry. Never raises: an unexpected error is logged and the
        last verdict is kept.
        """
        if self.requirement is None:
            return
        try:
            url = derive_issuer_meta_url(self.jwks_uri)
            factory = self._client_factory or _issuer_gate._default_client
            async with factory() as client:
                result = await _issuer_gate._fetch_once(
                    url, client, self.policy.attempt_timeout_seconds
                )
            self.record(_issuer_gate._judge(result, self.requirement))
        except Exception as exc:  # report-only: never let a re-check escape
            logger.warning("issuer-drift check failed: %s", type(exc).__name__)

    async def run(self) -> None:
        """Re-check once per interval until cancelled (the lifespan's timer)."""
        while True:
            await self._sleep(self.interval_seconds)
            await self.refresh()

    def _status(self) -> HealthStatus:
        verdict = self._verdict
        if verdict is None or verdict.status == "unknown":
            return HealthStatus.DEGRADED
        if verdict.compatible:
            return HealthStatus.OK
        if verdict.code == ISSUER_VERSION_UNSUPPORTED and self.policy.allow_unsupported:
            return HealthStatus.DEGRADED
        return HealthStatus.FAIL

    def _meta(self) -> dict[str, Any]:
        verdict = self._verdict
        meta: dict[str, Any] = {
            "verdict": verdict.status if verdict else "unknown",
            "code": verdict.code if verdict else ISSUER_REQUIREMENT_UNDECLARED,
            "allow_unsupported_issuer": self.policy.allow_unsupported,
        }
        if verdict is not None:
            meta["observed_version"] = verdict.observed_version
            meta["expected"] = verdict.expected
            meta["below_recommended"] = verdict.below_recommended
        if self._checked_at is not None:
            meta["checked_seconds_ago"] = round(self._clock() - self._checked_at, 1)
        return meta

    async def __call__(self) -> HealthCheckResult:
        """Return the last verdict as a health result; no I/O."""
        return HealthCheckResult(
            name=ISSUER_DRIFT_CHECK_NAME, status=self._status(), meta=self._meta()
        )


__all__ = [
    "ISSUER_DRIFT_CHECK_NAME",
    "ISSUER_DRIFT_INTERVAL_SECONDS",
    "ISSUER_REQUIREMENT_UNDECLARED",
    "IssuerDriftReport",
]
