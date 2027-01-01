"""
ConsumerServiceSettings — base settings for any fastapi-m8 consumer service.

Combines ``ObservabilitySettingsMixin``, ``ConsumerAuthMixin``, and
``CommonSettings`` in the same MRO order as the original template.

Example::

    from pathlib import Path
    from pydantic_settings import SettingsConfigDict
    from fastapi_m8 import ConsumerServiceSettings, find_dotenv

    class Settings(ConsumerServiceSettings):
        ENV_FILE_DIR = Path(__file__).resolve().parent
        model_config = SettingsConfigDict(
            env_file=find_dotenv(ENV_FILE_DIR),
            env_file_encoding="utf-8",
        )

A service classifies its own fields with the validation-class markers, which
this module re-exports from ``auth-sdk-m8``::

    from typing import Annotated

    from pydantic import SecretStr
    from fastapi_m8.config import ConsumerServiceSettings, number, secret_transport

    class Settings(ConsumerServiceSettings):
        WEBHOOK_SECRET: Annotated[SecretStr, secret_transport()]
        BATCH_SIZE: Annotated[int, number(1, 500)] = 50

The markers live here and not in ``fastapi_m8``: names as general as ``path``,
``text`` or ``url`` would be ambiguous at the package root.
"""

import math
from typing import Annotated, Any, ClassVar

from auth_sdk_m8.core.config import CommonSettings
from auth_sdk_m8.core.consumer import ConsumerAuthMixin
from auth_sdk_m8.core.exceptions import UnsupportedApiKeySchemaVersionError
from auth_sdk_m8.core.setting_classes import (
    SECRET_CLASSES,
    SETTING_CLASSES,
    SettingClass,
    enum,
    fields_of_class,
    flag,
    host,
    identifier,
    number,
    path,
    secret_material,
    secret_password,
    secret_transport,
    setting_class_of,
    structured_list,
    structured_text,
    text,
    url,
)
from auth_sdk_m8.observability.settings import ObservabilitySettingsMixin
from auth_sdk_m8.schemas.api_key import (
    API_KEY_INTROSPECTION_SCHEMA_VERSION as _SDK_API_KEY_SCHEMA_VERSION,
)
from auth_sdk_m8.schemas.api_key import (
    validate_api_key_introspection_schema_version,
)
from auth_sdk_m8.schemas.meta import ServiceContract, ServiceMeta
from auth_sdk_m8.schemas.shared import ValidationConstants
from auth_sdk_m8.security.consumer_auth import ConsumerScope
from packaging.version import InvalidVersion, Version
from pydantic import Field, HttpUrl, SecretStr, field_validator, model_validator

from fastapi_m8._api_key import derive_api_key_introspection_url
from fastapi_m8._issuer import IssuerRequirement

__all__ = [
    "CLIENT_ID_PATTERN",
    "MAX_ISSUER_CHECK_SECONDS",
    "SERVICE_TOKEN_SCOPE_VALUES",
    "TABLES_PREFIX_PATTERN",
    "ConsumerServiceSettings",
    "seconds",
    # Validation-class markers, re-exported from auth-sdk-m8
    "SettingClass",
    "enum",
    "flag",
    "host",
    "identifier",
    "number",
    "path",
    "secret_material",
    "secret_password",
    "secret_transport",
    "structured_list",
    "structured_text",
    "text",
    "url",
    # Classification lookup, re-exported from auth-sdk-m8
    "SECRET_CLASSES",
    "SETTING_CLASSES",
    "fields_of_class",
    "setting_class_of",
]

#: Upper bound on the issuer-check deadline knob (seconds).
MAX_ISSUER_CHECK_SECONDS = 120

#: ``TABLES_PREFIX``: a lower-case SQL-safe prefix, 1 to 16 characters (SV-D2).
TABLES_PREFIX_PATTERN = r"[a-z][a-z0-9_]{0,15}"
#: ``INTERNAL_CLIENT_ID``: a registry client id (SV-D2, SV-D4).
CLIENT_ID_PATTERN = r"[a-z][a-z0-9-]{1,62}"
#: The scopes a consumer may request for a service token: a closed set.
SERVICE_TOKEN_SCOPE_VALUES = frozenset(str(scope) for scope in ConsumerScope)


def seconds(gt: float, le: float) -> SettingClass:
    """
    ``number`` for a float duration: finite, above *gt*, at most *le*.

    The SDK's :func:`~auth_sdk_m8.core.setting_classes.number` bounds
    integers; the consumer's timeouts are fractional seconds.
    """

    def _check(value: Any) -> None:
        if not (math.isfinite(value) and gt < value <= le):
            raise ValueError(f"must be above {gt} and at most {le} seconds")

    return SettingClass("number", "seconds", check=_check)


def _is_service_token_scope(value: str) -> bool:
    return value in SERVICE_TOKEN_SCOPE_VALUES


class ConsumerServiceSettings(
    ObservabilitySettingsMixin, ConsumerAuthMixin, CommonSettings
):
    """
    Base settings for a consumer FastAPI microservice.

    Inherits ``METRICS_ENABLED`` and ``METRICS_GROUPS`` from
    ``ObservabilitySettingsMixin``, ``INTROSPECTION_URL`` and
    ``PRIVATE_API_SECRET`` from ``ConsumerAuthMixin``, and all common
    fields (``SECRET_KEY``, ``TOKEN_MODE``, ``ALLOWED_ORIGINS``,
    ``SQLALCHEMY_DATABASE_URI``, ``API_PREFIX``, …) from ``CommonSettings``.

    **Secret files (`_FILE` mounts).** the ``settings_customise_sources``
    classmethod is inherited from ``CommonSettings``, so every secret field —
    including consumer-declared
    ones like ``METRICS_SCRAPE_CREDENTIAL`` — can be sourced from a mounted file by
    setting ``<FIELD>_FILE`` (e.g. ``DB_PASSWORD_FILE``, ``PRIVATE_API_SECRET_FILE``,
    ``METRICS_SCRAPE_CREDENTIAL_FILE``) to a path under ``/run/secrets/*``. The file
    mount outranks plaintext ``.env``/env values but not explicit constructor
    kwargs, and a missing file fails closed at construction. This lets the
    production overlay keep plaintext secrets out of env files with no consumer
    code change (security remediation 6.1).

    **Validation classes (SV-D2).** Every own field declares exactly one
    validation class next to its definition, as the SDK's classes do; the
    settings audit (``fastapi_m8.testing.assert_settings_audit``) runs over this
    class in the test suite. Every secret-class value is distinct from every
    other one (SV-D4), checked by ``CommonSettings`` at construction.
    """

    # The secret lists equal the classification (SV-F2): the SDK's own,
    # plus this class's three transport credentials.
    secret_fields: ClassVar[list[str]] = [
        *CommonSettings.secret_fields,
        "PRIVATE_API_SECRET",
        "HEALTH_DETAIL_CREDENTIAL",
        "METRICS_SCRAPE_CREDENTIAL",
    ]
    secret_keys: ClassVar[list[str]] = [
        *CommonSettings.secret_keys,
        "PRIVATE_API_SECRET",
        "HEALTH_DETAIL_CREDENTIAL",
        "METRICS_SCRAPE_CREDENTIAL",
    ]

    AUTH_PREFIX: Annotated[
        str, identifier(ValidationConstants.URL_PATH_STR_REGEX.pattern, "URL path")
    ] = "/auth"
    TABLES_PREFIX: Annotated[str, identifier(TABLES_PREFIX_PATTERN, "table prefix")] = (
        "app"
    )
    # ``ALLOWED_HOSTS`` (host allowlist for TrustedHostMiddleware) is owned by
    # ``CommonSettings`` (auth-sdk-m8) — the single source of truth. Unset/empty
    # (default ``None``) outside production = middleware not registered and a
    # startup warning; in production or under STRICT_PRODUCTION_MODE an empty
    # value refuses startup (``create_app`` and ``check_config_health``, R10).
    # Set your public hostname(s), e.g. "api.example.com".

    # Response security-header knobs (SECURITY_HEADERS_ENABLED, HSTS_ENABLED,
    # HSTS_MAX_AGE, HSTS_INCLUDE_SUBDOMAINS, CONTENT_SECURITY_POLICY_ENABLED,
    # CONTENT_SECURITY_POLICY, REFERRER_POLICY, PERMISSIONS_POLICY) are inherited
    # from CommonSettings; the hardening layer is wired by
    # auth_sdk_m8.security.headers.add_security_headers_middleware. HSTS/CSP are
    # express opt-in (HSTS_ENABLED / CONTENT_SECURITY_POLICY_ENABLED) and never
    # emitted on a local stack — see auth-sdk-m8 1.2.1.

    # Auth event stream (fa-auth SSE bridge) — client-side timeouts for the
    # optional AuthEventStreamClient built by build_event_stream_client.
    # EVENT_SIGNING_KEY (HMAC verification) is inherited from CommonSettings;
    # INTROSPECTION_URL / PRIVATE_API_SECRET come from ConsumerAuthMixin.
    EVENT_STREAM_CONNECT_TIMEOUT: Annotated[float, seconds(0, 300)] = 5.0
    EVENT_STREAM_READ_TIMEOUT: Annotated[float, seconds(0, 3600)] = 60.0
    # Short-TTL positive validation cache for JTI revocation checks.
    # 0 (default) = disabled; cache per-request HTTP calls to fa-auth are made.
    # Set to e.g. 30 to cache active=True results for 30 s; stream events evict
    # by JTI/user, an unresumable gap flushes all (requires event stream client).
    # At most one hour: a longer positive cache would defeat revocation.
    REVOCATION_CACHE_TTL_SECONDS: Annotated[int, number(0, 3600)] = 0

    # ── Per-consumer internal-auth (9.1, consumer side) ──────────────────────
    # Identity this consumer presents on private calls to fa-auth. Unset
    # (default) keeps the legacy single-secret mode: PRIVATE_API_SECRET is sent
    # as X-Internal-Token. This mode is DEVELOPMENT-ONLY and unsafe for a
    # hardened deployment — fa-auth-m8 has retired the issuer's legacy
    # single-shared-secret fallback (its PRIVATE_API_CONSUMERS registry is now
    # required in production/strict, item 11.2a), so a production/strict consumer
    # left in legacy mode is guaranteed to fail against a hardened issuer. That is
    # why ``_validate_consumer_private_auth`` (item 11.2b) makes legacy mode fatal
    # once INTROSPECTION_URL is configured under production/strict. Set this to
    # the service's registered consumer id to switch to the per-consumer model —
    # PRIVATE_API_SECRET then carries *this consumer's* bootstrap secret, and the
    # issuer gates each private route by the credential's granted scope
    # (deny-by-default).
    INTERNAL_CLIENT_ID: Annotated[
        str | None, identifier(CLIENT_ID_PATTERN, "client id", optional=True)
    ] = Field(
        None,
        description=(
            "This consumer's X-Internal-Client id for per-consumer private auth. "
            "Unset = legacy single shared PRIVATE_API_SECRET mode "
            "(development-only; rejected under production/strict)."
        ),
    )
    # When INTERNAL_CLIENT_ID is set, opt into exchanging the bootstrap
    # credential for a short-TTL scoped service token (OAuth client-credentials
    # style) at {issuer}/private/v1/service-token, presented as
    # ``Authorization: Bearer``. Rotation comes for free from the short TTL.
    # False (default) sends the bootstrap X-Internal-Client/X-Internal-Token
    # pair directly on every private call.
    SERVICE_TOKEN_EXCHANGE_ENABLED: Annotated[bool, flag()] = Field(
        False,
        description=(
            "Exchange the bootstrap credential for short-TTL Bearer service "
            "tokens (requires INTERNAL_CLIENT_ID)."
        ),
    )
    # Scopes requested when exchanging for a service token; the issuer narrows to
    # the subset the bootstrap credential was granted. Empty/unset defaults to
    # ["introspection"] — the only private call fastapi-m8 makes today. A
    # closed set: each entry is a ConsumerScope value. Set as a JSON list.
    SERVICE_TOKEN_SCOPES: Annotated[
        list[str] | None,
        structured_list(
            _is_service_token_scope,
            "a ConsumerScope value",
            max_items=len(SERVICE_TOKEN_SCOPE_VALUES),
        ),
    ] = Field(None, description="Scopes to request when minting a service token.")
    # Refresh a cached service token this many seconds before its exp so a call
    # never races expiry.
    SERVICE_TOKEN_REFRESH_LEEWAY_SECONDS: Annotated[int, number(0, 3600)] = Field(
        30, description="Seconds before exp to refresh a service token."
    )

    # ── Remote API-key principal resolution (§3.12) ──────────────────────────
    # Configuration for resolving a user API key to its owner's current
    # authority through the issuer's private introspection endpoint.
    #
    # Deliberately a dedicated, self-contained group: it never consults
    # ACCESS_REVOCATION_FAILURE_MODE. That knob carries a fail_open option, and
    # no equivalent may exist here — an API-key principal that cannot be
    # confirmed with the issuer is always a denial, never a downgrade to bare
    # key validity. When this group is enabled and anything it needs is missing,
    # startup fails rather than serving traffic on a half-configured guard.
    API_KEY_INTROSPECTION_ENABLED: Annotated[bool, flag()] = Field(
        False,
        description=(
            "Enable the remote API-key principal dependencies. Requires "
            "INTERNAL_CLIENT_ID, PRIVATE_API_SECRET, and an introspection URL."
        ),
    )
    # Explicit endpoint; when unset it is derived from INTROSPECTION_URL
    # (…/private/v1/jti-status → …/private/v1/api-keys/introspect).
    API_KEY_INTROSPECTION_URL: Annotated[HttpUrl | None, url(optional=True)] = Field(
        None,
        description=(
            "Issuer POST /private/v1/api-keys/introspect URL. Unset = derived "
            "from INTROSPECTION_URL."
        ),
    )
    API_KEY_INTROSPECTION_CONNECT_TIMEOUT: Annotated[float, seconds(0, 30)] = 2.0
    API_KEY_INTROSPECTION_READ_TIMEOUT: Annotated[float, seconds(0, 30)] = 3.0
    # Bounds how long a request waits for concurrency capacity before it is shed
    # with a 503 instead of queueing onto an already-saturated issuer.
    API_KEY_INTROSPECTION_POOL_TIMEOUT: Annotated[float, seconds(0, 30)] = 2.0
    API_KEY_INTROSPECTION_MAX_CONCURRENCY: Annotated[int, number(1, 1000)] = 20
    API_KEY_INTROSPECTION_MAX_RESPONSE_BYTES: Annotated[int, number(256, 1_048_576)] = (
        8192
    )
    # The contract version this consumer speaks. An unknown version fails at
    # startup rather than at the first authorization decision.
    API_KEY_INTROSPECTION_SCHEMA_VERSION: Annotated[str, text(32, "version")] = Field(
        _SDK_API_KEY_SCHEMA_VERSION,
        description="API-key introspection contract version to speak.",
    )
    API_KEY_INTROSPECTION_CIRCUIT_FAILURE_THRESHOLD: Annotated[int, number(1, 1000)] = 5
    API_KEY_INTROSPECTION_CIRCUIT_RESET_SECONDS: Annotated[float, seconds(0, 3600)] = (
        30.0
    )

    # ── Health-detail gating (item 9.3) ──────────────────────────────────────
    # Dedicated credential for the deep-/health detail body gate.  Unset
    # (default) = detail body never shown (fail-closed); callers only see the
    # shallow {"status": "ok/fail"} response.  Set to a long-lived static secret
    # and present it as X-Internal-Token to receive the full per-check breakdown.
    # A transport credential (secret.transport). It must not equal any other
    # secret of the service — reuse is a fatal misconfiguration (SV-D4),
    # refused at construction and again on every boot. Separately rotatable
    # from the private-API bootstrap credential.
    HEALTH_DETAIL_CREDENTIAL: Annotated[
        SecretStr | None, secret_transport(optional=True)
    ] = Field(
        None,
        description=(
            "Optional credential for the /health detail body gate. "
            "When unset, /health returns only the shallow status (fail-closed). "
            "When set, X-Internal-Token must match to receive full detail. "
            "Must not equal any other secret of the service."
        ),
    )

    # Metrics scrape credential for the ``/metrics`` endpoint (auth-sdk-m8 guard 1.4).
    # Unset (default) = network-isolation only; ``/metrics`` answers without auth.
    # Set to a long-lived static secret and configure Prometheus
    # ``scrape_configs.authorization.credentials`` to match — guards are
    # constant-time via ``auth_sdk_m8.security.guards.make_scrape_credential_guard``.
    # A transport credential, distinct from every other secret (SV-D4).
    METRICS_SCRAPE_CREDENTIAL: Annotated[
        SecretStr | None, secret_transport(optional=True)
    ] = Field(
        None,
        description=(
            "Optional static bearer credential for the /metrics scrape endpoint. "
            "When set, requests must present Authorization: Bearer <value>. "
            "When unset, /metrics relies on network isolation only."
        ),
    )

    # Service/contract metadata served at ``{API_PREFIX}/meta`` (see
    # auth_sdk_m8.controllers.meta). These are **required** so every consumer
    # fails closed at boot if it doesn't declare its identity — clients read
    # /meta pre-auth to assert compatibility. ``/ping`` carries no values.
    SERVICE_VERSION: Annotated[str, text(64, "version")] = Field(
        ..., description="Service package version, e.g. '1.0.0'."
    )
    API_VERSION: Annotated[str, text(32, "version")] = Field(
        "v1", description="Public API version, e.g. 'v1'."
    )
    CONTRACT_NAME: Annotated[str | None, text(128, "name", optional=True)] = Field(
        None, description="Contract name; defaults to PROJECT_NAME when unset."
    )
    CONTRACT_VERSION: Annotated[str, text(64, "version")] = Field(
        ..., description="Contract version, e.g. '1.0'."
    )
    CONTRACT_RANGE: Annotated[str, text(128, "version range")] = Field(
        ..., description="Compatible contract semver range, e.g. '>=1.0.0 <2.0.0'."
    )

    # ── Issuer compatibility gate (startup) ──────────────────────────────────
    # Read by create_app() when the service declares an IssuerRequirement in
    # AppLifecycle and JWKS_URI is set. See README, "The startup gate".
    #
    # EMERGENCY-ONLY break-glass: start with a WARNING when the issuer's
    # version is outside the declared range, so a consumer can run while its
    # issuer is upgraded. It never admits an unreachable, malformed,
    # unversioned or wrong-identity issuer, and it is never shown on /meta.
    # Never set it in a tracked env or compose file. Planned for removal in
    # fastapi-m8 5.0.0.
    ALLOW_UNSUPPORTED_ISSUER: Annotated[bool, flag()] = False
    # Raises the lower bound of the declared minimum_supported to this version
    # (an upgrade floor set from the environment). It must lie inside the
    # declared range: the environment can raise the floor, never lower it nor
    # pass the declared upper bound. No effect without a declared requirement.
    ISSUER_MIN_SUPPORTED_VERSION: Annotated[
        str | None, text(128, "version", optional=True)
    ] = None
    # Wall-clock budget for reading the issuer's /meta at startup, retries and
    # back-off included, capped at MAX_ISSUER_CHECK_SECONDS; and the timeout
    # of one attempt, at most the deadline.
    ISSUER_CHECK_DEADLINE_SECONDS: Annotated[
        int, number(1, MAX_ISSUER_CHECK_SECONDS)
    ] = 30
    ISSUER_CHECK_ATTEMPT_TIMEOUT_SECONDS: Annotated[
        int, number(1, MAX_ISSUER_CHECK_SECONDS)
    ] = 5

    @field_validator("ISSUER_MIN_SUPPORTED_VERSION")
    @classmethod
    def _validate_issuer_min_supported_version(cls, value: str | None) -> str | None:
        """Accept only a PEP 440 version; the range check needs the declaration."""
        if value is None:
            return None
        try:
            Version(value)
        except InvalidVersion as exc:
            raise ValueError(
                "ISSUER_MIN_SUPPORTED_VERSION must be one PEP 440 version, e.g. 2.4.0"
            ) from exc
        return value

    @model_validator(mode="after")
    def _validate_issuer_check_timing(self) -> "ConsumerServiceSettings":
        """One attempt may not outlast the whole deadline."""
        if (
            self.ISSUER_CHECK_ATTEMPT_TIMEOUT_SECONDS
            > self.ISSUER_CHECK_DEADLINE_SECONDS
        ):
            raise ValueError(
                "CONFIG: ISSUER_CHECK_ATTEMPT_TIMEOUT_SECONDS must not exceed "
                "ISSUER_CHECK_DEADLINE_SECONDS."
            )
        return self

    def build_service_meta(
        self, issuer_requirement: IssuerRequirement | None = None
    ) -> ServiceMeta:
        """
        Build the public ``ServiceMeta`` served at ``{API_PREFIX}/meta``.

        Fails closed: the required version/contract settings must be present and
        non-empty (``ServiceMeta`` enforces ``min_length=1``) or this raises
        before the app serves traffic.

        With *issuer_requirement* (the effective one, after
        ``ISSUER_MIN_SUPPORTED_VERSION``), the contract also carries
        ``issuer_minimum_supported`` and ``issuer_recommended_minimum``. The
        ``ALLOW_UNSUPPORTED_ISSUER`` state is never published.
        """
        req = issuer_requirement
        return ServiceMeta(
            service=self.PROJECT_NAME,
            version=self.SERVICE_VERSION,
            api_version=self.API_VERSION,
            contract=ServiceContract(
                name=self.CONTRACT_NAME or self.PROJECT_NAME,
                version=self.CONTRACT_VERSION,
                range=self.CONTRACT_RANGE,
                issuer_minimum_supported=req.minimum_supported if req else None,
                issuer_recommended_minimum=req.recommended_minimum if req else None,
            ),
        )

    def effective_api_key_introspection_url(self) -> str:
        """
        Return the API-key introspection endpoint this consumer will call.

        Prefers the explicit ``API_KEY_INTROSPECTION_URL`` and otherwise derives
        it from ``INTROSPECTION_URL``. Only valid once
        ``_validate_api_key_introspection`` has confirmed one of the two is set,
        so it is called after construction, never during it.
        """
        if self.API_KEY_INTROSPECTION_URL is not None:
            return str(self.API_KEY_INTROSPECTION_URL)
        return derive_api_key_introspection_url(str(self.INTROSPECTION_URL))

    @model_validator(mode="after")
    def _validate_api_key_introspection(self) -> "ConsumerServiceSettings":
        """
        Fail closed at construction on an incomplete API-key config (§3.12).

        The remote API-key dependencies have no degraded mode: every dimension
        of the decision — the endpoint, this consumer's credential, the registry
        identity that fixes the evaluated audience, and the contract version — is
        mandatory once they are enabled. Missing any of them is a deployment
        fault, so it stops the service at boot rather than surfacing later as a
        stream of 503s. No message echoes a secret.
        """
        if not self.API_KEY_INTROSPECTION_ENABLED:
            return self
        if self.API_KEY_INTROSPECTION_URL is None and self.INTROSPECTION_URL is None:
            raise ValueError(
                "CONFIG: API_KEY_INTROSPECTION_ENABLED=true requires "
                "API_KEY_INTROSPECTION_URL, or INTROSPECTION_URL to derive it "
                "from — the remote API-key principal has no local fallback."
            )
        if not self.INTERNAL_CLIENT_ID:
            raise ValueError(
                "CONFIG: API_KEY_INTROSPECTION_ENABLED=true requires "
                "INTERNAL_CLIENT_ID — the issuer derives the evaluated audience "
                "from this consumer's registry identity, and the consumer "
                "verifies the echoed audience_id against it."
            )
        if self.PRIVATE_API_SECRET is None:
            raise ValueError(
                "CONFIG: API_KEY_INTROSPECTION_ENABLED=true requires "
                "PRIVATE_API_SECRET — introspection is a private issuer route "
                "and needs this consumer's internal credential."
            )
        try:
            validate_api_key_introspection_schema_version(
                self.API_KEY_INTROSPECTION_SCHEMA_VERSION
            )
        except UnsupportedApiKeySchemaVersionError as ex:
            raise ValueError(
                "CONFIG: API_KEY_INTROSPECTION_SCHEMA_VERSION is not a version "
                "this auth-sdk-m8 release implements — a consumer must never "
                "guess at a contract it cannot interpret."
            ) from ex
        return self

    @model_validator(mode="after")
    def _validate_consumer_private_auth(self) -> "ConsumerServiceSettings":
        """
        Enforce a coherent per-consumer private-auth configuration (item 11.2b).

        Three rules, checked at settings construction so a misconfigured consumer
        fails closed before it can serve traffic. None of the messages echo a
        secret value.

        1. **Coherent group — exchange needs an identity.**
           ``SERVICE_TOKEN_EXCHANGE_ENABLED`` selects a *per-consumer* mode; with
           no ``INTERNAL_CLIENT_ID`` the exchange has nothing to present and
           ``build_internal_auth`` would silently fall back to legacy, so it is a
           configuration error rather than a valid state.
        2. **Coherent group — per-consumer mode needs its bootstrap secret.**
           When ``INTERNAL_CLIENT_ID`` is set, ``PRIVATE_API_SECRET`` carries this
           consumer's bootstrap secret and must be present.
        3. **Legacy mode is development-only.** ``fa-auth-m8`` has retired the
           issuer's legacy single-shared-secret private-API fallback (its
           ``PRIVATE_API_CONSUMERS`` registry is required in production/strict,
           item 11.2a). A production/strict consumer that still runs legacy
           token-only mode (``INTROSPECTION_URL`` configured, ``INTERNAL_CLIENT_ID``
           unset) is therefore guaranteed to fail against a hardened issuer — a
           deployment fault, not a runtime mode — so it is rejected here. Legacy
           mode stays valid for local/development only.
        """
        if self.SERVICE_TOKEN_EXCHANGE_ENABLED and not self.INTERNAL_CLIENT_ID:
            raise ValueError(
                "CONFIG: SERVICE_TOKEN_EXCHANGE_ENABLED=true requires "
                "INTERNAL_CLIENT_ID — service-token exchange is a per-consumer "
                "private-auth mode and has no identity to present without it."
            )
        if self.INTERNAL_CLIENT_ID and self.PRIVATE_API_SECRET is None:
            raise ValueError(
                "CONFIG: INTERNAL_CLIENT_ID is set but PRIVATE_API_SECRET is "
                "missing — per-consumer private auth needs this consumer's "
                "bootstrap secret."
            )
        is_production = self.ENVIRONMENT == "production" or self.STRICT_PRODUCTION_MODE
        if (
            is_production
            and self.INTROSPECTION_URL is not None
            and not self.INTERNAL_CLIENT_ID
        ):
            raise ValueError(
                "CONFIG: production/strict consumer has INTROSPECTION_URL set but "
                "no INTERNAL_CLIENT_ID — the legacy single-shared-secret private "
                "API mode is development-only and is rejected by a hardened "
                "fa-auth-m8 issuer (item 11.2b). Set INTERNAL_CLIENT_ID to this "
                "service's registered consumer id; its PRIVATE_API_SECRET then "
                "carries the per-consumer bootstrap secret."
            )
        return self
