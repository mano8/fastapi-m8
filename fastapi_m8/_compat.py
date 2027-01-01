"""
Runtime compatibility guard between fastapi-m8 and auth-sdk-m8.

``_assert_compat()`` is called from ``create_app()`` and ``build_auth_deps()``
once per process (thread-safe via ``_lock``).
"""

import importlib.metadata as md
import logging
import threading

from packaging.specifiers import SpecifierSet

from fastapi_m8._version import __version__

logger = logging.getLogger(__name__)

# Declarative pairing: fastapi-m8 minor → required version ranges.
# Add future dependencies here without touching any other code.
COMPAT_MATRIX: dict[str, dict[str, str]] = {
    "1.0": {"auth-sdk-m8": ">=0.7.0,<0.8.0"},
    "1.1": {"auth-sdk-m8": ">=0.7.1,<0.8.0"},
    # 1.2 consumes auth-sdk-m8 1.0.0 secure-by-default (RS256/JWKS, strict
    # iss/aud binding, signed event bus) — see CHANGELOG.
    "1.2": {"auth-sdk-m8": ">=1.0.0,<2.0.0"},
    # 1.3 delegates the response security-header layer to auth-sdk-m8 1.1.0
    # (auth_sdk_m8.security.headers) — see CHANGELOG / N2.
    "1.3": {"auth-sdk-m8": ">=1.1.0,<2.0.0"},
    # 1.4 adds AuthEventStreamClient re-exports + build_event_stream_client factory
    # (auth-sdk-m8 1.2.0 ships the events/ package) — see CHANGELOG / SC.
    "1.4": {"auth-sdk-m8": ">=1.2.0,<2.0.0"},
    # 1.5 tracks auth-sdk-m8 1.2.1 tiered security headers: HSTS/CSP are now
    # express opt-in (HSTS_ENABLED / CONTENT_SECURITY_POLICY_ENABLED) and never
    # emitted on local — see CHANGELOG.
    "1.5": {"auth-sdk-m8": ">=1.2.1,<2.0.0"},
    # 1.6 consumes auth-sdk-m8 1.3.0, which adds the optional tenant_id claim to
    # the token payload + UserModel; _build_active_user forwards it unchanged so
    # CurrentUser.tenant_id is now populated — see CHANGELOG.
    "1.6": {"auth-sdk-m8": ">=1.3.0,<2.0.0"},
    # 2.0 auto-mounts the shared /meta + /ping routes in create_app, sourced from
    # the new required ConsumerServiceSettings version/contract fields (fail-closed
    # at boot). Requires auth-sdk-m8 1.4.0, which ships mount_service_meta +
    # ServiceMeta — see CHANGELOG. BREAKING: consumers must declare their meta.
    "2.0": {"auth-sdk-m8": ">=1.4.0,<2.0.0"},
    # 2.1 requires auth-sdk-m8 1.5.0, where mount_service_meta dual-mounts /ping:
    # the unchanged root /ping plus a {API_PREFIX}/ping copy so liveness stays
    # reachable behind a prefix-routing reverse proxy (Traefik forwards only
    # PathPrefix({API_PREFIX}), so a root-only /ping 404s at the gateway). The
    # create_app call site is unchanged — it already passes prefix=API_PREFIX — so
    # the prefixed probe is picked up automatically on upgrade. See CHANGELOG.
    "2.1": {"auth-sdk-m8": ">=1.5.0,<2.0.0"},
    # 3.0 (MAJOR) aligns with auth-sdk-m8 2.0.0 on two breaking fronts: (1) /ping
    # collapses to a single mount — when a prefix is set it lives only at
    # {prefix}/ping (no root copy), always in the OpenAPI schema, so consumers
    # that relied on root /ping behind a prefix must switch to {API_PREFIX}/ping;
    # (2) the required auth-sdk-m8 floor crosses a major (<2.0.0 → >=2.0.1), which
    # removed deprecated SDK APIs (Redis bus, decode_access_token, TOKEN_ALGORITHM,
    # module-level settings_customise_sources). Either alone forces this major bump.
    # Floor is >=2.0.1 (not 2.0.0) so the transitive pydantic-settings dep is
    # >=2.14.2, carrying the SDK 2.0.1 nested-secrets symlink-traversal fix. See
    # CHANGELOG.
    "3.0": {"auth-sdk-m8": ">=2.0.1,<3.0.0"},
    # 3.1 (MINOR) adds the consumer side of per-consumer credentials / short-TTL
    # service tokens (item 9.1), consuming auth-sdk-m8 2.0.x's ConsumerScope /
    # consumer_auth header constants. Also routes build_event_stream_client through
    # build_internal_auth (item 9.1 event-stream follow-on), which requires
    # auth-sdk-m8 >=2.1.0 for AuthEventStreamClient(auth_provider=…). Also lands
    # consumer-side 5.5 / 7.x.1 test+observability and 9.2/10.1 docs. The post-1.0
    # breaking-removal majors stay deferred (see CHANGELOG). See CHANGELOG.
    "3.1": {"auth-sdk-m8": ">=2.1.0,<3.0.0"},
    # 3.2 (MINOR) hardens the ungated /health branch to a constant liveness response
    # (item 9.4 Design B): ungated callers always receive 200 {"status":"ok"};
    # only credentialed callers (HEALTH_DETAIL_CREDENTIAL) see the real aggregate
    # status, per-check detail, and the 503 HTTP code on FAIL. No SDK change required;
    # auth-sdk-m8 floor stays at >=2.1.0. See CHANGELOG.
    "3.2": {"auth-sdk-m8": ">=2.1.0,<3.0.0"},
    # 3.3 (MINOR) makes legacy single-shared-secret consumer private-auth
    # development-only (item 11.2b): ConsumerServiceSettings fails closed at
    # construction when a production/strict consumer has INTROSPECTION_URL set but
    # no INTERNAL_CLIENT_ID (fa-auth-m8 retired the issuer's legacy fallback,
    # item 11.2a), and rejects incoherent per-consumer config groups. Also lands
    # PyPI Trusted Publishing (OIDC, no long-lived token), CI policy tests, and
    # pip-compiled locked constraints (items 11.6/11.7/11.8). Floor raised to
    # auth-sdk-m8 >=2.1.1 to carry the SDK's latest dependency/CI maintenance
    # release (no new SDK API is required by 3.3). See CHANGELOG.
    "3.3": {"auth-sdk-m8": ">=2.1.1,<3.0.0"},
    # 4.0 (MAJOR) aligns with auth-sdk-m8 3.0.0's canonical role/flag
    # authorization invariant (is_superuser <=> role == SUPERADMIN), the
    # dual-evidence has_superuser_privileges() predicate, and the API-key
    # principal/introspection contract. A 4.0 consumer must not run against a
    # 2.x SDK, or the strict claim-consistency rejection and the API-key
    # principal contract would silently not run. See CHANGELOG.
    "4.0": {"auth-sdk-m8": ">=3.0.0,<4.0.0"},
    # 4.1 (MINOR) consumes the SDK's expanded canonical fixture matrix
    # (auth-sdk-m8 3.1.0, schema_version "2" of authorization_matrix.json):
    # JTI-status v1/v2, API-key introspection shapes + status matrix,
    # local/remote principal equivalence, and audience/capability-policy
    # fixtures, via auth_sdk_m8.testing.load_authorization_fixture_matrix() —
    # see tests/test_fixture_matrix_contract.py and CHANGELOG.
    "4.1": {"auth-sdk-m8": ">=3.1.0,<4.0.0"},
    # 4.2 (MINOR) adds the centralized require_role(required_role: RoleType)
    # JWT dependency factory to AuthDeps, authorized through has_minimum_role
    # on the fresh user path; exposes get_current_active_reader (≥READER) and
    # re-expresses writer/admin guards through the same factory without behavior
    # change. The SDK floor remains >=3.1.0,<4.0.0 (no new SDK API required).
    # See CHANGELOG and Phase 7 (role-gated examples and privileged-action audit).
    "4.2": {"auth-sdk-m8": ">=3.1.0,<4.0.0"},
    # 4.3 (MINOR) completes the SDK re-export surface so a consumer service can
    # reach zero direct auth_sdk_m8 imports: has_minimum_role, RoleType,
    # ValidationConstants, make_scrape_credential_guard and REGISTRY join the
    # Tier-1 "Reusable SDK primitives" block in __init__.py. Additive only — no
    # new SDK API is required, but the floor is stated as >=3.1.2 because that
    # is the floor pyproject.toml actually declares and the version whose
    # module layout these five names are re-exported from. See CHANGELOG.
    "4.3": {"auth-sdk-m8": ">=3.1.2,<4.0.0"},
    # 4.4 (MINOR) makes this guard fail closed: a fastapi-m8 minor with no row
    # below can no longer boot unchecked (see _assert_compat). No new SDK API is
    # consumed. This row is load-bearing for the very release that introduces
    # the fail-closed behavior: without it, 4.4.0 would refuse to boot for
    # every consumer. Floor raised in place to >=3.1.3 (was >=3.1.2 when this
    # row was first added) before publish, once auth-sdk-m8 3.1.3 shipped —
    # dependency maintenance only, no new SDK API, no source change on either
    # side, rode the same 4.4.0 rather than a separate bump; 4.4.0 is now
    # tagged, merged and published. See CHANGELOG.
    "4.4": {"auth-sdk-m8": ">=3.1.3,<4.0.0"},
    # 4.5 (MINOR) raises the floor to auth-sdk-m8 3.2.0, which carries W2.1's
    # same-`kid` key-change recovery (a cached key rotates without a `kid`
    # change now escalates through one throttled refresh instead of waiting
    # out the JWKS cache TTL) and W2.2's multi-key JWKS parsing/docs. No new
    # SDK API is consumed — both land entirely behind build_access_validator
    # (see the fa-auth-m8 JWKS kid/key-binding plan, W2.1's surface
    # constraint). This row is what makes the fix mandatory rather than
    # optional: a consumer that resolves an older SDK is rejected at boot by
    # _assert_compat instead of silently running the unfixed resolver.
    # Floor raised in place to >=3.2.1 with the pyproject floor (auth-sdk-m8
    # 3.2.1: dependency maintenance only, no new SDK API, no source change on
    # either side). See CHANGELOG 4.6.0.
    "4.5": {"auth-sdk-m8": ">=3.2.1,<4.0.0"},
    # 4.6 (MINOR) adds build_service_client_guard and re-exports the SDK's
    # per-consumer credential primitives (ConsumerCredential,
    # ConsumerCredentialRegistry, ConsumerAuthenticationError,
    # ConsumerScopeError, INTERNAL_CLIENT_HEADER, INTERNAL_TOKEN_HEADER), so a
    # consumer that serves other services authenticates them without importing
    # auth_sdk_m8. Every re-exported name already ships in auth-sdk-m8 3.2.0;
    # the floor is the pyproject floor, 3.2.1. See CHANGELOG.
    # Floor raised in place to >=3.2.3 with the pyproject floor in 4.6.2
    # (auth-sdk-m8 3.2.3: licence metadata and release-SBOM fix only — no new
    # SDK API, no source change on either side). See CHANGELOG 4.6.2.
    "4.6": {"auth-sdk-m8": ">=3.2.3,<4.0.0"},
    # 4.7 (MINOR) re-exports MAX_DIGESTS_PER_CLIENT and requires auth-sdk-m8
    # 3.3.0, where one service client may hold two secret digests for a
    # rotation overlap (ConsumerCredential.from_encoded accepts a list of at
    # most two; overlapping_client_ids reports them). The floor is the
    # pyproject floor, 3.3.0, the first SDK carrying that API. See CHANGELOG
    # 4.7.0.
    "4.7": {"auth-sdk-m8": ">=3.3.0,<4.0.0"},
    # 4.8 requires auth-sdk-m8 3.4.0 (C4): provider ids are an open set
    # (SessionModel.provider is a ProviderId) and UserModel normalizes the
    # token's full_name and avatar claims instead of passing any string, so a
    # token signed with ``avatar: ""`` yields ``avatar=None`` rather than a
    # value a client refuses. The floor is the pyproject floor. See CHANGELOG.
    # 4.8.1 raises it to 3.4.1, where a settings error never prints a
    # configuration value (CommonSettings hide_input_in_errors, inherited by
    # ConsumerServiceSettings). No new API: nothing to re-export.
    "4.8": {"auth-sdk-m8": ">=3.4.1,<4.0.0"},
    # 4.9 requires auth-sdk-m8 3.6.1 and its ``issuer`` extra: the issuer
    # compatibility verdict that ``IssuerRequirement`` is judged by (3.5.0),
    # the settings validation classes that ConsumerServiceSettings inherits
    # (3.5.0), an empty ALLOWED_HOSTS refusing startup in production
    # (3.6.0), and the 3.6.1 fixes: the internal-http rule applied per URL
    # at runtime, sentry_sdk's own keys allowed, the /meta client bounded in
    # wall-clock time, a non-ASCII plain-http host refused. The floor is the
    # pyproject floor. See CHANGELOG.
    "4.9": {"auth-sdk-m8": ">=3.6.1,<4.0.0"},
    # 4.10 requires auth-sdk-m8 3.6.2, where a structured setting can come
    # from <FIELD>_FILE and a <FIELD>_FILE key may sit in the .env file. The
    # floor is the pyproject floor. See CHANGELOG.
    "4.10": {"auth-sdk-m8": ">=3.6.2,<4.0.0"},
}

# The SDK extras fastapi-m8 depends on, as pyproject.toml declares them; used in
# the reinstall hint of a failed check.
_EXTRAS = "[config,security,fastapi,observability,events,issuer]"
_lock = threading.Lock()
_COMPAT_STATE: dict[str, object] = {"checked": False, "auth_version": None}


def _assert_compat() -> None:
    """
    Check installed dependency versions against COMPAT_MATRIX.

    The check fails closed: a fastapi-m8 minor with no ``COMPAT_MATRIX`` row
    raises instead of silently skipping validation. A release that forgets its
    row would otherwise disable the dependency guard entirely, for every
    consumer on that minor, with no signal.

    Raises
    ------
    RuntimeError
        If the running fastapi-m8 minor has no ``COMPAT_MATRIX`` row, or if a
        required dependency is outside its specified range.

    """
    with _lock:
        if _COMPAT_STATE["checked"]:
            return
        minor = ".".join(__version__.split(".")[:2])
        if minor not in COMPAT_MATRIX:
            logger.error(
                "fastapi-m8 %s has no COMPAT_MATRIX row for minor %s",
                __version__,
                minor,
            )
            raise RuntimeError(
                f"fastapi-m8 {__version__} has no COMPAT_MATRIX row for minor "
                f"'{minor}', so its dependency compatibility cannot be "
                f"verified. This is a packaging defect in fastapi-m8: the "
                f"release introducing {minor} must add a '{minor}' row to "
                f"fastapi_m8._compat.COMPAT_MATRIX."
            )
        reqs = COMPAT_MATRIX[minor]
        for dist, spec in reqs.items():
            found = md.version(dist)
            if found not in SpecifierSet(spec):
                logger.error(
                    "fastapi-m8 %s needs %s%s (found %s)",
                    __version__,
                    dist,
                    spec,
                    found,
                )
                raise RuntimeError(
                    f"fastapi-m8 {__version__} requires {dist}{spec} "
                    f"(found {found}). "
                    f"Run: pip install '{dist}{_EXTRAS}{spec}'"
                )
        auth_v = md.version("auth-sdk-m8")
        _COMPAT_STATE.update(checked=True, auth_version=auth_v)
