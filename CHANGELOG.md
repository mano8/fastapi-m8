# Changelog

All notable changes to `fastapi-m8` are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.0.0/) · Versioning: [SemVer](https://semver.org/).

---

## [Unreleased]

### Added

- **A consumer can classify and audit its own settings without the SDK.**
  Every own field of a settings class needs a validation class, but the
  markers and the audit were only importable from `auth_sdk_m8`, which a
  consumer must not import.
  - `fastapi_m8.config` re-exports the markers: `secret_transport`,
    `secret_password`, `secret_material`, `identifier`, `url`, `host`, `path`,
    `text`, `number`, `enum`, `flag`, `structured_list`, `structured_text` and
    `SettingClass`. It also re-exports `SETTING_CLASSES`, `SECRET_CLASSES`,
    `fields_of_class` and `setting_class_of`. The module now declares
    `__all__`.
  - `fastapi_m8.testing` re-exports the whole settings audit, starting with
    `assert_settings_audit`.
  - All are the SDK objects, not wrappers. A test fails when the SDK gains a
    marker or an audit helper that is not passed on.
- **`ApiKeyPrincipal`, `ApiKeyCapabilityCeilingError` and `ServiceMeta` are
  re-exported.** The public API returns or raises these types, so a consumer
  had to import the SDK to annotate an API-key route, catch the wiring error
  of `require_api_key_role()` or annotate `build_service_meta()`.

### Documentation

- README: how to classify a service's own settings fields, with a table of
  the markers; the settings audit in *Testing*; the new re-exports. The
  API-key route example imports `ApiKeyPrincipal`.

---

## [4.10.0] - 2027-01-01

Minor release: requires `auth-sdk-m8` 3.6.2, where a structured setting can
come from `<FIELD>_FILE` and a `<FIELD>_FILE` key may sit in the `.env` file.
Consumers get both through `ConsumerServiceSettings`, with no `auth_sdk_m8`
import and no code change. It also re-exports the two SDK names consumers
still imported directly and adds a test helper, so a service and its test
suite need no `auth_sdk_m8` import. The API is additive and no rule is
stricter.

### Added

- **`ConfigurationError` and `make_internal_token_authorizer` are
  re-exported.**
  - `create_app()` raises `ConfigurationError` on a fatal misconfiguration,
    and a service can now catch it without importing the SDK.
  - `make_internal_token_authorizer` builds the `X-Internal-Token` `/health`
    detail authorizer that `HealthConfig` uses by default, so a service can
    compose it explicitly.
  - Both are the SDK objects, not wrappers.
- **`fastapi_m8.testing.dotenv_lookup_disabled()`.** Inside this context
  manager, `find_dotenv` finds no `.env` file and returns `""`. A test suite
  can then import its service, whose settings class calls `find_dotenv` at
  import, from a complete test environment on a runner with no `.env` file.
  - It replaces both `fastapi_m8.find_dotenv` and the SDK function, and
    restores them on exit, also when the block raises.
  - Before, each consumer patched `auth_sdk_m8.utils.paths.find_dotenv`
    itself, before its first `fastapi_m8` import.

### Fixed

- **A structured setting can come from `<FIELD>_FILE`** (through
  `auth-sdk-m8` 3.6.2). The file's contents are read like the same text in
  `<FIELD>`: a mapping, list or model setting holds JSON, and `ALLOWED_HOSTS`
  keeps its comma form. Before, the text reached validation as a string and
  refused startup. Invalid JSON refuses startup with a message that names the
  key and never echoes the contents.
- **A `<FIELD>_FILE` key may sit in the `.env` file** (through `auth-sdk-m8`
  3.6.2). A stack that passes its env file with `env_file:` and also mounts it
  as `.env` no longer stops on `Extra inputs are not permitted` for a `_FILE`
  key. The `.env` one comes first, as for plain values. A misspelt `_FILE`
  key is still refused.

### Changed

- `auth-sdk-m8` floor `>=3.6.2,<4.0.0` with the `issuer` extra
  (`pyproject.toml`); `constraints.txt` and `constraints-all.txt` pin `3.6.2`
  (its dependency metadata is unchanged from `3.6.1`).
- `COMPAT_MATRIX` row `4.10` → `auth-sdk-m8>=3.6.2,<4.0.0`; README
  Compatibility row `4.10.0`. The `4.9` row keeps the `3.6.1` floor that
  `4.9.0` shipped with.

### Documentation

- The `ConsumerServiceSettings` docstring example imports `find_dotenv` from
  `fastapi_m8`, not from `auth_sdk_m8.utils.paths`.
- README: the two new re-exports in the re-export table, and
  `dotenv_lookup_disabled()` in *Testing*.

---

## [4.9.0] - 2026-12-24

Minor release: a consumer can declare the token issuer it accepts and refuse
to start against one it does not support, `/health` reports issuer drift,
every `ConsumerServiceSettings` field has a validation class, and an empty
`ALLOWED_HOSTS` refuses startup in production. It requires `auth-sdk-m8` 3.6.1
and its `issuer` extra. The issuer gate is opt-in and the API is additive, but
values that 4.8.x accepted can now refuse startup: work through *Operator
action before upgrading* before moving a service to this release.

### Operator action before upgrading

Values that 4.8.x accepted now refuse startup; each refusal names the field,
never the value. Check every service env before moving to this release:

- `HEALTH_DETAIL_CREDENTIAL` and `METRICS_SCRAPE_CREDENTIAL`, when set, must
  be `secret.transport` values (32 to 4096 characters of `A-Z a-z 0-9 . _ ~ -`
  with an upper, a lower, a digit and one of `. _ ~ -`), and distinct from
  every other secret of the service, signing keys and passwords included.
- `INTERNAL_CLIENT_ID` must match `[a-z][a-z0-9-]{1,62}`; `TABLES_PREFIX`
  must match `[a-z][a-z0-9_]{0,15}`; `AUTH_PREFIX` must be a non-empty URL
  path.
- `SERVICE_TOKEN_SCOPES` takes only `ConsumerScope` values, as a JSON list.
- `REVOCATION_CACHE_TTL_SECONDS` and `SERVICE_TOKEN_REFRESH_LEEWAY_SECONDS`
  are capped at `3600`; the fractional timeouts refuse `nan` and `inf`.
- `API_KEY_INTROSPECTION_URL` with plain `http` to a dotted host needs
  `ALLOW_INTERNAL_HTTP=true`; userinfo and fragments are refused.
- `ALLOWED_HOSTS` must be set in production and under
  `STRICT_PRODUCTION_MODE`: `create_app` raises `ConfigurationError` when it
  is empty, before the lifespan's config-health check. A `development` or
  `staging` deployment no longer accepts `Host: testserver`; list it
  explicitly where a test needs it.
- The `auth-sdk-m8` 3.5.0 and 3.6.0 operator actions apply as well, and
  3.6.1 refuses a plain `http` URL with a non-ASCII host unless
  `ALLOW_INTERNAL_HTTP=true` (see *Changed*).

### Added

- **`IssuerRequirement(service, minimum_supported, recommended_minimum=None)`**
  (`fastapi_m8._issuer`, re-exported). A frozen declaration of the token
  issuer a consumer accepts: the issuer's service name, a PEP 440 specifier
  set and an optional recommended version inside it. Construction refuses a
  wrong type, an empty or spaced name, a name over 64 characters, a field over
  128 characters, an invalid specifier or version, and a recommendation
  outside the range. `fastapi-m8` defines no instance and names no issuer: each
  service declares its own.
- **`AppLifecycle.issuer_requirement`** (default `None`) carries that
  declaration into `create_app()`.
- Re-exports from `auth_sdk_m8.issuer`: `IssuerCompatibility`, `IssuerStatus`,
  `IssuerCode` and the codes `ISSUER_IDENTITY_MISMATCH`, `ISSUER_META_INVALID`,
  `ISSUER_META_VERSION_MISSING`, `ISSUER_UNREACHABLE` and
  `ISSUER_VERSION_UNSUPPORTED`.
- **`IssuerCompatibilityError`**, a `ConfigurationError` carrying the verdict
  `code` and the full `verdict`.
- **Issuer settings** (`T9`): `ISSUER_MIN_SUPPORTED_VERSION` raises the
  declared floor from the environment (never lowers it, never passes the
  upper bound; `create_app()` raises `ConfigurationError` otherwise);
  `ISSUER_CHECK_DEADLINE_SECONDS` (default `30`, capped at `120`) and
  `ISSUER_CHECK_ATTEMPT_TIMEOUT_SECONDS` (default `5`, at most the deadline);
  `ALLOW_UNSUPPORTED_ISSUER` (below).
- **Consumer `/meta`** publishes the effective requirement as
  `contract.issuer_minimum_supported` and
  `contract.issuer_recommended_minimum` when one is declared;
  `build_service_meta()` takes the requirement as an optional argument.

### Security

- **Opt-in issuer startup gate** (`T8`). With `JWKS_URI` set and
  `AppLifecycle.issuer_requirement` declared, `create_app()` reads the
  issuer's `/meta` (URL derived from `JWKS_URI`, no redirects, no
  credentials, capped body; a body nested past the JSON decoder's limit is
  `issuer-meta-invalid`, never a crash) after the config-health check and
  before caller validators. It retries `502`/`503`/`504`, timeouts and transport errors
  within a 30 s deadline (5 s of wall-clock time per attempt, body included,
  so a trickled body cannot hold startup; back-off from 0.5 s doubling),
  checks the issuer's identity before its version, and refuses startup with
  `IssuerCompatibilityError` on any other outcome. A service that declares
  nothing keeps starting and logs `issuer-requirement-undeclared` when
  `JWKS_URI` is set; `JWKS_URI` unset logs `issuer-check-skipped`.
- **`ALLOW_UNSUPPORTED_ISSUER`** (default `false`): emergency-only. It
  admits only an issuer version outside the declared range, with a warning,
  and never an unreachable, malformed, unversioned or wrong-identity issuer.
  It never appears on `/meta`. Planned for removal in `5.0.0`.
- **Issuer drift report** (`T21`, `C-10`). Whenever `JWKS_URI` is set,
  `create_app()` registers an `issuer_compatibility` health check holding the
  issuer verdict. With a declared requirement, a lifespan timer re-reads the
  issuer `/meta` once every 300 s, independently of `/health` traffic. The
  verdict and the `ALLOW_UNSUPPORTED_ISSUER` state appear only in the
  `/health` detail, which is credentialed unless
  `HealthConfig(detail_public=True)`: `ok` when compatible, `degraded` when
  unknown or undeclared or overridden by the flag, `fail` when incompatible.
  Report-only: it never stops a running service. A consumer with `JWKS_URI`
  set and no `IssuerRequirement` now reads `degraded` in its credentialed
  detail (code `issuer-requirement-undeclared`) until it declares one.
- **Host validation fails closed** (red-team `R10`). An empty
  `ALLOWED_HOSTS` under `ENVIRONMENT=production` or `STRICT_PRODUCTION_MODE`
  makes `create_app()` raise `ConfigurationError` naming the setting, where it
  used to skip `TrustedHostMiddleware` silently; elsewhere it logs a warning
  naming the setting. `testserver` is added to the allowlist only with
  `ENVIRONMENT=local` and strict mode off, so `development` and `staging`
  stop accepting it. `auth-sdk-m8` 3.6.0 refuses the same empty value in the
  lifespan config-health check.
- **Every `ConsumerServiceSettings` field has a validation class**
  (settings-validation `SV4`, auth-sdk-m8 `SV-D2`). The three transport
  credentials are `secret.transport` and listed in `secret_fields` /
  `secret_keys`; `INTERNAL_CLIENT_ID`, `TABLES_PREFIX` and `AUTH_PREFIX` are
  identifiers; `SERVICE_TOKEN_SCOPES` is a closed set; every timeout, count and
  size is bounded; the `/meta` text fields are bounded and refuse control
  characters. The SDK's settings audit runs over the class in the test suite.
- **Secret reuse is refused across the whole service** (`SV-D4`). The
  startup check that kept `HEALTH_DETAIL_CREDENTIAL` and
  `METRICS_SCRAPE_CREDENTIAL` apart from `PRIVATE_API_SECRET` now covers every
  secret-class field; `CommonSettings` already refuses the reuse at
  construction.
- The pinned constraints move past published advisories: anyio, certifi,
  cryptography and dnspython (runtime), filelock, msgpack and urllib3 (dev)
  (#64).
- CI audits the pinned constraints. The security job ran `pip-audit` only on
  a fresh install, which resolves the newest versions, so the advisories of
  #64 in `constraints.txt` and `constraints-all.txt` went unreported. A new
  step audits both files, and a CI policy test keeps it (#72).

### Changed

- `auth-sdk-m8` floor `>=3.6.1,<4.0.0` with the `issuer` extra
  (`pyproject.toml`); `constraints.txt` and `constraints-all.txt` pin `3.6.1`.
  Through 3.5.0 every setting has a validation class: placeholder values,
  malformed secrets, reused secrets and mistyped environment keys refuse
  startup. Through 3.6.0 an empty `ALLOWED_HOSTS` refuses startup in
  production. Through 3.6.1 plain `http` to a single-label service name,
  `localhost` or loopback needs no `ALLOW_INTERNAL_HTTP` at runtime either,
  sentry_sdk's own `SENTRY_*` keys no longer refuse startup, the issuer
  `/meta` client is bounded in wall-clock time, and a non-ASCII plain-`http`
  host needs `https` or the opt-in. See the `auth-sdk-m8` 3.5.0 *Operator
  action before upgrading* list before moving a service to this release.
- `COMPAT_MATRIX` row `4.9` → `auth-sdk-m8>=3.6.1,<4.0.0`; README
  Compatibility row `4.9.0`.
- The `COMPAT_MATRIX` install hint names the `events` and `issuer` extras.
- Test fixtures use distinct secrets of the SDK's `secret.transport` class (#68).
- `.env.example` and the README quick-start use `changethis` for every secret,
  with a `# Value:` line stating its class rule; the former `change-me-…` and
  `DEV-ONLY-…` placeholders were refused by `auth-sdk-m8` 3.5.0 anyway.
  `SERVICE_TOKEN_SCOPES` is documented as a JSON list, which is how it was
  always parsed.

### Fixed

- `ApiKeyIntrospectionClient` closes the response body iterator when it
  abandons an oversized reply (`contextlib.aclosing`), instead of leaving it to
  the garbage collector (#66).

---

## [4.8.1] - 2026-12-15

Patch release: requires `auth-sdk-m8` 3.4.1, where a settings error never
prints a configuration value. No API change and nothing new to re-export:
consumers get it through `ConsumerServiceSettings`, with no `auth_sdk_m8`
import and no code change.

### Security

- **Settings errors no longer print configuration values** (through
  `auth-sdk-m8` 3.4.1). `CommonSettings` sets `hide_input_in_errors=True`.
  `ConsumerServiceSettings` inherits it, and so does a consumer's `Settings`
  that declares its own `model_config`: pydantic merges configs. Before, a
  model-level check's error appended the whole settings input, shortened, so
  a boot error could show the tail of a secret.

### Changed

- `auth-sdk-m8` floor `>=3.4.1,<4.0.0` (`pyproject.toml`); `constraints.txt`
  and `constraints-all.txt` pin `3.4.1` (its dependency metadata is unchanged
  from `3.4.0`).
- `COMPAT_MATRIX` row `4.8` → `auth-sdk-m8>=3.4.1,<4.0.0`; README
  Compatibility row `4.8.1`.

---

## [4.8.0] - 2026-12-08

Minor release: requires `auth-sdk-m8` 3.4.0, where
authentication provider ids are an open set and the token's profile claims are
normalized (C4).

### Changed

- `UserModel` (through `auth-sdk-m8` 3.4.0) normalizes `full_name` and
  `avatar` instead of passing any string: `full_name` is stripped, empty →
  `None`, cut at 100; `avatar` is an absolute `http(s)` URL of at most 255
  characters, anything else → `None`. Neither ever refuses a token, so a token
  signed by `fa-auth-m8` 2.4.x with `avatar: ""` authenticates with
  `avatar=None`. No consumer code change is needed.
- Provider ids are an open set (`auth_sdk_m8.schemas.base.ProviderId`);
  `AuthProviderType.PASSWORD` and `.GOOGLE` stay as constants.
- `auth-sdk-m8` floor `>=3.3.0` → `>=3.4.0` in `pyproject.toml`.
- Constraints (`constraints.txt`, `constraints-all.txt`): `auth-sdk-m8`
  3.3.0 → 3.4.0.

### Added

- `COMPAT_MATRIX` row `4.8`: `auth-sdk-m8>=3.4.0,<4.0.0`.

### Documentation

- README: the `UserModel` field table documents the `full_name`/`avatar`
  normalization and the open provider set; the *Compatibility* table gains
  `4.8.0`.

---

## [4.7.0] - 2026-12-06

Minor release: requires `auth-sdk-m8` 3.3.0, where one service client may
hold two secret digests so its secret is rotated with no `401` window.

### Added

- `MAX_DIGESTS_PER_CLIENT` re-exported from `auth_sdk_m8.security.consumer_auth`
  (Tier 1, service-client routes).
- Through the already re-exported `ConsumerCredential` and
  `ConsumerCredentialRegistry` (auth-sdk-m8 3.3.0): `from_encoded` accepts one
  encoded digest or a list of at most two per client; a third or a repeated
  digest is refused when the registry is built; `overlapping_client_ids`
  names the clients holding two. `build_service_client_guard` needs no change:
  either secret of an overlap authenticates, and every check still runs the
  same constant-time comparisons for a known, overlapping or unknown id.
- `COMPAT_MATRIX` row `4.7`: `auth-sdk-m8>=3.3.0,<4.0.0`.

### Changed

- `auth-sdk-m8` floor `>=3.2.3` → `>=3.3.0` in `pyproject.toml`.
- Constraints (`constraints.txt`, `constraints-all.txt`): `auth-sdk-m8`
  3.2.3 → 3.3.0.

### Documentation

- README: *Service-client routes* gains the rotation-overlap procedure; the
  re-export table lists `MAX_DIGESTS_PER_CLIENT`; the *Compatibility* table
  gains `4.7.0`.

---

## [4.6.2] - 2026-12-06

Metadata and release-workflow release. No API or behaviour change; the
`auth-sdk-m8` floor is raised to `>=3.2.3`.

### Changed

- `auth-sdk-m8` floor `>=3.2.2` → `>=3.2.3` in `pyproject.toml`, and the
  `COMPAT_MATRIX` `4.6` row raised in place to match. `auth-sdk-m8` 3.2.3
  is licence metadata and release-SBOM only (no new SDK API).
- Licence: `pyproject.toml` declares `license = "Apache-2.0"` and
  `license-files = ["LICENSE"]` (PEP 639) and drops the `License :: ... MIT`
  classifier. The `LICENSE` file has always been the Apache-2.0 text; releases
  up to 4.6.1 also published an MIT classifier, which contradicted it. The
  declared licence is now Apache-2.0 only, and the wheel carries
  `License-Expression: Apache-2.0`.
- CI: the release `sbom` job scans the built wheel installed with its `[all]`
  extras, not the checkout, and checks the SBOM declares `fastapi-m8` at the
  tag's version under `Apache-2.0` before attaching it. `pypi-publish` waits
  for it, so a release whose SBOM fails the check publishes nothing to PyPI.
- Constraints (`constraints.txt`, `constraints-all.txt`): `auth-sdk-m8`
  3.2.2 → 3.2.3 (metadata-only release; no dependency moved).
- CI: `anchore/sbom-action` 0.24.3 → 0.24.4 (the open Dependabot update,
  folded in because it edits the line the new `sbom` job rewrites).

### Fixed

- The release SBOM listed only GitHub Actions and left the root package at
  `NOASSERTION`; it now declares the package, its licence and its runtime
  dependencies.

---

## [4.6.1] - 2026-12-01

Maintenance release: raises the `auth-sdk-m8` floor to `3.2.2` and carries the
CI updates merged since 4.6.0. No API or behaviour change.

### Changed

- `auth-sdk-m8` floor `>=3.2.1` → `>=3.2.2` in `pyproject.toml`, and the
  `COMPAT_MATRIX` `4.6` row raised in place to match. `auth-sdk-m8` 3.2.2 is
  dependency maintenance only (no new SDK API).
- Constraints (`constraints.txt`, `constraints-all.txt`), moved narrowly with
  `pip-compile --upgrade-package`: `auth-sdk-m8` 3.2.1 → 3.2.2, `pyjwt`
  2.13.0 → 2.15.1, `python-dotenv` 1.2.2 → 1.2.4, `psycopg2-binary` 2.9.12 →
  2.9.13, `greenlet` 3.5.4 → 3.5.6; `pyparsing` 3.3.2 → 3.3.3 (dev only).
- CI: `actions/setup-python` 7.0.0 → 7.1.0, `actions/upload-artifact` 7.0.1 →
  7.0.2, `actions/download-artifact` 8.0.1 → 8.0.2, `anchore/sbom-action`
  0.24.2 → 0.24.3, `pypa/gh-action-pypi-publish` pinned to its current
  `release/v1` commit.

---

## [4.6.0] - 2026-10-19

Adds the service-client guard a consumer needs when other services, not users,
call its routes (the `ai-gateway-m8` execution routes are the first), and
raises the `auth-sdk-m8` floor to `3.2.1`. Additive: no existing name changes
and no dependency is added. Absorbs the unpublished `4.5.2` floor raise, which
never shipped on its own.

### Added

- **`build_service_client_guard(registry, *, required_scopes)`**
  (`fastapi_m8._service_client`). A FastAPI dependency that reads
  `X-Internal-Client` and `X-Internal-Token` and returns the authenticated
  client id. A missing header, an unknown client id or a wrong secret answers
  `401` with one fixed body, and the registry's constant-time comparison runs in
  each case (its throwaway credential answers an unknown id), so the guard adds
  no client-enumeration oracle. An authenticated client lacking any required
  scope answers `403`. The token is never logged or echoed. An empty scope set,
  a bare `str` and an empty or non-string scope are refused at build time.
- **Re-exports from `auth-sdk-m8`**: `ConsumerCredential`,
  `ConsumerCredentialRegistry`, `ConsumerAuthenticationError`,
  `ConsumerScopeError`, `INTERNAL_CLIENT_HEADER` and `INTERNAL_TOKEN_HEADER`,
  each the SDK object itself, so a consumer still imports nothing from
  `auth_sdk_m8`.
- **`COMPAT_MATRIX["4.6"] = {"auth-sdk-m8": ">=3.2.1,<4.0.0"}`**, the
  `pyproject.toml` floor. Every re-exported name already ships in
  `auth-sdk-m8 3.2.0`; the floor is `3.2.1` for the dependency maintenance
  below, not for the new names.
- `tests/test_service_client.py`, plus the new names in
  `tests/test_public_typing.py` and the `4.6` rows in `tests/test_compat.py`.

### Changed

- **`auth-sdk-m8` floor raised to `>=3.2.1,<4.0.0`** (was `>=3.2.0`) in
  `pyproject.toml`, and `COMPAT_MATRIX["4.5"]` raised in place to match.
  `auth-sdk-m8 3.2.1` carries pinned dependency and CI updates with no API or
  behaviour change.
- **`constraints.txt` and `constraints-all.txt` re-pinned to
  `auth-sdk-m8==3.2.1`** by a narrow regeneration under Python 3.12
  (`pip-compile --upgrade-package auth-sdk-m8==3.2.1`, each file's recorded
  command). No other pin moved.

### Fixed

- **README *Compatibility* table**: adds the `4.5.0` row it was missing,
  beside the new `4.6.0` row.

## [4.5.1] — 2026-09-12 · Move the compiled `auth-sdk-m8` pin to the `4.5.0` floor

`4.5.0` raised the `pyproject.toml` floor to `auth-sdk-m8>=3.2.0,<4.0.0` but
left both compiled constraint files pinning `==3.1.3`, so the lockfiles
contradicted the declaration they were compiled from.

### Fixed

- **`constraints.txt` and `constraints-all.txt` re-pinned to
  `auth-sdk-m8==3.2.0`.** Edited surgically rather than regenerated:
  `auth-sdk-m8 3.2.0` has byte-identical dependency metadata to `3.1.3`, so
  this is provably the complete diff a correct regeneration would produce for
  the SDK change alone. A trial regeneration on this host's Python 3.14 (the
  files were compiled under 3.12, unavailable here) moved 20+ unrelated pins
  and rewrote the self-referential devcontainer path, so it was rejected in
  favor of the surgical edit. A full regeneration on Python 3.12 remains
  follow-on work.

## [4.5.0] — 2026-09-10 · Raise the `auth-sdk-m8` floor for the JWKS `kid`/key-binding fix (`J3`)

`W2A` of the workspace's `fa-auth-m8` JWKS `kid`/key-binding remediation plan
(`fa-auth-jwks-kid-key-binding-plan-2026-09-08`, workspace-local, not tracked
in this repository). `auth-sdk-m8 3.2.0` (published 2026-09-10) fixes `J3`'s
consumer half — a
resolver that served a stale cached key for up to `JWKS_CACHE_TTL_SECONDS`
when a key rotated under an unchanged `kid` — but nothing in the fleet
required it: no consumer service declares `auth-sdk-m8` directly (`F5`
forbids it), and the compiled `constraints.txt` in every Python consumer
pinned `==3.1.3` via `# via fastapi-m8`. This release is the only route by
which the fix reaches a running consumer.

### Changed

- **`auth-sdk-m8` floor raised to `>=3.2.0,<4.0.0`** (was `>=3.1.3`) in
  `pyproject.toml` and `COMPAT_MATRIX["4.5"]`. Per the workspace's explicit-pin
  policy (consumer-alignment closure plan §0.5), the floor moves to the
  newest published version, not to an inherited range.

### Added

- **`COMPAT_MATRIX["4.5"] = {"auth-sdk-m8": ">=3.2.0,<4.0.0"}`** — shipped in
  the same commit as the floor bump, load-bearing per the `4.4` row's own
  precedent: `_assert_compat()` fails closed on a missing row, so a `4.5.0`
  without this row would refuse to boot for every consumer. No new SDK API is
  consumed — `auth-sdk-m8 3.2.0`'s fix lands entirely behind
  `build_access_validator`, so this floor bump is the whole change (see the
  re-export gate measurement recorded against `auth-sdk-m8 3.1.3 → 3.2.0`).
- `tests/test_compat.py::test_compat_matrix_45_row_matches_pyproject_floor`,
  `test_assert_compat_45_row_accepts_intended_sdk_major`,
  `test_assert_compat_45_row_rejects_old_major` — mirror the `4.0`-gate tests
  for the new row: accepts an installed `3.2.0`, rejects `3.1.3`.

## [4.4.0] — 2026-08-15 · Fail closed on a missing compatibility row; make the bare install importable

Two independent release-integrity fixes ship together.

`_assert_compat()` read its requirements with
`COMPAT_MATRIX.get(minor, {})`. A `fastapi-m8` minor with no row yielded an
empty dict, the validation loop ran zero times, and the function returned
**successfully** — so a release that forgot its row disabled the
`auth-sdk-m8` version check entirely, silently, for every consumer on that
minor. That is fail-**open** on an authorization-adjacent dependency guard.

Separately, the package's own minimal install had never been importable — see
*Fixed*, below.

### Changed

- **`_assert_compat()` now fails closed.** An unlisted minor raises
  `RuntimeError` naming the missing row (`"… has no COMPAT_MATRIX row for
  minor 'X.Y' …"`) instead of booting unchecked. The behavior for a *listed*
  minor is unchanged.

- **`auth-sdk-m8` floor raised to `>=3.1.3,<4.0.0`** (was `>=3.1.2`) in
  `pyproject.toml`, `constraints.txt`/`constraints-all.txt` (pinned to
  `3.1.3`), and `COMPAT_MATRIX["4.4"]`, updated in place to match — `3.1.3` is
  published, dependency maintenance only (no new SDK API, no source change on
  either side). Folded into this still-unpublished release rather than a
  separate bump, per the same one-bump-per-unpublished-release rule the
  *Notes* below already applies to the bare-install fix.

### Added

- **`COMPAT_MATRIX["4.4"] = {"auth-sdk-m8": ">=3.1.3,<4.0.0"}`** — shipped in
  the same commit as the fail-closed change, and load-bearing: without it this
  release would be unbootable for every consumer resolving
  `fastapi-m8>=4.3.0,<5.0.0`. No new SDK API is consumed; the floor tracks
  `pyproject.toml`'s (`>=3.1.2` at the time this row was first added, raised to
  `>=3.1.3` before publish — see the dependency-maintenance bullet above).
- **`tests/test_compat.py::test_assert_compat_fails_closed_on_unlisted_minor`**
  — reproduces the boot failure on an unlisted minor.
- **`tests/test_compat.py::test_compat_matrix_current_minor_row_matches_pyproject_floor`**
  — generalizes the existing `4.0`-specific row-vs-floor test to the *current*
  minor, so a stale copy-pasted row can no longer pass.
  `test_compat_matrix_40_row_matches_pyproject_floor` is retained: it also
  backs the `4.0`-gate accept/reject tests.

### Fixed

- **`pip install fastapi-m8` with no extras now produces an importable
  package.** Since `4.2.1` — when the SDK re-export block landed — a no-extras
  install succeeded and then `import fastapi_m8` raised
  `ModuleNotFoundError: No module named 'sqlalchemy'`, from `__init__.py`'s
  module-level `from auth_sdk_m8.controllers.base import BaseController`.
  SQLAlchemy arrives only through the `db` extra, so the "minimal (no database)"
  install the README documents had never worked. Reproduced against the
  published wheels for `4.2.0`, `4.2.1`, `4.2.2` and `4.3.0` in a clean
  `python:3.14-slim` container. **No consumer in the fleet was exposed**: all
  three declare `fastapi-m8[db,postgres(,mysql)]`, so they resolve SQLAlchemy
  through the extra.

  `BaseController` and `TimestampMixin` — the only two re-exports that need the
  `db` extra — are now resolved by a module-level `__getattr__` (PEP 562)
  instead of at import time. Both remain in `__all__`, remain importable as
  `from fastapi_m8 import BaseController`, and **keep their object identity**:
  the accessor returns the SDK object itself and caches it in the module
  globals, so ORM models mixing in the re-exported `TimestampMixin` register
  byte-identical metadata. Touching either without the extra now raises a
  `ModuleNotFoundError` naming `fastapi-m8[db]` rather than a bare
  `No module named 'sqlalchemy'`.

  Option (a) of three was chosen — deferring the imports, rather than moving
  `sqlalchemy` into the base dependencies or withdrawing the minimal-install
  claim — because it keeps the SDK import boundary intact without forcing an ORM
  on a service that has no database. **PEP 562 moves the failure from
  `import fastapi_m8` to first attribute access; for these two names that is
  still the consumer's own module-import time** (`BaseController` is subclassed
  and `TimestampMixin` is mixed in at class-definition time), so the deferral
  does not push an `ImportError` into a request path. This is recorded in the
  `__getattr__` docstring so the laziness is not later mistaken for a
  runtime-path hazard.

- **`tests/test_packaging.py::test_package_imports_without_the_db_extra`** — a
  no-extras clean-install probe alongside the existing one. The existing probe
  installs `--no-deps` into a target dir and therefore runs against whatever the
  development environment already has on `sys.path`, so it is structurally blind
  to this class of defect; the new probe installs the same built wheel and runs
  with `sqlalchemy`/`sqlmodel`/`alembic` made unimportable, asserting first that
  the blocker really blocks. `tests/test_public_typing.py` gains four tests
  covering lazy-lookup stability, the unknown-name `AttributeError`, and the
  actionable missing-extra message.

### Notes

- The bare-install fix and the `auth-sdk-m8 3.1.3` floor raise **ship no
  version bump of their own**: both ride this same `4.4.0`, per the wave's
  version-bump rule (one bump per unpublished release).
- `COMPAT_MATRIX` and `_assert_compat` exist in `fastapi-m8` only; a sweep of
  the other nine Python repositories in the fleet found no second copy, so this
  guard has exactly one implementation.
- Historical rows are **not** revised by this release. The `"4.2"` row states
  `>=3.1.0` where `pyproject.toml` at the time declared `>=3.1.2`; the new
  row-vs-floor test is scoped to the current minor, and whether historical rows
  are corrected or grandfathered remains an open decision.

---

## [4.3.0] — 2026-08-14 · Complete the SDK re-export surface

Adds the five `auth-sdk-m8` primitives the consumer fleet still imports
directly, so a consumer service can depend on `fastapi-m8` alone and reach
**zero** `auth_sdk_m8` imports. Additive only: no existing export, signature or
behavior changes, and no new `auth-sdk-m8` API is required.

Until this release the boundary was literally unsatisfiable — five of the twelve
symbols the fleet imports had no `fastapi_m8` re-export, so every consumer had
to keep a direct SDK import or invent a local shim.

### Added

- **`has_minimum_role`** (from `auth_sdk_m8.authorization`) — the canonical
  role-ordering predicate. One implementation of the hierarchy, re-exported
  rather than re-derived at a call site.
- **`RoleType`** (from `auth_sdk_m8.schemas.base`) — the role enum those
  thresholds are expressed in, and the argument type of
  `AuthDeps.require_role()`.
- **`ValidationConstants`** (from `auth_sdk_m8.schemas.shared`) — the shared
  field-length/format constants consumer schemas validate against.
- **`make_scrape_credential_guard`** (from `auth_sdk_m8.security.guards`) — the
  `/metrics` scrape-credential guard factory.
- **`REGISTRY`** (from `auth_sdk_m8.observability.metrics`) — the shared
  Prometheus collector registry that `render_metrics` (already re-exported)
  renders.

All five are documented in the module docstring's *Reusable SDK primitives*
block and listed in `__all__`; `has_superuser_privileges`, `BaseController`,
`ResponseModelBase`, `ResponseMessage`, `TimestampMixin`, `UserModel`,
`find_dotenv` and `render_metrics` were already re-exported and are unchanged.

### Changed

- `COMPAT_MATRIX` gains its `"4.3"` row (`auth-sdk-m8 >=3.1.2,<4.0.0`). Without
  it `_assert_compat()` would find no requirement for the new minor and silently
  skip the startup check. The floor is stated as `>=3.1.2` — the floor
  `pyproject.toml` already declares — rather than `4.2`'s looser `>=3.1.0`.

### Documentation

- `README.md` gains a **Reusable SDK Primitives** section listing every
  re-exported symbol, its SDK origin and its purpose, and states the boundary
  rule: a consumer service imports these from `fastapi-m8`, never from
  `auth-sdk-m8`. The database example now imports `TimestampMixin` from
  `fastapi_m8` accordingly, and the compatibility table gains the `4.3.0` row.

### Tests

- `tests/test_public_typing.py` type-checks all twelve re-exported primitives
  through the public surface and asserts each one **is** the SDK object it
  claims to re-export (identity, not just importability).
- `tests/test_packaging.py`'s clean-install probe imports the five new names
  from the built wheel, which is the acceptance condition for this release.

---

## [4.2.2] — 2026-07-31 · Dependency maintenance

Reconstructed from Git history (`ed259a1`, `0c3123b`) — the release shipped
without a changelog entry.

### Changed

- `auth-sdk-m8` floor raised to `>=3.1.2,<4.0.0` in `pyproject.toml` and pinned
  to `3.1.2` in the compiled constraints files. No source change.

---

## [4.2.1] — 2026-07-31 · Re-exports, Python floor, docs

Reconstructed from Git history (`86830ee` and the commits it bumped for:
`b105e01`, `23020fe`, `be5c382`, `a57811c`) — the release shipped without a
changelog entry.

### Added

- Re-export of the reusable `auth-sdk-m8` primitives (`has_superuser_privileges`,
  `BaseController`, `ResponseModelBase`, `ResponseMessage`, `TimestampMixin`,
  `UserModel`, `find_dotenv`, `render_metrics`) — the first half of the surface
  `4.3.0` completes.

### Changed

- Python floor raised to `>=3.12`; truncated lockfiles regenerated.

### Documentation

- Documented hybrid mode's expiry-bounded revocation contract; reformatted the
  embedded Python snippets in `CHANGELOG.md`/`README.md`.

---

## [4.2.0] — 2026-07-23 · Role-capability demonstration surface (Phase 7)

Adds a centralized `require_role(required_role: RoleType)` JWT dependency
factory to `AuthDeps`, authorized through `has_minimum_role` on the fresh user
path; exposes `get_current_active_reader` (≥READER) for READER-tier route
protection and re-expresses existing writer/admin/superuser guards through the
same factory without behavior change. Supports Phase 7's role-gated example
applications and privileged-action audit trails — no SDK API changes required.

### Added

- **`AuthDeps.get_current_active_reader`** — the JWT reader dependency, built by
  the single `build_auth_deps()` call alongside the existing authenticated/
  writer/admin/superuser members. Requires a minimum role of `READER`, so
  `READER`/`WRITER`/`ADMIN`/`SUPERADMIN` pass; `USER` is denied with `403`.
- **`AuthDeps.require_role(required_role: RoleType)` dependency factory** —
  centralized guard accepting any `RoleType` threshold, authorized through
  `has_minimum_role`, running on the fresh user path (no positive revocation
  cache); the existing writer/admin/superuser dependencies now delegate to it
  internally.

### Changed

- `AuthDeps.get_current_active_writer`, `_admin`, and `_superuser` now
  implement their role thresholds through `require_role()`, preserving all
  behavior and error semantics — no observable change for consumers.

### Documentation

- Updated README role table and compatibility table to reflect the new
  `get_current_active_reader` capability and the `4.2.0` entry.

---

## [4.1.0] — 2026-07-23 · Consume the SDK canonical fixture matrix (Phase 5, FIXTURE-01)

Raises the `auth-sdk-m8` floor to `>=3.1.0,<4.0.0` (new `_compat` `"4.1"` row)
to consume the expanded, checksummed `authorization_matrix.json` (schema
version `"2"`) from `auth_sdk_m8.testing.load_authorization_fixture_matrix()`.
`tests/test_fixture_matrix_contract.py` drives fastapi-m8's own guard/parsing
code directly from the canonical fixture data instead of locally invented
expectations:

- `_require_role`/`has_superuser_privileges` parity against the fixture's
  role-flag and minimum-role matrices.
- `RemoteRevocationClient._parse` against the JTI-status v1/v2 fixtures
  (including the subject-mismatch and unsupported-schema-version cases).
- `ApiKeyIntrospectionClient._parse`/`_interpret` against the API-key
  introspection active/inactive/unsupported-schema-version fixtures and the
  audience-mismatch fail-closed case.
- Local-vs-remote `ApiKeyPrincipal` equivalence and the audience/
  capability-policy decision table against `has_api_key_capability`.

Because the loader itself raises on a checksum mismatch or an unsupported
schema version, importing/calling it in this suite is already part of the CI
gate against contract drift — a hand-edited or partially regenerated SDK
fixture fails this repository's tests too, not only the SDK's own.

No behavior change outside the test suite; no API surface change.

---

## [4.0.0] — 2026-07-17 · auth-sdk-m8 3.0.0 alignment — canonical role/flag invariant + JTI-status v2 + remote API-key principal

> **MAJOR — coordinated release with `auth-sdk-m8 3.0.0`.** `fastapi-m8` raises the SDK
> floor to `>=3.0.0,<4.0.0` to consume the canonical role/flag authorization invariant
> (`has_superuser_privileges()` and `has_minimum_role()`), the subject-bound JTI-status v2
> introspection contract, and the API-key principal/introspection schemas. All role guards
> now delegate to the shared SDK policy helpers, and the new remote API-key principal
> dependencies (`get_current_api_key_reader`/`_writer` and `require_api_key_role(...)`)
> resolve a key to its owner's **current** authority through the issuer's introspection
> endpoint, with no administrative or superuser capability surface. The API-key path is
> inherently fail-closed, never caches a positive principal, and never retries after
> transmission — ensuring a role downgrade lands on the key's very next request.

### Added

- **JTI-status v2 (subject-bound, generation-tagged)** — `RemoteRevocationClient`
  now speaks the v2 introspection contract: the request asserts the subject read
  from the token (`{jti, expected_user_id, schema_version}`), and an active reply
  carries the owner's `auth_generation`, which tags the cache entry it produces.
  As defense in depth an active reply naming a different subject is refused and
  never cached. **The v2 decision never falls open:** a reply this release cannot
  interpret — malformed, unknown `schema_version`, or a pre-2.0 issuer's bare
  `{"active": true}` with no generation — raises the new `RevocationDecisionError`
  (a `RevocationCheckError`, so dependencies still answer `503`) regardless of
  `ACCESS_REVOCATION_FAILURE_MODE`, which remains a transport-outage escape only.
- **`AuthDeps.handle_auth_event(event)`** — the supported `on_event` handler for
  `build_event_stream_client`, so no service re-derives the eviction rules
  locally. Accepts **both v1 and v2** `session-revoked` events for the rollout
  interval in which the issuer emits v2 before every consumer has upgraded, and
  routes `user-deleted` as before. v2 events apply the exact `<`/`==`/`>`
  watermark rule per user, deduplicated on the durable `event_id` (never the SSE
  transport id, which resets on issuer restart), so a replay is idempotent while
  sibling JTI events at one generation stay distinguishable. A user-wide event
  evicts the user's entries older than the revoking generation and spares
  sessions minted after it. A v1 event carries no generation to compare, so it
  evicts the whole user; an unusable payload flushes the cache.
- **Remote API-key principal dependencies** — `AuthDeps` gains
  `get_current_api_key_principal`, the `require_api_key_role(...)` factory, and its
  `get_current_api_key_reader`/`_writer` specializations, built by the same single
  `build_auth_deps()` call as the JWT guards. A key presented on `X-API-Key` is
  resolved to its **owner's current authority** through the issuer's
  `POST /private/v1/api-keys/introspect`, then authorized with the same shared SDK
  predicate the JWT guards use. The key itself carries no role, so a
  `writer → reader` downgrade denies the key's very next request in every token
  mode. Effective authority is an intersection that can only narrow: the owner's
  live role ∩ the key's immutable `access_mode` ∩ the matching audience ∩ the route
  policy. The members are `None` unless `API_KEY_INTROSPECTION_ENABLED=true`.
- **`ApiKeyIntrospectionClient`** — the issuer introspection client, alongside
  `RemoteRevocationClient` and following the same split (the SDK owns the schemas,
  the transport lives here). Bounded connection pool and concurrency semaphore,
  redirects disabled, a hard response-size cap enforced mid-read, a consecutive-
  failure circuit breaker, and pool-timeout-bounded load shedding.
- **Dedicated API-key configuration group** — `API_KEY_INTROSPECTION_ENABLED`,
  `API_KEY_INTROSPECTION_URL` (or derived from `INTROSPECTION_URL`),
  `_SCHEMA_VERSION`, `_CONNECT_TIMEOUT`, `_READ_TIMEOUT`, `_POOL_TIMEOUT`,
  `_MAX_CONCURRENCY`, `_MAX_RESPONSE_BYTES`, `_CIRCUIT_FAILURE_THRESHOLD`, and
  `_CIRCUIT_RESET_SECONDS`. Enabling the feature without an endpoint,
  `INTERNAL_CLIENT_ID`, `PRIVATE_API_SECRET`, or with a schema version this SDK
  release cannot speak **fails at startup**, so a half-configured guard never
  serves traffic.
- **Public exports** — `API_KEY_HEADER`, `ApiKeyIntrospectionError`,
  `ApiKeyQuotaExceededError`, and `derive_api_key_introspection_url`.
- **`AuthDeps.get_current_active_writer`** — the JWT writer dependency, built by the
  single `build_auth_deps()` call alongside the existing authenticated/admin/superuser
  members. Requires a minimum role of `WRITER`, so `WRITER`/`ADMIN`/`SUPERADMIN` pass
  and `USER`/`READER` receive the unchanged `403 "The user doesn't have enough
  privileges"` response.
- **`audit_api_key_routes(app, bare_dependency=..., exempt_paths=...)`** — walks a
  built `FastAPI` app's routes and reports any that depend directly on the bare
  `get_current_api_key_principal` instead of a role-capped dependency
  (`require_api_key_role(...)`'s output). Depending on the bare dependency alone
  grants no capability, but a route wired to it directly is a wiring mistake this
  catches at test time (§3.3.1). Returns `BareApiKeyDependency(path, methods)`
  findings; an explicit `exempt_paths` allowlist covers intentional read-only
  routes (e.g. a `/verify`-style endpoint).

### Changed

- **All JWT role guards now authorize through the `auth-sdk-m8` policy helpers.**
  `get_current_active_writer`/`_admin` delegate the hierarchy to
  `has_minimum_role()` (replacing the local `RoleType.is_valid_role_auth()` call), so
  the role ordering exists only in the SDK and the two guards cannot drift.

### Security

- **`get_current_active_writer`/`_admin`/`_superuser` never answer from the positive
  revocation cache (`REV-CACHE-01`, 3.5.4).** They now resolve the token through a
  dedicated fresh-only path (`RemoteRevocationClient.is_revoked(..., bypass_cache=True)`)
  instead of the shared `get_current_user` dependency, so the first role-sensitive
  request after a revocation commits always observes the new state. The short-TTL
  positive cache (`REVOCATION_CACHE_TTL_SECONDS`) now serves only the general
  authenticated tier (`CurrentUser`/`get_current_user`); a bypassed lookup still
  refreshes the shared cache entry so the general tier benefits from it too.
- **`get_current_active_superuser` now requires canonical dual evidence.** It delegates
  to the SDK's `has_superuser_privileges()`, which demands `role == SUPERADMIN` **and**
  `is_superuser=True` together. Previously the guard checked the `is_superuser` flag and
  the role in two separate steps; the flag is no longer sufficient evidence on its own at
  any step. A token whose claims disagree (e.g. `is_superuser=true` with a lower role) is
  already rejected at validation by the SDK 3.0.0 model invariant — this guard-level check
  is defense in depth for a principal that reaches the dependency inconsistent.
- **No role guard consults `is_superuser` for a role threshold.** The writer and admin
  dependencies are pure role checks, so a stray `is_superuser=true` can never bypass them.
- **An API key never grants administrative or superuser authority.** No
  `get_current_api_key_admin`/`_superuser` dependency exists and no setting creates
  one — `require_api_key_role()` raises `ApiKeyCapabilityCeilingError` at wiring time
  for any role above `WRITER`. An owner's `ADMIN`/`SUPERADMIN` role grants an API-key
  request nothing beyond writer-level capability, and `is_superuser` on the principal
  is evidence about the owner's record, never authority. (Earlier drafts of this work
  described a remote `_superuser` specialization disabled behind a per-deployment
  opt-in; it is **removed**, not disabled-by-default.)
- **The API-key path is fail-closed with no configurable escape.** It never reads
  `ACCESS_REVOCATION_FAILURE_MODE`, whose `fail_open` value must not exist here: an
  issuer outage, timeout, open circuit, shed request, oversized/malformed response,
  unknown schema version, or an audience mismatch always denies with `503`. There is
  no fallback to a cached principal, a locally stored role, or bare key validity.
- **No positive principal caching.** Every capability-bearing request introspects the
  issuer; only HTTP connection pooling is reused. `auth_generation` on the response is
  evidence for the current decision, never authorization to reuse the principal later.
- **No post-transmission retries.** Introspection consumes the key's quota, so only a
  failure known to precede transmission (connection establishment) is retried once. A
  read timeout or `5xx` is never replayed, since that could double-charge the owner.
- **The raw key is confined to the outbound payload.** It is a `SecretStr` in every
  model, and the request body is built explicitly at the transmission point rather
  than serialized generically (which would send the mask). It never appears in the
  URL, query, logs, traces, metrics, exception text, or model `repr`. Redirects are
  disabled so the key cannot be replayed to an unauthenticated host.
- **Denials carry no owner-state oracle.** An unknown, revoked, or expired key and
  every missing/inactive/inconsistent-owner cause share the single generic
  `401 Invalid or expired API key`, identical to the response for no key at all.

---

## [3.3.0] — 2026-07-02 · legacy consumer private-auth is development-only (item 11.2b) + supply-chain hardening (11.6/11.7/11.8)

> **MINOR — security remediation, no public API removed.** The only runtime behaviour change
> is a new fail-closed boot check: a production/strict consumer (`ENVIRONMENT=production` or
> `STRICT_PRODUCTION_MODE=true`) that still runs legacy single-shared-secret private auth
> (`INTROSPECTION_URL` set, `INTERNAL_CLIENT_ID` unset) now raises at settings construction.
> Such a consumer already could not authenticate against a hardened `fa-auth-m8` issuer
> (item 11.2a retired the shared-secret fallback), so this converts a latent deployment fault
> into an explicit error rather than changing any working configuration. Local/development is
> unaffected. `auth-sdk-m8` floor raised to `>=2.1.1,<3.0.0` (carries the SDK's latest
> dependency/CI maintenance release; no new SDK API is required).

### Security

- **Legacy single-shared-secret private-auth mode is now development-only (OWASP remediation
  item 11.2b).** `ConsumerServiceSettings` gained a `model_validator` that fails settings
  construction when a production/strict consumer (`ENVIRONMENT=production` or
  `STRICT_PRODUCTION_MODE=true`) has `INTROSPECTION_URL` configured but no
  `INTERNAL_CLIENT_ID`. `fa-auth-m8` has retired the issuer's legacy single-shared-secret
  private-API fallback (item 11.2a), so a production/strict consumer left in legacy
  token-only mode is guaranteed to fail against a hardened issuer — this turns that latent
  deployment fault into an explicit, fail-closed boot error. Legacy mode remains valid for
  local/development.
- **Coherent per-consumer private-auth group validation.** The same validator now rejects
  (in every environment) `SERVICE_TOKEN_EXCHANGE_ENABLED=true` without `INTERNAL_CLIENT_ID`
  (exchange has no identity to present and would silently downgrade to legacy) and
  `INTERNAL_CLIENT_ID` set without `PRIVATE_API_SECRET` (per-consumer mode needs its
  bootstrap secret). No validation message echoes a secret value.
- **PyPI Trusted Publishing is now the sole publish mechanism (item 11.6).** The long-lived
  `PYPI_API_TOKEN` secret was removed from `PiPy.yml`; the release job publishes via OIDC
  (`id-token: write`) into a protected `pypi` environment. No API token is stored in the repo
  or referenced by any workflow.
- **CI policy tests (item 11.7).** New `tests/test_ci_policy.py` asserts the supply-chain
  posture in CI: no `PYPI_API_TOKEN` reference, `id-token: write` present, the protected
  `pypi` environment is used, the duplicate `ci.yml` is gone, the secret-scan job is present,
  every action is SHA-pinned in both workflows, and key runtime packages are pinned in
  `constraints-all.txt`.
- **Locked dependency constraints (item 11.8).** `constraints.txt` and `constraints-all.txt`
  are generated via `pip-compile` from public PyPI only (no custom index), giving CI a
  reproducible, fully-pinned install closure.

### Changed

- CI workflows consolidated — the secret-scan job was absorbed into `CI.yaml` and the
  duplicate `ci.yml` removed; dependabot SHA bumps for `checkout`, `setup-python`,
  `sbom-action`, `codecov-action`, and `gitleaks-action` applied across both workflows.
- `COMPAT_MATRIX` gains a `3.3` entry (`auth-sdk-m8 >=2.1.0,<3.0.0`, unchanged floor).

### Docs

- README *Per-consumer internal auth* section and the defaults-by-layer table now document
  that legacy mode is development-only and fatal under production/strict; removed wording
  that implied the issuer still offers a shared-secret fallback. Compatibility table updated
  with the `3.1.0`–`3.3.0` rows.

---

## [3.2.0] — 2026-06-28 · ungated `/health` constant liveness body (item 9.4 Design B)

> **MINOR — additive, backward-compatible.** The only behaviour change is in the ungated
> `/health` response: callers without a valid `HEALTH_DETAIL_CREDENTIAL` now always
> receive `200 {"status":"ok"}` instead of the real aggregate status. Callers that
> already present the credential are unaffected — they still get the real status, per-check
> detail, and the 503 HTTP code when checks fail. `auth-sdk-m8` floor unchanged at
> `>=2.1.0,<3.0.0`.

### Changed

- **Ungated `/health` body is now a constant liveness response (item 9.4 Design B).**
  Callers without a valid `HEALTH_DETAIL_CREDENTIAL` (or `detail_public=True`) always
  receive `200 {"status":"ok"}`, regardless of the real aggregate health. Previously the
  ungated branch returned `{"status": overall.value}`, which leaked `degraded` — a
  public attack-timing oracle that signals when fail-open degradation is active.

  Health checks are **not run** for ungated requests (pure liveness, no dependency
  probing); caching is unaffected for credentialed callers. Credentialed callers
  (valid `X-Internal-Token` matching `HEALTH_DETAIL_CREDENTIAL`, or `detail_public=True`)
  continue to receive the real aggregate status, the per-check body, and the correct
  HTTP status code (200 or 503).

- **README `Health Detail Gating` section updated** to document the constant ungated
  body and the Design B rationale; the defaults-by-layer table row for
  `HEALTH_DETAIL_CREDENTIAL` updated accordingly.

---

## [3.1.0] — 2026-06-24/25 · consumer-side post-1.0 remediation (9.1 / 5.5 / 7.x.1 / 9.2 / 10.1) + event-stream 9.1 follow-on

> **MINOR — additive, backward-compatible.** Default behaviour is unchanged: a consumer
> with none of the new settings set keeps the legacy single `PRIVATE_API_SECRET`
> (`X-Internal-Token`) posture and the existing fail-closed revocation path. The post-1.0
> breaking removals (retiring the shared `PRIVATE_API_SECRET` model) remain **deferred** —
> `fastapi-m8 3.0.0` / `auth-sdk-m8 2.0.1` are not yet consumed by any live issuer/consumer
> stack, so this remediation wave folds into a minor rather than forcing a new major.
> Requires `auth-sdk-m8 >= 2.1.0, < 3.0.0` (floor raised from 2.0.1 by the event-stream
> follow-on item — `auth_provider` on `AuthEventStreamClient` landed in SDK 2.1.0).

### Added

- **Per-consumer credentials & short-TTL service tokens — consumer side (item 9.1).** New
  `fastapi_m8._internal_auth` with `build_internal_auth(settings)` selecting one of three
  modes purely by config:
  - **legacy** (`INTERNAL_CLIENT_ID` unset) — single `X-Internal-Token`, as before;
  - **bootstrap** (`INTERNAL_CLIENT_ID` set) — per-consumer `X-Internal-Client` +
    `X-Internal-Token` on every private call;
  - **service token** (`+ SERVICE_TOKEN_EXCHANGE_ENABLED`) — exchange the bootstrap
    credential at `{issuer}/private/v1/service-token` for a short-TTL `Authorization:
    Bearer` token, refreshed before `exp` and re-exchanged once on a `401`.

  `RemoteRevocationClient` now attaches the provider's headers per request (with a single
  401 re-exchange retry) instead of baking `X-Internal-Token` in at construction. New
  public exports: `build_internal_auth`, `InternalAuthProvider`,
  `ServiceTokenInternalAuth`, `derive_service_token_url`. New settings:
  `INTERNAL_CLIENT_ID`, `SERVICE_TOKEN_EXCHANGE_ENABLED`, `SERVICE_TOKEN_SCOPES`,
  `SERVICE_TOKEN_REFRESH_LEEWAY_SECONDS`.
- **Revocation degradation observability (item 5.5).** New
  `revocation_check_failures_total{mode}` counter and a loud `security.revocation_fail_open`
  log line: a `fail_open` opt-out is now surfaced as a conscious availability-over-safety
  decision, never silent. Consumer-side degradation matrix tested end-to-end
  (`fail_closed` → 503, `fail_open` → token accepted) through `get_current_user`.
- **`SECURITY.md` (item 9.2).** New consumer-scoped security doc cross-referencing
  `auth-sdk-m8`'s canonical "Service identity and mTLS" pattern for multi-host deployments,
  plus a vulnerability-reporting section.

### Changed

- **`build_event_stream_client` routes through `build_internal_auth` (item 9.1 event-stream
  follow-on, 2026-06-25).** The SSE stream now authenticates via the same
  `InternalAuthProvider` the revocation client uses, selected purely by config (legacy /
  bootstrap / service-token). The factory always passes `auth_provider` to
  `AuthEventStreamClient`, which owns the provider lifecycle and closes it on `stop()`.
  Consumer settings are unchanged; the only external requirement change is the SDK floor
  bump to `>=2.1.0`.
- **`auth-sdk-m8` floor raised to `>=2.1.0`** (was `>=2.0.1`). `2.1.0` ships the
  `auth_provider` parameter on `AuthEventStreamClient` and the framework-agnostic
  `auth_sdk_m8.security.internal_auth` module. The `<3.0.0` ceiling is unchanged.
- **README (item 10.1).** New *Per-consumer internal auth* subsection and a *Defaults by
  layer (consumer)* table documenting the consumer column (auto-run config-health,
  `ALLOWED_HOSTS` inheritance, `METRICS_SCRAPE_CREDENTIAL`, `_FILE` inheritance,
  `ACCESS_REVOCATION_FAILURE_MODE`). Event-stream section updated to note the shared
  credential provider.
- **Event-signing rollout flags surfaced for consumers (item 7.x.1).** `.env.example`
  documents `EVENT_SIGNING_ENABLED` / `EVENT_SIGNING_ACCEPT_UNSIGNED` and their strict
  config-health gate (fatal under `STRICT_PRODUCTION_MODE`; `ACCEPT_UNSIGNED` also fatal
  under `ENVIRONMENT=production`). The gate is auto-run via `create_app`; a consumer-side
  test asserts it fires. `.env.example` also gains the new 9.1 vars and
  `REVOCATION_CACHE_TTL_SECONDS`.
- `COMPAT_MATRIX` `3.1` entry updated to `auth-sdk-m8 >=2.1.0,<3.0.0` (reflects the
  event-stream `auth_provider` requirement).

---

## [3.0.0] — 2026-06-23 · auth-sdk-m8 2.0.0 alignment — single-mount `/ping` + SDK major floor

> **MAJOR.** Two independent breaking changes, either of which alone forces this bump:
> (1) `mount_service_meta` single-mounts `/ping` at the effective prefix — callers that
> relied on a bare root `/ping` when a prefix is configured must switch container/sidecar
> probes to `{API_PREFIX}/ping`; (2) the **required** `auth-sdk-m8` floor crosses a major
> (`<2.0.0` → `>=2.0.1,<3.0.0`), which removed deprecated SDK APIs — `pip install -U
> fastapi-m8` now force-upgrades the SDK across that major. (Supersedes the never-released
> 2.2.0 label: the same work, correctly versioned as a major.)

### ⚠️ Breaking change — `/ping` is now single-mount

`auth-sdk-m8 2.0.0` removed the dual-mount behaviour introduced in 1.5.0. When `API_PREFIX`
is set (the normal consumer case), `/ping` is now mounted **only** at `{API_PREFIX}/ping`
(e.g. `/api/ping`). The root `/ping` no longer exists when a prefix is configured.

- **What was true in 2.1.x:** root `GET /ping` always returned 200 regardless of
  `API_PREFIX`; additionally `GET {API_PREFIX}/ping` was mounted (schema-hidden copy).
- **What is true in 3.0.x:** only `GET {API_PREFIX}/ping` exists when a prefix is set;
  only `GET /ping` (root) when no prefix is set. The single mount is **always in the
  OpenAPI schema** — it is no longer hidden.
- **Action required:** update container `livenessProbe` / sidecar healthcheck URLs from
  `/ping` → `{API_PREFIX}/ping` (e.g. `/api/ping`). No Python code change is needed.

### Changed

- **Requires `auth-sdk-m8 >= 2.0.1, < 3.0.0`** (was `>= 1.5.0, < 2.0.0`). The
  dependency floor, `COMPAT_MATRIX` `3.0` entry, and `pyproject.toml` pin are updated.
  auth-sdk-m8 2.0.0 also ships `ConsumerScope` / `ConsumerCredential` /
  `ConsumerCredentialRegistry` / `make_consumer_authorizer` (Phase 9.1) and the
  `SECURITY.md` mTLS guidance (Phase 9.2) — available to consumers via the SDK without
  any fastapi-m8 code change.

### Why the floor is a **major** — auth-sdk-m8 2.0.0 dropped deprecated APIs

auth-sdk-m8 2.0.0 is a major because it **removes** every previously-deprecated
surface. fastapi-m8 was never coupled to any of them, so no consumer-facing code,
import, or setting changes here — the full suite is green at 100 % against the SDK
2.0.0 final. The removals, and why fastapi-m8 is already clear of each:

- **Redis Pub/Sub event bus** (`auth_sdk_m8.redis_events`: `EventBus` /
  `EventPublisher` / `EventSubscriber`). fastapi-m8 consumes auth events over the
  **fa-auth SSE bridge** (`auth_sdk_m8.events.AuthEventStreamClient`, re-exported as
  `build_event_stream_client` / `AuthEventStreamClient` since 1.4.0), never the
  Redis bus. The retained signing helpers moved to `auth_sdk_m8.events._signing`
  (wire format unchanged); fastapi-m8 does not import them directly.
- **`ComSecurityHelper.decode_access_token`** + `LEGACY_ACCESS_TOKEN_VALIDATION_CONFIG`.
  fastapi-m8 validates tokens through `build_auth_deps()` → `build_access_validator`
  (`TokenValidator`), the non-deprecated path.
- **`TOKEN_ALGORITHM`** knob. `ConsumerServiceSettings` exposes `ACCESS_TOKEN_ALGORITHM`
  directly (RS256 default); the deprecated seeding knob was never surfaced.
- **Module-level `settings_customise_sources()`**. The `_FILE`/Vault source ordering
  comes from the retained `CommonSettings.settings_customise_sources` **classmethod**
  that `ConsumerServiceSettings` inherits — unchanged and still regression-tested.

### Security — floor is `>= 2.0.1` to carry the `pydantic-settings` fix

The required `auth-sdk-m8` floor is **`>= 2.0.1`** (not `2.0.0`). auth-sdk-m8 2.0.1
raised its `[config]` `pydantic-settings` floor `>= 2.14.1` → `>= 2.14.2`, the patch
that hardens pydantic-settings' nested-secrets source against symlink escape/loop
traversal. fastapi-m8 does **not** import `pydantic_settings` directly — it inherits
`CommonSettings` (a `BaseSettings`) from `auth-sdk-m8[config]`, so the fix arrives
transitively through this floor bump. No separate `pydantic-settings` pin is added
here: the SDK's `[config]` extra owns that dependency, and duplicating the pin would
fork a single source of truth.

---

## [2.1.0] — 2026-06-19 · Security-remediation hardening + proxy-routable `{API_PREFIX}/ping`

> **Requires `auth-sdk-m8 >= 1.5.0`** — `mount_service_meta` dual-mounts `/ping`.

### Added

- **Proxy-routable `/ping`** picked up from `auth-sdk-m8 1.5.0`. `mount_service_meta`
  now dual-mounts the liveness probe: the unchanged root `GET /ping` **plus** a
  `GET {API_PREFIX}/ping` copy. `create_app` already passes `prefix=API_PREFIX`, so
  the prefixed probe appears automatically with **no call-site change** — liveness
  now resolves behind a prefix-routing reverse proxy (Traefik forwards only
  `PathPrefix({API_PREFIX})`, so the root-only `/ping` previously 404'd at the
  gateway while `{API_PREFIX}/meta` resolved). The prefixed copy is
  `include_in_schema=False`, so OpenAPI still carries a single `ping` operation.
- **`_FILE` secret mounts for consumers** (security remediation 6.1). Documented and
  regression-tested that `ConsumerServiceSettings` inherits the Docker/K8s
  `<FIELD>_FILE` convention from `auth-sdk-m8`'s `CommonSettings` — no consumer code
  change. Any secret can be mounted from a file via `<FIELD>_FILE` (e.g.
  `DB_PASSWORD_FILE`, `PRIVATE_API_SECRET_FILE`, `METRICS_SCRAPE_CREDENTIAL_FILE`)
  pointing under `/run/secrets/*`, so the production overlay keeps plaintext secrets
  out of env files. The mount outranks plaintext `.env`/env values but not explicit
  constructor kwargs; a missing file fails closed at construction; file-sourced
  `SecretStr` values stay masked in `repr`. Coverage spans consumer-declared
  (`METRICS_SCRAPE_CREDENTIAL`), `ConsumerAuthMixin` (`PRIVATE_API_SECRET`), and
  `CommonSettings` (`DB_PASSWORD`) fields.
- **Revocation-cache observability** (security remediation 7.x.2). The consumer-side
  JTI revocation cache now emits best-effort Prometheus metrics on the shared
  `auth-sdk-m8[observability]` registry: `revocation_cache_lookups_total{result="hit"|"miss"}`
  and a `revocation_cache_ttl_seconds` gauge for the configured stale-window TTL. Emission
  is zero-cost when observability is disabled or the extra is absent. Metrics carry **no
  JTI, user ID, or secret** as a label or value, and cache construction logs the TTL only
  (never the introspection URL or secret) — satisfying the "keys/secrets are never logged"
  acceptance criterion. The SDK owns the event-stream signals (connected/gap/reconnect);
  this is the consumer cache hit/miss + TTL side.
- `create_app` now **auto-runs the shared `check_config_health()`** (from
  `auth_sdk_m8.core.config`) as an internal startup validator, **prepended** to any
  caller-provided `startup_validators`. It runs inside the lifespan (not at import time),
  so a fatal misconfiguration (e.g. production `localhost` CORS origins, a wildcard
  `ALLOWED_HOSTS` under strict mode) aborts startup with `ConfigurationError` **before**
  user validators run and before the service is marked ready. Consumers now get the same
  production safety checks the auth service already runs, automatically.

### Changed

- **Requires `auth-sdk-m8 >= 1.5.0`** (was `>= 1.4.0`). The dependency floor and the
  `COMPAT_MATRIX` `2.1` entry are bumped so the dual-mounted `{API_PREFIX}/ping` is
  guaranteed present; on `auth-sdk-m8 1.4.0` only the root `/ping` exists.
- `ALLOWED_HOSTS` is no longer redefined on `ConsumerServiceSettings` — it is inherited
  from `CommonSettings` (auth-sdk-m8), the single source of truth. The default is now
  `None` (unset) rather than `[]`; both are falsy, so `TrustedHostMiddleware` is still
  skipped when unset. Production/strict gating lives in `check_config_health`.

---

## [2.0.0] — 2026-06-16 · Auto-mounted `/meta` + `/ping`; required service metadata

> **Requires `auth-sdk-m8 >= 1.4.0`** — uses `mount_service_meta` + `ServiceMeta` from the SDK.

**BREAKING.** `create_app` now auto-mounts the standard m8 service triad alongside `/health`:

- `GET {API_PREFIX}/meta` — static, cacheable `ServiceMeta` (service/version/contract) read by
  clients pre-auth to assert compatibility. No duplicate route logic — it calls auth-sdk-m8's
  `mount_service_meta`.
- `GET /ping` — prefix-independent, dependency-free liveness (`{"status": "ok"}`).

### Added

- `ConsumerServiceSettings` gains `SERVICE_VERSION`, `CONTRACT_VERSION`, `CONTRACT_RANGE`
  (**required**), plus `API_VERSION` (default `v1`) and `CONTRACT_NAME` (defaults to
  `PROJECT_NAME`), and a `build_service_meta()` helper. Every consumer now **fails closed at
  boot** if it doesn't declare its service/contract identity.

### Changed

- `_openapi_config` falls back to `settings.SERVICE_VERSION` (single source of truth) instead of
  the previous `"0.0.0"` literal when `service_version` isn't passed to `create_app`.
- `auth-sdk-m8` dependency bumped to `>=1.4.0,<2.0.0`; compat matrix adds the `2.0` row.

### Migration

Every consumer must set `SERVICE_VERSION`, `CONTRACT_VERSION`, and `CONTRACT_RANGE` (e.g. in
`.env` / `.env.example`) before it will boot. Point container **liveness** probes at `/ping` and
**readiness** probes at `{API_PREFIX}/health/`.

---

## [1.6.0] — 2026-06-13 · Track auth-sdk-m8 1.3.0; expose `CurrentUser.tenant_id`

> **Requires `auth-sdk-m8 >= 1.3.0`** — picks up the optional `tenant_id` claim added to the
> token payload (`TokenAccessData`/`TokenUserData`) and to `UserModel`. No logic change in
> `fastapi-m8`: `_build_active_user` already forwards every payload field into `UserModel`, so
> the new claim flows through to `CurrentUser.tenant_id` automatically.

### Changed

- `auth-sdk-m8` pin → `>=1.3.0,<2.0.0`; `COMPAT_MATRIX` gains a `1.6` entry for the same range.
  Services injecting `auth.CurrentUser` now see `current_user.tenant_id` populated (a `UUID`)
  whenever the issuing token carries the claim, and `None` for untenanted/legacy tokens.

### Added

- `test_deps`: passthrough assertions pinning the contract that `_build_active_user` forwards
  `tenant_id` — a token carrying the claim yields a `UserModel` whose `.tenant_id` is the
  expected `UUID`; a token without it yields `None`.

---

## [1.5.0] — 2026-06-12 · Track auth-sdk-m8 1.2.1 tiered security headers; HSTS/CSP opt-in

> **Requires `auth-sdk-m8 >= 1.2.1`** — picks up the tiered response-header model. The
> always-on subset (`X-Content-Type-Options`, `X-Frame-Options`) and the production-gated
> subset (`Referrer-Policy`, `Permissions-Policy`) are unchanged; **HSTS and CSP are now
> express opt-in** instead of being inferred from the production gate.

### Changed

- `auth-sdk-m8` pin → `>=1.2.1,<2.0.0`; `COMPAT_MATRIX` gains a `1.5` entry for the same
  range. `create_app` keeps wiring `add_security_headers_middleware`; the tier change lives
  in the shared SDK so `fa-auth-m8` and every consumer move together.
- `ConsumerServiceSettings` inherits two new knobs from `CommonSettings`: `HSTS_ENABLED`
  and `CONTENT_SECURITY_POLICY_ENABLED` (both default `False`). No service redeclares them.
- README **Response Security Headers** section rewritten as a three-tier table with the
  opt-in rationale; security-header tests rewritten for the tiered model (local always-on
  subset, local HSTS/CSP hard-block even when opted in, production-without-opt-in, full
  opt-in, opt-in decoupled from the production gate on `staging`, master-switch suppression,
  `HSTS_MAX_AGE=0`, `includeSubDomains` off, custom CSP).

### ⚠️ Behaviour change

HSTS and CSP, emitted automatically in production by `fastapi-m8 1.3.0`–`1.4.0`, are now
**off until explicitly enabled** and are **never emitted when `ENVIRONMENT=local`** even
when opted in — preventing a production-configured build run on localhost from poisoning the
host's HSTS cache. To restore the previous production behaviour:

```ini
HSTS_ENABLED=true
CONTENT_SECURITY_POLICY_ENABLED=true
```

---

## [1.4.0] — 2026-06-11 · Auth event-stream consumer surface (SC)

> **Requires `auth-sdk-m8 >= 1.2.0`** — additive: ships the `events/` SSE client package.
> Consumers need no changes until they opt into the stream.

### Added

- `build_event_stream_client(settings, on_event=…, on_gap=…)` — convenience factory that
  constructs the SDK's `AuthEventStreamClient` straight from a `ConsumerServiceSettings`
  instance (derives the SSE stream URL from `INTROSPECTION_URL`, unwraps
  `PRIVATE_API_SECRET` / `EVENT_SIGNING_KEY`), so services wire the fa-auth event-stream
  bridge in their lifespan without touching SDK internals.
- Re-exports on the package root: `AuthEventStreamClient`, `AuthStreamEvent`,
  `derive_stream_url`.
- `EVENT_STREAM_CONNECT_TIMEOUT` (default `5`) and `EVENT_STREAM_READ_TIMEOUT`
  (default `60`) settings on `ConsumerServiceSettings` — client-side timeouts for the
  stream; keep the read timeout above fa-auth's heartbeat interval. Explicit factory args
  still override them.

### Changed

- `auth-sdk-m8` pin → `>=1.2.0,<2.0.0` and the `events` extra is now required;
  `COMPAT_MATRIX` gains a `1.4` entry for the same range.

### Fixed

- `.env.example` / README: replaced the stale `change-me-event-signing-32-chars`
  placeholder with the DEV-ONLY convention fa-auth uses
  (`DEV-ONLY-do-not-use-event-signing-key-Aa1!`); event-signing docs reframed around the
  SSE bridge (HMAC verification of stream payloads) rather than the deprecated Redis bus.

### Notes

- The stream is a **best-effort cache accelerator**, not the revocation authority — the JTI
  blacklist behind `INTROSPECTION_URL` remains source of truth. Stream loss is non-fatal.

---

## [1.3.0] — 2026-06-10 · Delegate security-header layer to auth-sdk-m8 1.1.0 (N2)

### Changed

- Response-hardening middleware moved into `auth-sdk-m8`
  (`auth_sdk_m8.security.headers.add_security_headers_middleware`); `create_app` now wires
  the shared SDK implementation so the auth provider and all consumers use one layer (N2).
  Emitted headers and behaviour are unchanged.
- The six header knobs (`SECURITY_HEADERS_ENABLED`, `HSTS_MAX_AGE`,
  `HSTS_INCLUDE_SUBDOMAINS`, `CONTENT_SECURITY_POLICY`, `REFERRER_POLICY`,
  `PERMISSIONS_POLICY`) are now inherited from `CommonSettings` instead of redeclared on
  `ConsumerServiceSettings`. Same names and defaults — no env/migration changes.
- Requires `auth-sdk-m8>=1.1.0`.

---

## [1.2.0] — 2026-06-06 · Consume auth-sdk-m8 1.0.0 secure-by-default signing & binding (F1/F2)

> **Requires `auth-sdk-m8 >= 1.0.0`** — a breaking release: default access-token algorithm
> is now **RS256** and **strict `iss`/`aud` binding** is enforced. Review opt-outs below.

### Security

- Factory-built apps inherit secure-by-default validation (F1/F2): `build_auth_deps()`
  passes the full settings object to `build_access_validator()`, which reads
  `ACCESS_TOKEN_ALGORITHM`, `TOKEN_ISSUER`/`TOKEN_AUDIENCE`, `TOKEN_STRICT_VALIDATION` and
  `JWKS_URI`. Result: RS256 validation (JWKS-resolved when `JWKS_URI` is set) and
  wrong-`aud`/wrong-`iss` rejection out of the box.
- Effective posture logged at build time (`auth.validation algorithm=… strict=… jwks=…
  iss=… aud=… role=…`), mirroring `revocation.mode`.

### Changed

- `auth-sdk-m8` pin → `>=1.0.0,<2.0.0`; `COMPAT_MATRIX` gains a `1.2` entry for the same range.

### Migration

- Strict binding is on by default — settings **fail closed at boot** unless both
  `TOKEN_ISSUER` and `TOKEN_AUDIENCE` are set. Opt out with `TOKEN_STRICT_VALIDATION=false`.
- RS256 is the default — provide `ACCESS_PUBLIC_KEY_FILE` (or `JWKS_URI`). Shared-secret
  signing must opt back in via `ACCESS_TOKEN_ALGORITHM=HS256` + `ACCESS_SECRET_KEY`.
- Event-bus signing is on by default — `EVENT_SIGNING_KEY` required at boot unless
  `EVENT_SIGNING_ENABLED=false`. See the
  [auth-sdk-m8 1.0.0 migration guide](../auth-sdk-m8/CHANGELOG.md).
- `.env.example` and README aligned with the new defaults/opt-outs.

---

## [1.1.4] — 2026-06-06 · Security hardening (fail-closed default, TrustedHostMiddleware, production docs gating)

### Security

- `RemoteRevocationClient` now defaults to `fail_closed=True` (F6) — previously always
  `fail_closed=False`, silently letting revoked tokens through on network errors. Opt out
  with `ACCESS_REVOCATION_FAILURE_MODE=fail_open`.
- `TrustedHostMiddleware` registered when `ALLOWED_HOSTS` is set (F8) — non-allowlisted
  `Host` headers get HTTP 400. `testserver` is auto-allowed in non-production. Empty
  (default) = permissive dev mode.
- Production docs gating (F5) — `openapi_url`/`docs_url`/`redoc_url` use
  `settings.effective_set_*` (from `auth-sdk-m8 ≥ 0.7.3`), disabling all three doc endpoints
  when `ENVIRONMENT=production` and `SERVE_DOCS_IN_PRODUCTION` is unset.

### Changed

- `auth-sdk-m8` pin → `>=0.7.3` (for `effective_set_*` + `SERVE_DOCS_IN_PRODUCTION`).
- `_version.py` realigned to `1.1.4` (was stale at `1.1.2` after the 1.1.3 patch).

---

## [1.1.3] — 2026-06-05 · Shell script permissions

### Fixed

- `fastapi_m8/scripts/docker_start.sh` was stored as `100644`; the missing execute bit
  caused `Permission denied` on `core.filemode=false` hosts (WSL2, Windows, some CI).
  Fixed via `git update-index --chmod=+x`.

---

## [1.1.2] — 2026-06-03 · Metrics initialisation + tagless-route fix

### Fixed

- `_add_metrics_middleware` now calls `auth_sdk_m8.observability.metrics.setup()` before
  adding `MetricsMiddleware` — previously `_m` stayed `None`, so every request was a no-op
  and `/metrics` returned empty.
- `generate_unique_id_function` no longer raises `IndexError` on tagless routes
  (e.g. `include_in_schema=False`); the route name is used as the prefix when no tags exist.

---

## [1.1.0] — 2026-06-03 · Secure-by-default revocation + API cleanup

### Security

- `build_auth_deps` reads `ACCESS_REVOCATION_FAILURE_MODE` and passes `fail_closed=` to
  `RemoteRevocationClient` (previously hard-wired to fail-open). Effective mode logged at
  INFO on startup; a WARNING is emitted per request denied for unverifiable revocation.
  Default posture is now `fail_closed` (requires `auth-sdk-m8>=0.7.1`). Opt out with
  `ACCESS_REVOCATION_FAILURE_MODE=fail_open`; tighten with `AUTH_STRICT_MODE=true`.

### Changed

- `create_app` now takes `HealthConfig` / `AppLifecycle` dataclasses instead of flat
  keyword args. This was the actual shipped 1.0.0 API — the 1.0.x README documented a
  signature that crashed at import.

  ```python
  # Before (1.0.x README — never worked)
  app = create_app(
      settings, router, auth_deps=auth, db_engine=engine, health_checks=[check]
  )
  # After (1.1.x — matches the code)
  from fastapi_m8 import AppLifecycle, HealthConfig

  app = create_app(
      settings,
      router,
      health=HealthConfig(checks=[check]),
      lifecycle=AppLifecycle(auth_deps=auth, db_engine=engine),
  )
  ```

- `auth-sdk-m8` pin → `>=0.7.1,<0.8.0` (lazy-redis + revocation default fix).
- `redis` dropped from core deps (eager-import workaround fixed in auth-sdk-m8 0.7.1).
- `COMPAT_MATRIX["1.1"]` added so the compat guard checks the correct range.

### Removed

- Dead `is_in_grace` / `STARTUP_GRACE_SECONDS` startup-grace logic (`_health.py`), never
  wired into `create_app`, plus its 3 tests.

---

## [1.0.0] — 2026-05-26 · Initial release

### Added

- `create_app(settings, router, *, service_name, service_version, health, lifecycle)` —
  single-call factory wiring CORS, health endpoint, lifespan, and auth/DB teardown.
- `HealthConfig` and `AppLifecycle` dataclasses for health and lifecycle configuration.
- `ConsumerServiceSettings` — extends `CommonSettings` + `ConsumerAuthMixin` with
  service fields (`API_PREFIX`, `AUTH_PREFIX`, DB fields).
- `build_auth_deps(settings)` — builds `AuthDeps` (validator + revocation client +
  dependency factories).
- `create_db_engine(settings)` — SQLAlchemy wrapper with `session()` / `session_dep()`.
- `GET {API_PREFIX}/health/` — liveness/readiness endpoint with scrubbed detail mode.
- `fastapi-m8-prestart` — console script that waits for DB readiness before booting.
- Runtime compat guard (`_compat._assert_compat`) against the `auth-sdk-m8` range.
