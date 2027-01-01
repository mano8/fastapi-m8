"""Public typing contract tests (§5.2).

Complements the mypy CI gate (`mypy fastapi_m8`), which only checks the
*package's own* source. This proves the *public* surface a consumer imports —
exactly as `fastapi_m8/__init__.py`'s module docstring documents it — actually
type-checks too, so a renamed export, a stale docstring example, or a drifted
return type (e.g. an accidental `Any` leaking where `ApiKeyPrincipal` /
`UserModel` is expected, §3.12) fails a test instead of only surfacing at a
consumer's own mypy run.
"""

from __future__ import annotations

import importlib
import subprocess
import sys
from pathlib import Path

import pytest

import fastapi_m8

REPO_ROOT = Path(__file__).resolve().parents[1]

# Typed usage of the documented public surface — one function per docstring
# tier, using the exact names fastapi_m8/__init__.py's docstring shows.
_TYPING_SNIPPET = '''
from __future__ import annotations

from pathlib import Path

from fastapi import Depends, FastAPI, Response

from fastapi_m8 import (
    API_KEY_HEADER,
    CAPABILITIES,
    REGISTRY,
    ApiKeyIntrospectionError,
    ApiKeyQuotaExceededError,
    ApiKeyCapabilityCeilingError,
    ApiKeyPrincipal,
    AppLifecycle,
    AuthDeps,
    AuthEventStreamClient,
    AuthStreamEvent,
    BareApiKeyDependency,
    BaseController,
    COMPAT_MATRIX,
    ConfigurationError,
    ConsumerAuthenticationError,
    ConsumerCredential,
    ConsumerCredentialRegistry,
    ConsumerScopeError,
    ConsumerServiceSettings,
    DbEngine,
    HealthAggregatePolicy,
    HealthCheck,
    HealthCheckResult,
    HealthConfig,
    HealthStatus,
    INTERNAL_CLIENT_HEADER,
    INTERNAL_TOKEN_HEADER,
    MAX_DIGESTS_PER_CLIENT,
    InternalAuthProvider,
    ResponseMessage,
    ResponseModelBase,
    RoleType,
    ServiceTokenInternalAuth,
    TimestampMixin,
    UserModel,
    ValidationConstants,
    __version__,
    audit_api_key_routes,
    build_auth_deps,
    build_event_stream_client,
    build_internal_auth,
    build_service_client_guard,
    capabilities,
    create_app,
    create_async_app,
    create_db_engine,
    derive_api_key_introspection_url,
    derive_service_token_url,
    derive_stream_url,
    find_dotenv,
    has_minimum_role,
    has_superuser_privileges,
    make_internal_token_authorizer,
    make_scrape_credential_guard,
    render_metrics,
)
from fastapi_m8 import ServiceMeta
from fastapi_m8.config import SettingClass, number, seconds
from fastapi_m8.testing import AuditFinding, audit_settings, dotenv_lookup_disabled


def build(settings: ConsumerServiceSettings) -> AuthDeps:
    """build_auth_deps returns the documented AuthDeps type, not Any."""
    return build_auth_deps(settings)


def use_reader_guard(auth: AuthDeps, app: FastAPI) -> None:
    """The JWT reader dependency resolves to a typed UserModel (Phase 7)."""

    @app.get("/reader-thing")
    def route(user: UserModel = Depends(auth.get_current_active_reader)) -> dict:
        return {"role": user.role.value}


def use_require_role_factory(auth: AuthDeps, app: FastAPI) -> None:
    """require_role is typed as a factory returning a UserModel dependency."""
    dependency = auth.require_role(RoleType.READER)

    @app.get("/factory-thing")
    def route(user: UserModel = Depends(dependency)) -> dict:
        return {"role": user.role.value}


def use_writer_guard(auth: AuthDeps, app: FastAPI) -> None:
    """The JWT writer dependency resolves to a typed UserModel."""

    @app.get("/thing")
    def route(user: UserModel = Depends(auth.get_current_active_writer)) -> dict:
        return {"role": user.role.value}


def use_api_key_writer_guard(auth: AuthDeps, app: FastAPI) -> None:
    """The remote API-key writer dependency resolves to a typed ApiKeyPrincipal."""
    writer_dep = auth.get_current_api_key_writer
    if writer_dep is None:
        return

    @app.get("/api-thing")
    def route(principal: ApiKeyPrincipal = Depends(writer_dep)) -> dict:
        return {"role": principal.role.value, "mode": principal.access_mode.value}


def audit(app: FastAPI, auth: AuthDeps) -> list[BareApiKeyDependency]:
    """audit_api_key_routes requires a concrete Callable, not Optional."""
    bare_dep = auth.get_current_api_key_principal
    if bare_dep is None:
        return []
    return audit_api_key_routes(app, bare_dependency=bare_dep)


def use_role_predicates(user: UserModel) -> bool:
    """The re-exported authorization predicates keep their SDK signatures."""
    if has_superuser_privileges(user.role, user.is_superuser):
        return True
    return has_minimum_role(user.role, RoleType.WRITER)


def use_metrics_surface(app: FastAPI, credential: str | None) -> None:
    """render_metrics / REGISTRY / the scrape guard stay typed through the
    re-export."""
    guard = make_scrape_credential_guard(credential)

    @app.get("/metrics", dependencies=[Depends(guard)])
    def metrics() -> Response:
        payload, content_type = render_metrics()
        return Response(content=payload, media_type=content_type)

    list(REGISTRY.collect())


def use_service_client_guard(app: FastAPI, encoded: str) -> None:
    """The service-client guard and its re-exported registry stay typed."""
    credential: ConsumerCredential = ConsumerCredential.from_encoded(
        "media-worker", encoded, ("execute:ocr",)
    )
    registry = ConsumerCredentialRegistry([credential])
    guard = build_service_client_guard(registry, required_scopes=("execute:ocr",))

    @app.post("/execute")
    def route(client_id: str = Depends(guard)) -> dict[str, str]:
        return {"client": client_id, "header": INTERNAL_CLIENT_HEADER}

    errors: tuple[type[Exception], ...] = (
        ConsumerAuthenticationError,
        ConsumerScopeError,
    )
    assert INTERNAL_TOKEN_HEADER and errors
    max_digests: int = MAX_DIGESTS_PER_CLIENT
    assert max_digests == 2


def use_schema_and_model_primitives() -> tuple[str, bool]:
    """The schema/controller/model/constant primitives are real types, not Any."""
    dotenv: Path = find_dotenv()
    message: ResponseMessage = ResponseMessage(success=True, msg="ok")
    wrapper: ResponseModelBase = ResponseModelBase(success=True, data=None)
    controller: type[BaseController] = BaseController
    mixin: type[TimestampMixin] = TimestampMixin
    matched = ValidationConstants.KEY_REGEX.match(message.msg) is not None
    assert controller is not None and mixin is not None and wrapper.success
    return str(dotenv), matched


def use_health_detail_authorizer(secret: str | None) -> HealthConfig:
    """The built-in X-Internal-Token detail authorizer, composed explicitly."""
    return HealthConfig(detail_authorizer=make_internal_token_authorizer(secret))


def use_startup_error(exc: BaseException) -> bool:
    """create_app's fatal-configuration error is a RuntimeError subclass."""
    error: type[RuntimeError] = ConfigurationError
    return isinstance(exc, error)


def use_capability_ceiling(exc: BaseException) -> bool:
    """require_api_key_role's wiring error is a ValueError subclass."""
    error: type[ValueError] = ApiKeyCapabilityCeilingError
    return isinstance(exc, error)


def use_service_meta(settings: ConsumerServiceSettings) -> ServiceMeta:
    """build_service_meta returns a type a consumer can name."""
    return settings.build_service_meta()


def use_setting_classes() -> list[SettingClass]:
    """The markers are typed SettingClass factories."""
    return [number(1, 10), seconds(0, 60)]


def use_settings_audit(settings: type[ConsumerServiceSettings]) -> list[AuditFinding]:
    """The re-exported audit returns typed findings."""
    return audit_settings(settings, {})


def use_dotenv_stub() -> None:
    """The test helper is a context manager."""
    with dotenv_lookup_disabled():
        pass
'''


def test_the_typed_surface_needs_no_sdk_import() -> None:
    """A consumer names every type of the public API through fastapi_m8."""
    assert "auth_sdk_m8" not in _TYPING_SNIPPET


def test_documented_public_surface_type_checks(tmp_path: Path) -> None:
    """Every name the package docstring documents imports and type-checks."""
    snippet = tmp_path / "typing_probe.py"
    snippet.write_text(_TYPING_SNIPPET)
    result = subprocess.run(
        [sys.executable, "-m", "mypy", "--ignore-missing-imports", str(snippet)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_all_exports_resolve_to_real_objects() -> None:
    """__all__ names an object that actually exists on the package — no stale exports."""
    for name in fastapi_m8.__all__:
        assert hasattr(fastapi_m8, name), (
            f"{name!r} is listed in fastapi_m8.__all__ but is not importable"
        )


# Every reusable SDK primitive fastapi-m8 re-exports, mapped to the module it
# must come from. A consumer service imports these from fastapi_m8 and never
# from auth_sdk_m8, so a re-export that silently becomes a local wrapper — or
# quietly disappears — has to fail here rather than in three consumer repos.
_SDK_REEXPORTS: dict[str, str] = {
    "has_superuser_privileges": "auth_sdk_m8.authorization",
    "has_minimum_role": "auth_sdk_m8.authorization",
    "RoleType": "auth_sdk_m8.schemas.base",
    "BaseController": "auth_sdk_m8.controllers.base",
    "ResponseModelBase": "auth_sdk_m8.schemas.base",
    "ResponseMessage": "auth_sdk_m8.schemas.base",
    "ValidationConstants": "auth_sdk_m8.schemas.shared",
    "TimestampMixin": "auth_sdk_m8.models.shared",
    "UserModel": "auth_sdk_m8.schemas.user",
    "find_dotenv": "auth_sdk_m8.utils.paths",
    "REGISTRY": "auth_sdk_m8.observability.metrics",
    "make_scrape_credential_guard": "auth_sdk_m8.security.guards",
    "make_internal_token_authorizer": "auth_sdk_m8.security.guards",
    "ConfigurationError": "auth_sdk_m8.core.exceptions",
    "ApiKeyCapabilityCeilingError": "auth_sdk_m8.core.exceptions",
    "ApiKeyPrincipal": "auth_sdk_m8.schemas.api_key",
    "ServiceMeta": "auth_sdk_m8.schemas.meta",
    "ConsumerCredential": "auth_sdk_m8.security.consumer_auth",
    "ConsumerCredentialRegistry": "auth_sdk_m8.security.consumer_auth",
    "ConsumerAuthenticationError": "auth_sdk_m8.security.consumer_auth",
    "ConsumerScopeError": "auth_sdk_m8.security.consumer_auth",
    "INTERNAL_CLIENT_HEADER": "auth_sdk_m8.security.consumer_auth",
    "INTERNAL_TOKEN_HEADER": "auth_sdk_m8.security.consumer_auth",
    "MAX_DIGESTS_PER_CLIENT": "auth_sdk_m8.security.consumer_auth",
}


# The two re-exports A31 made lazy. They live behind fastapi_m8.__getattr__ so
# a no-extras install can import the package; everything below proves that the
# laziness is invisible to a consumer that *has* the [db] extra.
_LAZY_DB_REEXPORTS = ("BaseController", "TimestampMixin")


@pytest.mark.parametrize("name", _LAZY_DB_REEXPORTS)
def test_lazy_db_reexport_is_declared_and_deferred(name: str) -> None:
    """The [db]-extra re-exports stay public but are not imported eagerly."""
    assert name in fastapi_m8.__all__
    assert name in fastapi_m8._DB_REEXPORTS
    assert name in dir(fastapi_m8)


@pytest.mark.parametrize("name", _LAZY_DB_REEXPORTS)
def test_lazy_db_reexport_is_stable_across_lookups(name: str) -> None:
    """Resolution is cached, so repeated access returns the same object.

    ``A21`` rerouted 21 reparto DB models onto the re-exported
    ``TimestampMixin`` and proved the ORM metadata byte-identical; an accessor
    handing back a fresh object per lookup would silently undo that.
    """
    assert getattr(fastapi_m8, name) is getattr(fastapi_m8, name)


def test_module_getattr_still_raises_for_an_unknown_name() -> None:
    """Laziness must not turn a typo into something other than AttributeError."""
    with pytest.raises(AttributeError, match="no attribute 'not_a_real_export'"):
        fastapi_m8.not_a_real_export  # noqa: B018


def test_module_getattr_names_the_db_extra_when_the_import_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A missing [db] extra produces an actionable error, not a bare
    ``No module named 'sqlalchemy'``.

    The real condition needs a no-extras install — proven end to end in
    ``tests/test_packaging.py`` — so here the source module is pointed at
    something unimportable to exercise the same branch in process.
    """
    monkeypatch.setitem(
        fastapi_m8._DB_REEXPORTS, "BaseController", "auth_sdk_m8._absent_for_test"
    )
    monkeypatch.delitem(fastapi_m8.__dict__, "BaseController", raising=False)
    with pytest.raises(ModuleNotFoundError, match=r"fastapi-m8\[db\]") as excinfo:
        fastapi_m8.BaseController  # noqa: B018
    assert "BaseController" in str(excinfo.value)
    assert isinstance(excinfo.value.__cause__, ModuleNotFoundError)


@pytest.mark.parametrize(("name", "module_path"), sorted(_SDK_REEXPORTS.items()))
def test_sdk_primitive_is_the_sdk_object_not_a_wrapper(
    name: str, module_path: str
) -> None:
    """Each re-export *is* the SDK object, so rerouting an import is a no-op."""
    module = importlib.import_module(module_path)
    assert getattr(fastapi_m8, name) is getattr(module, name), (
        f"fastapi_m8.{name} is not {module_path}.{name}"
    )
    assert name in fastapi_m8.__all__


def test_render_metrics_is_the_sdk_render_function() -> None:
    """The one re-export that is renamed still points at the SDK function."""
    from auth_sdk_m8.observability import metrics

    assert fastapi_m8.render_metrics is metrics.render
    assert fastapi_m8.REGISTRY is metrics.REGISTRY
