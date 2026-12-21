"""Validation classes of ConsumerServiceSettings (settings-validation SV4).

The SDK's settings audit runs over the class: every own field has exactly one
validation class (SV-S2), every secret-class field is a redacted, distinct
``SecretStr`` (SV-S3), each class refuses its published malicious vectors
without echoing them (SV-S5, SV-S6), and the process-environment check holds
(SV-Q4). The consumer-specific rules are then probed one by one.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from auth_sdk_m8.core.setting_classes import SECRET_CLASSES, fields_of_class
from auth_sdk_m8.testing.settings_audit import assert_settings_audit
from pydantic import SecretStr, ValidationError

from fastapi_m8.config import (
    SERVICE_TOKEN_SCOPE_VALUES,
    ConsumerServiceSettings,
    seconds,
)
from tests.conftest import (
    BASE_KWARGS,
    PRIVATE_API_KEY,
    IsolatedConsumerSettings,
    make_secret,
    make_settings,
)

# Every optional secret set, so redaction and distinctness see all of them.
_AUDIT_KWARGS: dict[str, Any] = {
    **BASE_KWARGS,
    "INTERNAL_CLIENT_ID": "test-service",
    "PRIVATE_API_SECRET": PRIVATE_API_KEY,
    "HEALTH_DETAIL_CREDENTIAL": make_secret("health"),
    "METRICS_SCRAPE_CREDENTIAL": make_secret("metrics"),
    "SERVICE_TOKEN_SCOPES": ["introspection"],
    "CONTRACT_NAME": "test-contract",
}

_TRANSPORT_FIELDS = (
    "PRIVATE_API_SECRET",
    "HEALTH_DETAIL_CREDENTIAL",
    "METRICS_SCRAPE_CREDENTIAL",
)


def _refused(**overrides: Any) -> str:
    """Build the settings with *overrides*; return the refusal message."""
    with pytest.raises(ValidationError) as exc_info:
        make_settings(**overrides)
    return str(exc_info.value)


# ── the SDK audit ─────────────────────────────────────────────────────────────


def test_settings_audit_passes() -> None:
    """The SDK's full settings audit finds nothing on the consumer class."""
    assert_settings_audit(IsolatedConsumerSettings, _AUDIT_KWARGS)


def test_secret_lists_name_the_consumer_credentials() -> None:
    """secret_fields / secret_keys carry the three transport credentials (SV-F2)."""
    for name in _TRANSPORT_FIELDS:
        assert name in ConsumerServiceSettings.secret_fields
        assert name in ConsumerServiceSettings.secret_keys
    assert set(ConsumerServiceSettings.secret_fields) == set(
        fields_of_class(ConsumerServiceSettings, *SECRET_CLASSES)
    )


# ── identifiers ───────────────────────────────────────────────────────────────


@pytest.mark.parametrize("value", ["app", "media_svc", "a", "a" * 16])
def test_tables_prefix_accepts_sql_safe_prefixes(value: str) -> None:
    """TABLES_PREFIX: a lower-case letter, then up to 15 of [a-z0-9_]."""
    assert make_settings(TABLES_PREFIX=value).TABLES_PREFIX == value


@pytest.mark.parametrize(
    "value", ["App", "1app", "app-x", "app;drop", "a" * 17, "", "app x"]
)
def test_tables_prefix_refuses_unsafe_prefixes(value: str) -> None:
    """A prefix outside the identifier rule refuses construction."""
    message = _refused(TABLES_PREFIX=value)
    assert "TABLES_PREFIX" in message


@pytest.mark.parametrize("value", ["media-service", "ab", "a" + "b" * 62])
def test_internal_client_id_accepts_registry_ids(value: str) -> None:
    """INTERNAL_CLIENT_ID: a registry client id."""
    s = make_settings(INTERNAL_CLIENT_ID=value, PRIVATE_API_SECRET=PRIVATE_API_KEY)
    assert s.INTERNAL_CLIENT_ID == value


@pytest.mark.parametrize(
    "value", ["Media", "a", "media service", "media_service", "-media", "a" * 64]
)
def test_internal_client_id_refuses_malformed_ids(value: str) -> None:
    """A client id outside ``[a-z][a-z0-9-]{1,62}`` refuses construction."""
    message = _refused(INTERNAL_CLIENT_ID=value, PRIVATE_API_SECRET=PRIVATE_API_KEY)
    assert "INTERNAL_CLIENT_ID" in message


def test_blank_internal_client_id_reads_as_unset() -> None:
    """A blank optional identifier is unset (legacy mode), not an empty id."""
    assert make_settings(INTERNAL_CLIENT_ID="  ").INTERNAL_CLIENT_ID is None


@pytest.mark.parametrize("value", ["/auth", "/v1/auth", "auth"])
def test_auth_prefix_accepts_url_paths(value: str) -> None:
    """AUTH_PREFIX takes the same URL-path rule as API_PREFIX."""
    assert make_settings(AUTH_PREFIX=value).AUTH_PREFIX == value


@pytest.mark.parametrize("value", ["", "/auth?x=1", "/auth#frag", "/a b", "/$(id)"])
def test_auth_prefix_refuses_non_paths(value: str) -> None:
    """Empty, query, fragment, whitespace and shell syntax are refused."""
    assert "AUTH_PREFIX" in _refused(AUTH_PREFIX=value)


# ── service-token scopes: a closed set ───────────────────────────────────────


def test_service_token_scopes_accept_every_consumer_scope() -> None:
    """Each ConsumerScope value is a scope a consumer may request."""
    scopes = sorted(SERVICE_TOKEN_SCOPE_VALUES)
    assert make_settings(SERVICE_TOKEN_SCOPES=scopes).SERVICE_TOKEN_SCOPES == scopes


@pytest.mark.parametrize(
    "scopes", [["admin"], ["introspection", "Introspection"], ["$(id)"], [""]]
)
def test_service_token_scopes_refuse_unknown_scopes(scopes: list[str]) -> None:
    """A scope outside the closed set refuses construction."""
    assert "SERVICE_TOKEN_SCOPES" in _refused(SERVICE_TOKEN_SCOPES=scopes)


def test_service_token_scopes_refuse_too_many_entries() -> None:
    """The list holds at most one entry per known scope."""
    too_many = ["introspection"] * (len(SERVICE_TOKEN_SCOPE_VALUES) + 1)
    assert "SERVICE_TOKEN_SCOPES" in _refused(SERVICE_TOKEN_SCOPES=too_many)


def test_service_token_scopes_read_a_json_list_from_the_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The environment form is a JSON list."""
    monkeypatch.setenv(
        "SERVICE_TOKEN_SCOPES", json.dumps(["introspection", "event-stream"])
    )
    assert make_settings().SERVICE_TOKEN_SCOPES == ["introspection", "event-stream"]


# ── numbers ───────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("EVENT_STREAM_CONNECT_TIMEOUT", 0.5),
        ("EVENT_STREAM_CONNECT_TIMEOUT", 300),
        ("EVENT_STREAM_READ_TIMEOUT", 3600),
        ("API_KEY_INTROSPECTION_CONNECT_TIMEOUT", 0.1),
        ("API_KEY_INTROSPECTION_READ_TIMEOUT", 30),
        ("API_KEY_INTROSPECTION_POOL_TIMEOUT", 1.5),
        ("API_KEY_INTROSPECTION_CIRCUIT_RESET_SECONDS", 3600),
    ],
)
def test_second_fields_accept_their_range(field: str, value: float) -> None:
    """A duration above zero and at most its bound is accepted."""
    assert getattr(make_settings(**{field: value}), field) == value


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("EVENT_STREAM_CONNECT_TIMEOUT", 0),
        ("EVENT_STREAM_CONNECT_TIMEOUT", 300.5),
        ("EVENT_STREAM_READ_TIMEOUT", -1),
        ("API_KEY_INTROSPECTION_CONNECT_TIMEOUT", float("nan")),
        ("API_KEY_INTROSPECTION_READ_TIMEOUT", float("inf")),
        ("API_KEY_INTROSPECTION_POOL_TIMEOUT", 31),
        ("API_KEY_INTROSPECTION_CIRCUIT_RESET_SECONDS", "nan"),
    ],
)
def test_second_fields_refuse_out_of_range(field: str, value: Any) -> None:
    """Zero, negative, non-finite and above-bound durations are refused."""
    assert field in _refused(**{field: value})


def test_seconds_marker_names_the_bounds_not_the_value() -> None:
    """The duration refusal states the rule, never the value."""
    marker = seconds(0, 30)
    assert marker.name == "number"
    assert marker.kind == "seconds"
    assert marker.check is not None
    with pytest.raises(ValueError, match="above 0 and at most 30 seconds") as exc:
        marker.check(31.25)
    assert "31.25" not in str(exc.value)


@pytest.mark.parametrize(
    ("field", "low", "high"),
    [
        ("REVOCATION_CACHE_TTL_SECONDS", 0, 3600),
        ("SERVICE_TOKEN_REFRESH_LEEWAY_SECONDS", 0, 3600),
        ("API_KEY_INTROSPECTION_MAX_CONCURRENCY", 1, 1000),
        ("API_KEY_INTROSPECTION_MAX_RESPONSE_BYTES", 256, 1_048_576),
        ("API_KEY_INTROSPECTION_CIRCUIT_FAILURE_THRESHOLD", 1, 1000),
    ],
)
def test_integer_fields_hold_their_bounds(field: str, low: int, high: int) -> None:
    """Both bounds are accepted; one step outside either is refused."""
    assert getattr(make_settings(**{field: low}), field) == low
    assert getattr(make_settings(**{field: high}), field) == high
    assert field in _refused(**{field: low - 1})
    assert field in _refused(**{field: high + 1})


# ── the introspection URL ─────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "value",
    [
        "https://auth.example.com/private/v1/api-keys/introspect",
        "http://fa-auth:8000/private/v1/api-keys/introspect",
        "http://localhost:8000/private/v1/api-keys/introspect",
    ],
)
def test_api_key_introspection_url_accepts_safe_urls(
    monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    """https anywhere; plain http to a compose service name or localhost (SV-Q5)."""
    monkeypatch.delenv("ALLOW_INTERNAL_HTTP", raising=False)
    s = make_settings(API_KEY_INTROSPECTION_URL=value)
    assert str(s.API_KEY_INTROSPECTION_URL) == value


@pytest.mark.parametrize(
    "value",
    [
        "https://alice:Pw0rd-77@auth.example.com/x",
        "https://auth.example.com/x#frag",
        "ftp://auth.example.com/x",
    ],
)
def test_api_key_introspection_url_refuses_unsafe_urls(value: str) -> None:
    """Userinfo, a fragment and a non-http(s) scheme are refused."""
    message = _refused(API_KEY_INTROSPECTION_URL=value)
    assert "API_KEY_INTROSPECTION_URL" in message
    assert "Pw0rd-77" not in message


def test_api_key_introspection_url_plain_http_to_dotted_host_needs_opt_in(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Plain http to a dotted host needs ALLOW_INTERNAL_HTTP (SV-Q5)."""
    value = "http://auth.internal.example/private/v1/api-keys/introspect"
    monkeypatch.delenv("ALLOW_INTERNAL_HTTP", raising=False)
    with pytest.raises(ValidationError, match="API_KEY_INTROSPECTION_URL"):
        make_settings(API_KEY_INTROSPECTION_URL=value)
    monkeypatch.setenv("ALLOW_INTERNAL_HTTP", "true")
    s = make_settings(API_KEY_INTROSPECTION_URL=value)
    assert str(s.API_KEY_INTROSPECTION_URL) == value


# ── the operational credentials ───────────────────────────────────────────────


@pytest.mark.parametrize(
    "field", ["HEALTH_DETAIL_CREDENTIAL", "METRICS_SCRAPE_CREDENTIAL"]
)
@pytest.mark.parametrize(
    "value",
    [
        "short-token",
        "health-detail-secret",
        "a" * 40,
        "Abcdef$1234_XYZ-abcdef-ghijkl-mn",
    ],
)
def test_operational_credentials_are_transport_secrets(field: str, value: str) -> None:
    """A weak or out-of-alphabet credential refuses construction, unechoed."""
    message = _refused(**{field: SecretStr(value)})
    assert field in message
    assert value not in message


@pytest.mark.parametrize(
    "field", ["HEALTH_DETAIL_CREDENTIAL", "METRICS_SCRAPE_CREDENTIAL"]
)
def test_blank_operational_credential_reads_as_unset(field: str) -> None:
    """A blank optional credential is unset (gate closed), not an empty secret."""
    assert getattr(make_settings(**{field: ""}), field) is None


@pytest.mark.parametrize(
    "field", ["HEALTH_DETAIL_CREDENTIAL", "METRICS_SCRAPE_CREDENTIAL"]
)
def test_operational_credential_may_not_reuse_a_signing_key(field: str) -> None:
    """SV-D4 covers every secret: a credential equal to REFRESH_SECRET_KEY fails."""
    message = _refused(**{field: SecretStr(BASE_KWARGS["REFRESH_SECRET_KEY"])})
    assert "must be distinct" in message
    assert field in message
    assert BASE_KWARGS["REFRESH_SECRET_KEY"] not in message


# ── /meta text fields ─────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("field", "limit"),
    [
        ("SERVICE_VERSION", 64),
        ("API_VERSION", 32),
        ("CONTRACT_NAME", 128),
        ("CONTRACT_VERSION", 64),
        ("CONTRACT_RANGE", 128),
        ("API_KEY_INTROSPECTION_SCHEMA_VERSION", 32),
    ],
)
def test_meta_text_fields_are_bounded(field: str, limit: int) -> None:
    """Each /meta text field has an explicit length bound."""
    assert field in _refused(**{field: "1" * (limit + 1)})


@pytest.mark.parametrize(
    "field", ["SERVICE_VERSION", "CONTRACT_VERSION", "CONTRACT_RANGE", "CONTRACT_NAME"]
)
def test_meta_text_fields_refuse_header_injection(field: str) -> None:
    """CR/LF in a value published on /meta is refused."""
    assert field in _refused(**{field: "1.0\r\nX-Evil: 1"})
