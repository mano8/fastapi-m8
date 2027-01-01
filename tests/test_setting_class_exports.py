"""A consumer classifies and audits its settings with ``fastapi_m8`` alone.

``fastapi_m8.config`` re-exports the SDK's validation-class markers and
``fastapi_m8.testing`` its settings audit. The parity tests fail when the SDK
adds a marker or an audit helper that these modules do not pass on, since a
consumer must never import ``auth_sdk_m8`` to reach it.
"""

from __future__ import annotations

import inspect
from typing import Any

import pytest
from auth_sdk_m8.core import setting_classes as sdk_classes
from auth_sdk_m8.testing import settings_audit as sdk_audit
from pydantic import ValidationError

from fastapi_m8 import config, testing
from tests.conftest import BASE_KWARGS, make_secret

# A consumer's settings module: one field per class, only fastapi_m8 imports.
_CONSUMER_MODULE = """
from typing import Annotated, ClassVar, Literal

from pydantic import SecretStr
from pydantic_settings import SettingsConfigDict

from fastapi_m8.config import (
    ConsumerServiceSettings,
    SettingClass,
    enum,
    flag,
    host,
    identifier,
    number,
    path,
    secret_material,
    secret_password,
    secret_transport,
    seconds,
    structured_list,
    structured_text,
    text,
    url,
)


def _even(value: int) -> None:
    if value % 2 or not 0 <= value <= 100:
        raise ValueError("must be an even number from 0 to 100")


class Settings(ConsumerServiceSettings):
    model_config = SettingsConfigDict(env_file=None)

    secret_fields: ClassVar[list[str]] = [
        *ConsumerServiceSettings.secret_fields,
        "WEBHOOK_SECRET",
        "STORE_PASSWORD",
        "SIGNING_SEED",
    ]
    secret_keys: ClassVar[list[str]] = [
        *ConsumerServiceSettings.secret_keys,
        "WEBHOOK_SECRET",
    ]
    passwords: ClassVar[list[str]] = [
        *ConsumerServiceSettings.passwords,
        "STORE_PASSWORD",
    ]

    WEBHOOK_SECRET: Annotated[SecretStr, secret_transport()]
    STORE_PASSWORD: Annotated[SecretStr, secret_password()]
    SIGNING_SEED: Annotated[
        SecretStr, secret_material(r"[0-9a-f]{64}", "64 hexadecimal characters")
    ]
    REGION: Annotated[str, identifier(r"[a-z0-9-]{1,32}", "region")] = "eu-1"
    MODEL_URL: Annotated[str, url()] = "https://models.example.com"
    STORE_HOST: Annotated[str, host()] = "store"
    DATA_DIR: Annotated[str, path()] = "/data"
    BANNER: Annotated[str, text(64)] = "hello"
    BATCH_SIZE: Annotated[int, number(1, 500)] = 50
    PAIRS: Annotated[int, SettingClass("number", "even", check=_even)] = 2
    POLL_SECONDS: Annotated[float, seconds(0, 60)] = 1.5
    PROCESSING_MODE: Annotated[Literal["fast", "safe"], enum()] = "safe"
    FEATURE_ENABLED: Annotated[bool, flag()] = False
    NODES: Annotated[list[str], structured_list(str.isalnum, "a node name")] = ["a"]
    TAGS: Annotated[str, structured_text(str.isalnum, "a tag")] = "a,b"
"""

_CONSUMER_KWARGS: dict[str, Any] = {
    **BASE_KWARGS,
    "WEBHOOK_SECRET": make_secret("webhook"),
    "STORE_PASSWORD": "Str0ng!Store/Pass",
    "SIGNING_SEED": "0123456789abcdef" * 4,
}


def _consumer_settings() -> Any:
    namespace: dict[str, Any] = {"__name__": "consumer_settings"}
    # dont_inherit: this module's postponed annotations are not the consumer's.
    exec(  # noqa: S102 - the literal above
        compile(_CONSUMER_MODULE, "consumer_settings", "exec", dont_inherit=True),
        namespace,
    )
    return namespace["Settings"]


def _sdk_marker_factories() -> set[str]:
    """Return every public SDK function that returns a ``SettingClass``."""
    return {
        name
        for name, member in inspect.getmembers(sdk_classes, inspect.isfunction)
        if not name.startswith("_")
        and member.__module__ == sdk_classes.__name__
        and inspect.signature(member).return_annotation == "SettingClass"
    }


def test_every_sdk_marker_is_re_exported() -> None:
    """No marker factory of the installed SDK is missing from ``config``."""
    factories = _sdk_marker_factories()
    assert {"secret_transport", "host", "enum"} <= factories
    assert factories - set(config.__all__) == set()


@pytest.mark.parametrize(
    "name",
    sorted(
        _sdk_marker_factories()
        | {
            "SECRET_CLASSES",
            "SETTING_CLASSES",
            "SettingClass",
            "fields_of_class",
            "setting_class_of",
        }
    ),
)
def test_a_marker_is_the_sdk_object(name: str) -> None:
    """``config`` passes on the SDK's own object, declared in ``__all__``."""
    assert name in config.__all__
    assert getattr(config, name) is getattr(sdk_classes, name)


def test_the_whole_settings_audit_is_re_exported() -> None:
    """Every public name of the SDK's audit is the same object in ``testing``."""
    assert set(sdk_audit.__all__) - set(testing.__all__) == set()
    for name in sdk_audit.__all__:
        assert getattr(testing, name) is getattr(sdk_audit, name), name


@pytest.mark.parametrize("module", [config, testing])
def test_all_names_resolve(module: Any) -> None:
    """``__all__`` lists each name once, and each one exists."""
    assert len(module.__all__) == len(set(module.__all__))
    for name in module.__all__:
        assert hasattr(module, name), name


def test_a_consumer_classifies_and_audits_without_the_sdk() -> None:
    """One field per class, written with fastapi_m8 imports, passes the audit."""
    assert "auth_sdk_m8" not in _CONSUMER_MODULE
    settings_cls = _consumer_settings()
    own = [
        config.setting_class_of(settings_cls.model_fields[n])
        for n in (
            "WEBHOOK_SECRET",
            "STORE_PASSWORD",
            "SIGNING_SEED",
            "REGION",
            "MODEL_URL",
            "STORE_HOST",
            "DATA_DIR",
            "BANNER",
            "BATCH_SIZE",
            "PROCESSING_MODE",
            "FEATURE_ENABLED",
            "NODES",
        )
    ]
    assert set(own) == config.SETTING_CLASSES
    testing.assert_settings_audit(settings_cls, _CONSUMER_KWARGS)


def test_the_re_exported_audit_reports_an_unclassified_field() -> None:
    """The audit a consumer runs does fail on a field with no marker."""

    class Unclassified(_consumer_settings()):  # type: ignore[misc]
        FORGOTTEN: str = "x"

    findings = testing.audit_classification(Unclassified)
    assert [(f.check, f.field) for f in findings] == [("classification", "FORGOTTEN")]


def test_a_re_exported_marker_validates_a_consumer_field() -> None:
    """A marker drives the check, and the refusal never echoes the value."""
    with pytest.raises(ValidationError) as exc_info:
        _consumer_settings()(**{**_CONSUMER_KWARGS, "WEBHOOK_SECRET": "too-short"})
    assert "WEBHOOK_SECRET" in str(exc_info.value)
    assert "too-short" not in str(exc_info.value)
