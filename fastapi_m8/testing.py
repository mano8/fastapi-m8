"""
Test helpers for fastapi-m8 consumer services.

A consumer's test suite imports these from ``fastapi_m8.testing``, so it
needs no ``auth_sdk_m8`` import either.

:func:`dotenv_lookup_disabled` is this package's own. The settings audit is
re-exported from ``auth-sdk-m8``; run it over the service's settings class::

    from fastapi_m8.testing import assert_settings_audit

    def test_settings_audit() -> None:
        # VALID: keyword arguments that build a valid instance.
        assert_settings_audit(Settings, VALID)
"""

from collections.abc import Iterator
from contextlib import contextmanager

import auth_sdk_m8.utils.paths as _sdk_paths
from auth_sdk_m8.testing.settings_audit import (
    SETTINGS_VECTORS_SCHEMA_VERSION,
    VAULT_SETTING_ERROR,
    AuditFinding,
    EnvironmentVector,
    SettingsVector,
    assert_settings_audit,
    audit_classification,
    audit_environment,
    audit_instance,
    audit_settings,
    audit_vectors,
    load_environment_vectors,
    load_settings_vectors,
    parse_environment_vectors,
    parse_settings_vectors,
)

import fastapi_m8


def _no_dotenv(*_args: object, **_kwargs: object) -> str:
    """Stand-in for ``find_dotenv``: no ``.env`` file, so none is read."""
    return ""


@contextmanager
def dotenv_lookup_disabled() -> Iterator[None]:
    """
    Make ``find_dotenv`` find no ``.env`` file while the block runs.

    ``find_dotenv`` raises ``FileNotFoundError`` when no ``.env`` file exists
    up the directory tree, which is always true on a CI runner. A service's
    settings class calls it in its class body, so the failure happens when
    the service is imported. Set a complete test environment first, then
    import the service inside this block::

        import os

        from fastapi_m8.testing import dotenv_lookup_disabled

        os.environ.update(TEST_ENV)
        with dotenv_lookup_disabled():
            import my_service.main

    Inside the block ``find_dotenv`` returns ``""``, so pydantic-settings reads
    no ``.env`` file and takes every value from the environment. Both
    ``fastapi_m8.find_dotenv`` and the ``auth-sdk-m8`` function it re-exports
    are replaced, so it works whether ``fastapi_m8`` was imported before the
    block or not. A module first imported inside the block keeps the stand-in
    it bound; a module imported before it keeps the real function. Both names
    are restored on exit, also when the block raises.
    """
    saved = (fastapi_m8.find_dotenv, _sdk_paths.find_dotenv)
    # setattr, not assignment: the stand-in returns "" where find_dotenv is
    # annotated to return a Path, and pydantic-settings accepts either.
    setattr(fastapi_m8, "find_dotenv", _no_dotenv)
    setattr(_sdk_paths, "find_dotenv", _no_dotenv)
    try:
        yield
    finally:
        setattr(fastapi_m8, "find_dotenv", saved[0])
        setattr(_sdk_paths, "find_dotenv", saved[1])


__all__ = [
    "dotenv_lookup_disabled",
    # Settings audit, re-exported from auth-sdk-m8
    "SETTINGS_VECTORS_SCHEMA_VERSION",
    "VAULT_SETTING_ERROR",
    "AuditFinding",
    "EnvironmentVector",
    "SettingsVector",
    "assert_settings_audit",
    "audit_classification",
    "audit_environment",
    "audit_instance",
    "audit_settings",
    "audit_vectors",
    "load_environment_vectors",
    "load_settings_vectors",
    "parse_environment_vectors",
    "parse_settings_vectors",
]
