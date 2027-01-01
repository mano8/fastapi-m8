"""``fastapi_m8.testing``: the helpers a consumer's tests use instead of the SDK."""

import importlib
import sys
from pathlib import Path

import auth_sdk_m8.utils.paths as sdk_paths
import pytest

import fastapi_m8
from fastapi_m8.testing import dotenv_lookup_disabled

# A consumer's settings module: the class body calls find_dotenv at import.
_SETTINGS_MODULE = """
from pathlib import Path

from pydantic_settings import SettingsConfigDict

from fastapi_m8 import ConsumerServiceSettings, find_dotenv


class Settings(ConsumerServiceSettings):
    model_config = SettingsConfigDict(
        env_file=find_dotenv(Path(__file__).resolve().parent),
        env_file_encoding="utf-8",
    )
"""


def test_find_dotenv_finds_no_file_inside_the_block() -> None:
    """Both names return "" inside the block."""
    with dotenv_lookup_disabled():
        assert fastapi_m8.find_dotenv() == ""
        assert sdk_paths.find_dotenv() == ""


def test_both_names_are_restored_on_exit() -> None:
    """The real SDK function is back under both names after the block."""
    real = sdk_paths.find_dotenv
    with dotenv_lookup_disabled():
        pass
    assert fastapi_m8.find_dotenv is real
    assert sdk_paths.find_dotenv is real


def test_both_names_are_restored_when_the_block_raises() -> None:
    """An exception in the block still restores both names."""
    real = sdk_paths.find_dotenv
    with pytest.raises(RuntimeError, match="boom"):
        with dotenv_lookup_disabled():
            raise RuntimeError("boom")
    assert fastapi_m8.find_dotenv is real
    assert sdk_paths.find_dotenv is real


def test_a_settings_module_imported_inside_the_block_reads_no_env_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The consumer pattern works with no auth_sdk_m8 import in the test."""
    name = "fastapi_m8_testing_settings_probe"
    (tmp_path / f"{name}.py").write_text(_SETTINGS_MODULE, encoding="utf-8")
    monkeypatch.syspath_prepend(str(tmp_path))
    try:
        with dotenv_lookup_disabled():
            module = importlib.import_module(name)
    finally:
        sys.modules.pop(name, None)

    assert module.Settings.model_config["env_file"] == ""
