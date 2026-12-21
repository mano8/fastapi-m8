"""Tests for the consumer-declared issuer requirement (T7, C-04, E19, E25)."""

import ast
import dataclasses
import importlib.metadata as md
from pathlib import Path

import pytest

import fastapi_m8
from fastapi_m8 import AppLifecycle, IssuerRequirement
from fastapi_m8._compat import COMPAT_MATRIX
from fastapi_m8._issuer import MAX_SERVICE_NAME_CHARS, MAX_VERSION_FIELD_CHARS

_PACKAGE = Path(fastapi_m8.__file__).resolve().parent
_ISSUER_MODULES = (_PACKAGE / "_issuer.py", _PACKAGE / "_issuer_gate.py")

# ── IssuerRequirement: accepted declarations ────────────────────────────────


def test_requirement_keeps_its_declared_values() -> None:
    """A valid declaration keeps the values exactly as given."""
    req = IssuerRequirement(
        service="issuer-svc",
        minimum_supported=">=2.2.0,<3.0.0",
        recommended_minimum="2.4.0",
    )
    assert req.service == "issuer-svc"
    assert req.minimum_supported == ">=2.2.0,<3.0.0"
    assert req.recommended_minimum == "2.4.0"


def test_recommended_minimum_defaults_to_none() -> None:
    """``recommended_minimum`` is optional."""
    req = IssuerRequirement(service="issuer-svc", minimum_supported=">=1.0.0")
    assert req.recommended_minimum is None


def test_recommended_minimum_may_be_a_prerelease() -> None:
    """A pre-release inside the range is accepted (T1: pre-releases count)."""
    req = IssuerRequirement(
        service="issuer-svc",
        minimum_supported=">=2.2.0,<3.0.0",
        recommended_minimum="2.4.0rc1",
    )
    assert req.recommended_minimum == "2.4.0rc1"


def test_requirement_accepts_the_length_limits() -> None:
    """Values exactly at the length limits are accepted."""
    service = "s" * MAX_SERVICE_NAME_CHARS
    spec = ">=1.0.0".ljust(MAX_VERSION_FIELD_CHARS)
    recommended = "1." + "0" * (MAX_VERSION_FIELD_CHARS - 2)
    req = IssuerRequirement(
        service=service, minimum_supported=spec, recommended_minimum=recommended
    )
    assert req.service == service
    assert len(req.minimum_supported) == MAX_VERSION_FIELD_CHARS


def test_requirement_is_frozen_and_slotted() -> None:
    """The declaration cannot be changed after construction."""
    req = IssuerRequirement(service="issuer-svc", minimum_supported=">=1.0.0")
    with pytest.raises(dataclasses.FrozenInstanceError):
        req.service = "other"  # type: ignore[misc]
    assert not hasattr(req, "__dict__")


# ── IssuerRequirement: refused declarations ─────────────────────────────────


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"service": 1, "minimum_supported": ">=1.0.0"}, "service must be a str"),
        (
            {"service": "issuer-svc", "minimum_supported": 1},
            "minimum_supported must be a str",
        ),
        (
            {
                "service": "issuer-svc",
                "minimum_supported": ">=1.0.0",
                "recommended_minimum": 1,
            },
            "recommended_minimum must be a str or None",
        ),
    ],
)
def test_wrong_types_raise_type_error(kwargs: dict, match: str) -> None:
    """A field of the wrong type raises ``TypeError``."""
    with pytest.raises(TypeError, match=match):
        IssuerRequirement(**kwargs)


@pytest.mark.parametrize(
    "service",
    ["", " issuer", "issuer ", "issuer svc", "issuer\tsvc", "s" * 65],
)
def test_bad_service_names_raise(service: str) -> None:
    """An empty, padded, spaced or over-long service name is refused."""
    with pytest.raises(ValueError, match="IssuerRequirement.service"):
        IssuerRequirement(service=service, minimum_supported=">=1.0.0")


@pytest.mark.parametrize(
    ("spec", "match"),
    [
        ("", "non-empty PEP 440 specifier set"),
        ("   ", "non-empty PEP 440 specifier set"),
        ("not a specifier", "is not a PEP 440 specifier set"),
        (">=1.0.0," * 20, "at most 128 characters"),
    ],
)
def test_bad_minimum_supported_raises(spec: str, match: str) -> None:
    """An empty, invalid or over-long specifier set is refused."""
    with pytest.raises(ValueError, match=match):
        IssuerRequirement(service="issuer-svc", minimum_supported=spec)


@pytest.mark.parametrize(
    ("recommended", "match"),
    [
        ("not-a-version", "is not a PEP 440 version"),
        ("2.1.0", "must satisfy minimum_supported"),
        ("3.0.0", "must satisfy minimum_supported"),
        ("2." + "0" * MAX_VERSION_FIELD_CHARS, "at most 128 characters"),
    ],
)
def test_bad_recommended_minimum_raises(recommended: str, match: str) -> None:
    """A recommended version that is invalid, too long or out of range is refused."""
    with pytest.raises(ValueError, match=match):
        IssuerRequirement(
            service="issuer-svc",
            minimum_supported=">=2.2.0,<3.0.0",
            recommended_minimum=recommended,
        )


# ── AppLifecycle and the public surface ─────────────────────────────────────


def test_app_lifecycle_declares_no_issuer_by_default() -> None:
    """A consumer that declares nothing gets ``None``."""
    assert AppLifecycle().issuer_requirement is None


def test_app_lifecycle_carries_the_declared_requirement() -> None:
    """``AppLifecycle`` holds the consumer's declaration unchanged."""
    req = IssuerRequirement(service="issuer-svc", minimum_supported=">=1.0.0")
    assert AppLifecycle(issuer_requirement=req).issuer_requirement is req


def test_issuer_names_are_re_exported() -> None:
    """Consumers declare and read verdicts without importing the SDK (F5)."""
    from auth_sdk_m8 import issuer

    names = {
        "IssuerRequirement",
        "IssuerCompatibility",
        "IssuerStatus",
        "IssuerCode",
        "ISSUER_IDENTITY_MISMATCH",
        "ISSUER_META_INVALID",
        "ISSUER_META_VERSION_MISSING",
        "ISSUER_UNREACHABLE",
        "ISSUER_VERSION_UNSUPPORTED",
    }
    assert names <= set(fastapi_m8.__all__)
    for name in names - {"IssuerRequirement"}:
        assert getattr(fastapi_m8, name) is getattr(issuer, name)


# ── E19: COMPAT_MATRIX names installed distributions only ───────────────────


@pytest.mark.parametrize("minor", sorted(COMPAT_MATRIX))
def test_compat_matrix_rows_name_installed_distributions(minor: str) -> None:
    """Every row key is an installed distribution, never a network peer (E19)."""
    for dist in COMPAT_MATRIX[minor]:
        assert md.version(dist)


# ── E25: platform code carries no service identity or version data ─────────


def _code_without_docstrings(path: Path) -> ast.Module:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(
            node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
        ):
            body = node.body
            if (
                body
                and isinstance(body[0], ast.Expr)
                and isinstance(body[0].value, ast.Constant)
                and isinstance(body[0].value.value, str)
            ):
                node.body = body[1:] or [ast.Pass()]
    return tree


@pytest.mark.parametrize("module", _ISSUER_MODULES, ids=lambda p: p.name)
def test_issuer_modules_name_no_service(module: Path) -> None:
    """The new modules' code (not their docstrings) names no issuer (E25)."""
    code = ast.unparse(_code_without_docstrings(module)).lower()
    assert "fa-auth" not in code
    assert "fa_auth" not in code


@pytest.mark.parametrize("path", sorted(_PACKAGE.rglob("*.py")), ids=lambda p: p.name)
def test_platform_code_defines_no_issuer_requirement(path: Path) -> None:
    """No module of the package builds an ``IssuerRequirement`` instance (E25)."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and (
            (isinstance(node.func, ast.Name) and node.func.id == "IssuerRequirement")
            or (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "IssuerRequirement"
            )
        )
    ]
    assert not calls
