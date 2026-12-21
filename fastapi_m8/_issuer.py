"""
The issuer requirement a consumer declares.

A consumer states which token issuer it accepts with an
:class:`IssuerRequirement` and passes it to :func:`create_app` through
``AppLifecycle.issuer_requirement``. fastapi-m8 holds no issuer name or
version of its own and defines no instance: the consumer declares the values
in its own code.
"""

from dataclasses import dataclass
from typing import Final

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

#: Upper bound on the declared service name.
MAX_SERVICE_NAME_CHARS: Final = 64
#: Upper bound on the declared specifier set and recommended version.
MAX_VERSION_FIELD_CHARS: Final = 128


def _check_service(service: object) -> None:
    if not isinstance(service, str):
        raise TypeError("IssuerRequirement.service must be a str")
    if not service or service != service.strip() or any(c.isspace() for c in service):
        raise ValueError(
            "IssuerRequirement.service must be a non-empty name without whitespace"
        )
    if len(service) > MAX_SERVICE_NAME_CHARS:
        raise ValueError(
            f"IssuerRequirement.service must be at most {MAX_SERVICE_NAME_CHARS} "
            "characters"
        )


def _parse_minimum(minimum_supported: object) -> SpecifierSet:
    if not isinstance(minimum_supported, str):
        raise TypeError("IssuerRequirement.minimum_supported must be a str")
    if not minimum_supported.strip():
        raise ValueError(
            "IssuerRequirement.minimum_supported must be a non-empty PEP 440 "
            "specifier set, e.g. '>=1.2.0,<2.0.0'"
        )
    if len(minimum_supported) > MAX_VERSION_FIELD_CHARS:
        raise ValueError(
            "IssuerRequirement.minimum_supported must be at most "
            f"{MAX_VERSION_FIELD_CHARS} characters"
        )
    try:
        return SpecifierSet(minimum_supported)
    except InvalidSpecifier as exc:
        raise ValueError(
            "IssuerRequirement.minimum_supported is not a PEP 440 specifier set"
        ) from exc


def _check_recommended(recommended_minimum: object, specifier: SpecifierSet) -> None:
    if recommended_minimum is None:
        return
    if not isinstance(recommended_minimum, str):
        raise TypeError("IssuerRequirement.recommended_minimum must be a str or None")
    if len(recommended_minimum) > MAX_VERSION_FIELD_CHARS:
        raise ValueError(
            "IssuerRequirement.recommended_minimum must be at most "
            f"{MAX_VERSION_FIELD_CHARS} characters"
        )
    try:
        version = Version(recommended_minimum)
    except InvalidVersion as exc:
        raise ValueError(
            "IssuerRequirement.recommended_minimum is not a PEP 440 version"
        ) from exc
    if not specifier.contains(version, prereleases=True):
        raise ValueError(
            "IssuerRequirement.recommended_minimum must satisfy minimum_supported"
        )


@dataclass(frozen=True, slots=True)
class IssuerRequirement:
    """
    The token issuer a consumer accepts.

    Attributes
    ----------
    service
        The issuer's service name. Both ``service`` and ``contract.name`` of
        the issuer's ``/meta`` must equal it.
    minimum_supported
        PEP 440 specifier set the issuer's version must satisfy, for example
        ``">=1.2.0,<2.0.0"``.
    recommended_minimum
        A version inside ``minimum_supported`` below which a compatible issuer
        is reported as below the recommendation, or ``None``.

    Raises
    ------
    TypeError
        A field has the wrong type.
    ValueError
        A field is empty, too long or not valid PEP 440, or
        ``recommended_minimum`` is outside ``minimum_supported``.

    """

    service: str
    minimum_supported: str
    recommended_minimum: str | None = None

    def __post_init__(self) -> None:
        _check_service(self.service)
        specifier = _parse_minimum(self.minimum_supported)
        _check_recommended(self.recommended_minimum, specifier)
