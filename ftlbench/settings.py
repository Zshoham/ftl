"""Declarative candidate settings: one definition drives runtime validation, resolution and JSON Schema.

A protocol declares what an experiment may tune as :class:`Settings`, usually
with :meth:`Settings.of` over a frozen dataclass whose fields are declared with
:func:`option`: each field's default, type and range live in that one place.
:meth:`Settings.validate` rejects unknown keys, wrong types, out-of-range
values and combinations the options type refuses before any output exists;
:meth:`Settings.with_defaults` adds the declared defaults to supplied settings
without changing their JSON form; :meth:`Settings.resolve` turns supplied
settings into the options value the protocol runs with, ``number`` fields as
floats checked again after conversion; :meth:`Settings.json_schema` renders the
per-field constraints for editors and ``check-jsonschema``, and the checked-in
schemas are generated from these definitions (``ftlbench schema``).
"""
from __future__ import annotations

from dataclasses import dataclass, field, fields as dataclass_fields
import math
from typing import Any, Mapping

_OPTION = "ftlbench.setting"


@dataclass(frozen=True, slots=True)
class Field:
    """One numeric or boolean setting; ``description`` only documents it in the schema."""

    type: str
    default: Any = None
    minimum: float | None = None
    exclusive_minimum: float | None = None
    maximum: float | None = None
    multiple_of: int | None = None
    exclusive_maximum: float | None = None
    description: str | None = None

    def check(self, value: Any, where: str) -> None:
        if self.type == "boolean":
            if not isinstance(value, bool):
                raise ValueError(f"{where} must be a boolean")
            return
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"{where} must be a number")
        if self.type == "integer" and not isinstance(value, int):
            raise ValueError(f"{where} must be an integer")
        if isinstance(value, float) and not math.isfinite(value):
            raise ValueError(f"{where} must be finite")
        if self.type == "number" and isinstance(value, int):
            try:
                rounded = float(value)
            except OverflowError:
                raise ValueError(f"{where} is out of range") from None
            if rounded != value:
                self.check(rounded, f"{where} as a float")
        if self.minimum is not None and value < self.minimum:
            raise ValueError(f"{where} must be >= {self.minimum:g}")
        if self.exclusive_minimum is not None and value <= self.exclusive_minimum:
            raise ValueError(f"{where} must be > {self.exclusive_minimum:g}")
        if self.maximum is not None and value > self.maximum:
            raise ValueError(f"{where} must be <= {self.maximum:g}")
        if self.exclusive_maximum is not None and value >= self.exclusive_maximum:
            raise ValueError(f"{where} must be < {self.exclusive_maximum:g}")
        if self.multiple_of is not None and value % self.multiple_of:
            raise ValueError(f"{where} must be a multiple of {self.multiple_of}")

    def schema(self) -> dict[str, Any]:
        result: dict[str, Any] = {"type": self.type}
        for key, value in (("minimum", self.minimum), ("exclusiveMinimum", self.exclusive_minimum),
                           ("maximum", self.maximum), ("exclusiveMaximum", self.exclusive_maximum),
                           ("multipleOf", self.multiple_of), ("default", self.default),
                           ("description", self.description)):
            if value is not None:
                result[key] = value
        return result


def number(*, default=None, minimum=None, exclusive_minimum=None, maximum=None, exclusive_maximum=None,
           description=None) -> Field:
    return Field("number", default=default, minimum=minimum, exclusive_minimum=exclusive_minimum,
                 maximum=maximum, exclusive_maximum=exclusive_maximum, description=description)


def integer(*, default=None, minimum=None, maximum=None, multiple_of=None, description=None) -> Field:
    return Field("integer", default=default, minimum=minimum, maximum=maximum, multiple_of=multiple_of,
                 description=description)


def boolean(*, default=None, description=None) -> Field:
    return Field("boolean", default=default, description=description)


def option(spec: Field) -> Any:
    """A dataclass field declared by ``spec``; its default is the setting's default and must satisfy it."""
    if spec.default is None:
        raise ValueError("an option needs a default")
    spec.check(spec.default, "the option default")
    return field(default=spec.default, metadata={_OPTION: spec})


@dataclass(frozen=True, slots=True)
class Settings:
    """A named settings object; every field is optional and, when it declares a default, resolves to it.

    ``options``, when set, is the frozen dataclass :meth:`resolve` builds; it may
    refuse combinations of individually valid values (JSON Schema cannot express
    them) by raising ``ValueError`` from ``__post_init__``. Declared defaults must
    satisfy their own field.
    """

    name: str
    title: str
    fields: Mapping[str, Field] = field(default_factory=dict)
    options: type | None = None

    def __post_init__(self) -> None:
        for key, spec in self.fields.items():
            if spec.default is not None:
                spec.check(spec.default, f"{self.name}.{key} default")

    @classmethod
    def of(cls, options: type, name: str, title: str) -> "Settings":
        """The settings of ``options``, a dataclass whose every field is declared with :func:`option`."""
        declared = {}
        for item in dataclass_fields(options):
            if _OPTION not in item.metadata:
                raise ValueError(f"{options.__name__}.{item.name} is not declared with option()")
            declared[item.name] = item.metadata[_OPTION]
        return cls(name, title, declared, options)

    def validate(self, value: Any, where: str) -> dict[str, Any]:
        """Return a copy of the supplied ``value`` after rejecting unknown, invalid and inconsistent settings."""
        if self.options is None:
            self._check(value, where)
        else:
            self.resolve(value, where)  # also check the options type's cross-field rules
        return dict(value)

    def with_defaults(self, value: Any, where: str) -> dict[str, Any]:
        """``value`` validated, plus every omitted field that declares a default; values keep their JSON form."""
        return self._fill_defaults(self.validate(value, where))

    def resolve(self, value: Any, where: str = "settings") -> Any:
        """``value`` validated, with every omitted field at its default and ``number`` fields as floats:
        an ``options`` value, else a dict that leaves out omitted fields without a default."""
        self._check(value, where)
        effective = self._fill_defaults(dict(value))
        for key, item in effective.items():
            if self.fields[key].type == "number":
                effective[key] = float(item)
        if self.options is None:
            return effective
        try:
            return self.options(**effective)
        except ValueError as error:
            raise ValueError(f"{where}: {error}") from None

    def _fill_defaults(self, supplied: dict[str, Any]) -> dict[str, Any]:
        for key, spec in self.fields.items():
            if spec.default is not None:
                supplied.setdefault(key, spec.default)
        return supplied

    def _check(self, value: Any, where: str) -> None:
        if not isinstance(value, Mapping):
            raise ValueError(f"{where} must be an object")
        unknown = sorted(set(value) - set(self.fields))
        if unknown:
            if not self.fields:
                raise ValueError(f"{where} accepts no settings; got {', '.join(unknown)}")
            raise ValueError(f"{where} has unknown setting(s): {', '.join(unknown)}")
        for key, item in value.items():
            self.fields[key].check(item, f"{where}.{key}")

    def json_schema(self) -> dict[str, Any]:
        schema: dict[str, Any] = {"type": "object", "additionalProperties": False}
        if not self.fields:
            schema["maxProperties"] = 0
            return schema
        schema["properties"] = {key: spec.schema() for key, spec in self.fields.items()}
        return schema


NO_SETTINGS = Settings("none", "No configurable settings")


__all__ = ["Field", "NO_SETTINGS", "Settings", "boolean", "integer", "number", "option"]
