"""Declarative candidate settings: one definition drives runtime validation and JSON Schema.

A protocol declares what an experiment may tune as :class:`Settings`.
:meth:`Settings.validate` rejects unknown keys and wrong types before any output
exists, and :meth:`Settings.json_schema` renders the same constraints for editors
and ``check-jsonschema``; the checked-in schemas are generated from these
definitions (``ftlbench schema``).
"""
from __future__ import annotations

from dataclasses import dataclass, field
import math
from typing import Any, Mapping


@dataclass(frozen=True, slots=True)
class Field:
    """One numeric or boolean setting."""

    type: str
    default: Any = None
    minimum: float | None = None
    exclusive_minimum: float | None = None
    maximum: float | None = None

    def check(self, value: Any, where: str) -> None:
        if self.type == "boolean":
            if not isinstance(value, bool):
                raise ValueError(f"{where} must be a boolean")
            return
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"{where} must be a number")
        if self.type == "integer" and not isinstance(value, int):
            raise ValueError(f"{where} must be an integer")
        if not math.isfinite(value):
            raise ValueError(f"{where} must be finite")
        if self.minimum is not None and value < self.minimum:
            raise ValueError(f"{where} must be >= {self.minimum:g}")
        if self.exclusive_minimum is not None and value <= self.exclusive_minimum:
            raise ValueError(f"{where} must be > {self.exclusive_minimum:g}")
        if self.maximum is not None and value > self.maximum:
            raise ValueError(f"{where} must be <= {self.maximum:g}")

    def schema(self) -> dict[str, Any]:
        result: dict[str, Any] = {"type": self.type}
        for key, value in (("minimum", self.minimum), ("exclusiveMinimum", self.exclusive_minimum),
                           ("maximum", self.maximum), ("default", self.default)):
            if value is not None:
                result[key] = value
        return result


def number(*, default=None, minimum=None, exclusive_minimum=None, maximum=None) -> Field:
    return Field("number", default=default, minimum=minimum, exclusive_minimum=exclusive_minimum,
                 maximum=maximum)


def integer(*, default=None, minimum=None, maximum=None) -> Field:
    return Field("integer", default=default, minimum=minimum, maximum=maximum)


def boolean(*, default=None) -> Field:
    return Field("boolean", default=default)


@dataclass(frozen=True, slots=True)
class Settings:
    """A named settings object; every field is optional and falls back to its default."""

    name: str
    title: str
    fields: Mapping[str, Field] = field(default_factory=dict)

    def validate(self, value: Any, where: str) -> dict[str, Any]:
        """Return a copy of ``value`` after rejecting unknown and invalid settings."""
        if not isinstance(value, Mapping):
            raise ValueError(f"{where} must be an object")
        unknown = sorted(set(value) - set(self.fields))
        if unknown:
            if not self.fields:
                raise ValueError(f"{where} accepts no settings; got {', '.join(unknown)}")
            raise ValueError(f"{where} has unknown setting(s): {', '.join(unknown)}")
        for key, spec in self.fields.items():
            if key in value:
                spec.check(value[key], f"{where}.{key}")
        return dict(value)

    def json_schema(self) -> dict[str, Any]:
        schema: dict[str, Any] = {"type": "object", "additionalProperties": False}
        if not self.fields:
            schema["maxProperties"] = 0
            return schema
        schema["properties"] = {key: spec.schema() for key, spec in self.fields.items()}
        return schema


NO_SETTINGS = Settings("none", "No configurable settings")


__all__ = ["Field", "NO_SETTINGS", "Settings", "boolean", "integer", "number"]
