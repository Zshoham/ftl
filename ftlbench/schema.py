"""Generate the checked-in JSON Schemas from their runtime declarations.

``schemas/experiment.schema.json`` renders the experiment declarations of
:mod:`ftlbench.experiments.document`. ``schemas/protocols/`` is derived from
the protocols of the chosen modules (default: every discoverable one): each
settings object, and the candidate schema that applies it by protocol name.
Candidates naming other protocols are accepted with unconstrained settings,
since any module may add protocols; runtime validation is authoritative.
``ftlbench schema --check`` fails when the checked-in files drift.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any, Sequence

from ftlbench import registry
from ftlbench.experiments import document as experiment
from ftlbench.settings import Settings

DRAFT = "https://json-schema.org/draft/2020-12/schema"
SCHEMA_ROOT = Path(__file__).resolve().parents[1] / "schemas"
_GENERATED_DIRECTORY = "protocols"
_NAME = {"type": "string", "pattern": "\\S"}


def _settings_file(settings: Settings) -> str:
    return f"settings-{settings.name}.schema.json"


def _candidate(entries: Sequence[tuple[registry.Protocol, Settings]]) -> dict[str, Any]:
    """A candidate object whose ``settings`` schema is selected by its ``protocol``."""
    return {
        "$schema": DRAFT,
        "title": "Candidate",
        "type": "object",
        "additionalProperties": False,
        "required": ["name", "protocol"],
        "properties": {
            "name": _NAME,
            "protocol": {**_NAME, "examples": [item.name for item, _ in entries]},
            "settings": {"type": "object"},
        },
        "allOf": [
            {
                "if": {"properties": {"protocol": {"const": item.name}}},
                "then": {"properties": {"settings": {"$ref": _settings_file(settings)}}},
            }
            for item, settings in entries
        ],
    }


def _selected(modules: Sequence[str] | None) -> list[registry.Protocol]:
    if modules is None:
        return list(registry.protocols())
    names = {registry.load(module) for module in modules}
    return [item for item in registry.protocols() if registry.provider(item.name) in names]


def documents(modules: Sequence[str] | None = None) -> dict[str, dict[str, Any]]:
    """Every generated schema, keyed by its path relative to ``schemas/``."""
    entries = [(item, item.settings) for item in _selected(modules)]
    result: dict[str, dict[str, Any]] = {
        "experiment.schema.json": {
            "$schema": DRAFT, **experiment.json_schema(f"{_GENERATED_DIRECTORY}/candidate.schema.json"),
        },
    }
    for _, settings in entries:
        document = {"$schema": DRAFT, "title": settings.title, **settings.json_schema()}
        path = f"{_GENERATED_DIRECTORY}/{_settings_file(settings)}"
        if result.setdefault(path, document) != document:
            raise ValueError(f"two different settings objects are both named {settings.name!r}")
    result[f"{_GENERATED_DIRECTORY}/candidate.schema.json"] = _candidate(entries)
    return result


def _render(document: dict[str, Any]) -> str:
    return json.dumps(document, indent=2) + "\n"


def drift(root: Path = SCHEMA_ROOT, modules: Sequence[str] | None = None) -> list[str]:
    """Generated paths whose checked-in content differs, plus stale files in the generated directory."""
    expected = documents(modules)
    problems = [
        path for path, document in expected.items()
        if not (root / path).is_file() or (root / path).read_text(encoding="utf-8") != _render(document)
    ]
    owned = root / _GENERATED_DIRECTORY
    if owned.is_dir():
        problems += [
            f"{_GENERATED_DIRECTORY}/{path.name}" for path in sorted(owned.glob("*.json"))
            if f"{_GENERATED_DIRECTORY}/{path.name}" not in expected
        ]
    return problems


def write(root: Path = SCHEMA_ROOT, modules: Sequence[str] | None = None) -> list[str]:
    """Write every generated schema and remove stale generated files; return what changed."""
    changed = drift(root, modules)
    expected = documents(modules)
    owned = root / _GENERATED_DIRECTORY
    owned.mkdir(parents=True, exist_ok=True)
    for path in sorted(owned.glob("*.json")):
        if f"{_GENERATED_DIRECTORY}/{path.name}" not in expected:
            path.unlink()
    for path, document in expected.items():
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(_render(document), encoding="utf-8")
    return changed


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ftlbench schema", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", type=Path, default=SCHEMA_ROOT,
                        help="schema directory to write or check (default: the repository's schemas/)")
    parser.add_argument("--check", action="store_true",
                        help="exit nonzero, without writing, when a generated schema is out of date")
    parser.add_argument("--module", action="append", dest="modules", metavar="MODULE",
                        help="only the protocols of this module, by dotted name or path (repeatable; "
                             "default: every discoverable protocol)")
    args = parser.parse_args(argv)
    try:
        if args.check:
            problems = drift(args.root, args.modules)
            for path in problems:
                print(f"out of date: {path}", file=sys.stderr)
            return 1 if problems else 0
        for path in write(args.root, args.modules):
            print(f"updated {path}")
    except ValueError as error:
        print(f"ftlbench schema: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
