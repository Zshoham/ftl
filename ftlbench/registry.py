"""Protocol discovery and lookup.

A *protocol module* is any importable Python module (or a ``.py`` file or
package directory) that exports ``PROTOCOLS``, an iterable of
:class:`Protocol` entries. ftlbench finds protocol modules two ways:

* installed packages register them under the ``ftlbench.protocols`` entry-point
  group (``[project.entry-points."ftlbench.protocols"] name = "my_package"``);
  every installed one is loaded on first lookup;
* an experiment, or ``ftlbench protocols --load``, names further modules by
  dotted name or by filesystem path; a path's parent directory is put on
  ``sys.path`` and recorded so the lab's helper processes can import it too.

Two different entries may not share a name. Validation, the managed lab,
JSON Schema generation, reports and ``ftlbench protocols`` all read this
registry; nothing else dispatches on protocol IDs.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import importlib
from importlib import metadata
import json
from pathlib import Path
import sys
from types import ModuleType
from typing import Any, Callable, Iterable, Sequence

from ftlbench.experiments.lab_contract import LabIntegration
from ftlbench.metrics import Metric
from ftlbench.settings import NO_SETTINGS, Settings

ENTRY_POINT_GROUP = "ftlbench.protocols"


@dataclass(frozen=True, slots=True)
class Protocol:
    """One benchmark protocol: a real adapter and the lab receiver it uploads to.

    ``settings`` are the candidate settings an experiment may tune. ``metrics``
    declares telemetry the adapter returns; each becomes a ``proto.<name>`` row
    field that is summarized like any shared metric.
    """

    name: str
    upload: Callable[..., Any]
    lab: LabIntegration
    settings: Settings = NO_SETTINGS
    metrics: tuple[Metric, ...] = ()
    streaming: bool = False


_protocols: dict[str, Protocol] = {}
_providers: dict[str, str] = {}  # protocol name -> module exporting it
_search_path: list[str] = []  # directories added to sys.path for path-referenced modules
_discovered = False


def _register(module: ModuleType, provider: str) -> None:
    entries = getattr(module, "PROTOCOLS", None)
    if entries is None or isinstance(entries, (str, bytes)) or not isinstance(entries, Iterable):
        raise ValueError(f"protocol module {provider!r} must export PROTOCOLS, an iterable of Protocol")
    for entry in entries:
        if not isinstance(entry, Protocol) or not isinstance(entry.name, str) or not entry.name:
            raise ValueError(f"protocol module {provider!r} exports something that is not a named Protocol")
        existing = _protocols.get(entry.name)
        if existing is not None and existing is not entry:
            raise ValueError(
                f"protocol {entry.name!r} is defined by both {_providers[entry.name]!r} and {provider!r}"
            )
        _protocols[entry.name] = entry
        _providers.setdefault(entry.name, provider)


def _discover() -> None:
    global _discovered
    if _discovered:
        return
    _discovered = True
    for entry_point in metadata.entry_points(group=ENTRY_POINT_GROUP):
        try:
            module = entry_point.load()
        except Exception as error:
            raise ValueError(
                f"cannot load protocol entry point {entry_point.name!r} ({entry_point.value}): "
                f"{type(error).__name__}: {error}"
            ) from error
        if not isinstance(module, ModuleType):
            raise ValueError(f"protocol entry point {entry_point.name!r} must name a module, not an object")
        _register(module, module.__name__)


def _is_path(reference: str) -> bool:
    return reference.endswith(".py") or "/" in reference or reference.startswith(".")


def load(reference: str, *, base: Path | None = None) -> str:
    """Import one protocol module and register its ``PROTOCOLS``; return its module name.

    ``reference`` is a dotted module name, or a path to a ``.py`` file or a
    package directory, relative to ``base`` (default: the working directory).
    """
    _discover()
    if not isinstance(reference, str) or not reference.strip():
        raise ValueError("a protocol module reference must be a nonempty string")
    if _is_path(reference):
        path = Path(reference).expanduser()
        path = (path if path.is_absolute() else (base or Path.cwd()) / path).resolve()
        if not (path.is_file() and path.suffix == ".py") and not (path / "__init__.py").is_file():
            raise ValueError(f"protocol module {reference!r} is neither a .py file nor a package directory")
        name, directory = path.stem if path.is_file() else path.name, str(path.parent)
        if directory not in sys.path:
            sys.path.insert(0, directory)
        if directory not in _search_path:
            _search_path.append(directory)
        expected = path if path.is_file() else path / "__init__.py"
    else:
        name, expected = reference, None
    try:
        module = importlib.import_module(name)
    except ImportError as error:
        raise ValueError(f"cannot import protocol module {reference!r}: {error}") from None
    if expected is not None and Path(getattr(module, "__file__", "") or "").resolve() != expected:
        raise ValueError(f"protocol module {reference!r} is shadowed by an already importable {name!r} "
                         f"at {module.__file__}")
    _register(module, module.__name__)
    return module.__name__


def protocol(name: str) -> Protocol:
    """Return a registered protocol or reject the unknown identifier."""
    _discover()
    try:
        return _protocols[name]
    except KeyError:
        known = ", ".join(_protocols) or "none (is a protocol package installed?)"
        raise ValueError(f"unknown protocol {name!r}; registered: {known}") from None


def protocols() -> tuple[Protocol, ...]:
    _discover()
    return tuple(_protocols.values())


def provider(name: str) -> str:
    """The module that exports the named protocol."""
    protocol(name)
    return _providers[name]


def search_path() -> tuple[str, ...]:
    """Directories added for path-referenced modules, for helper processes' ``PYTHONPATH``."""
    return tuple(_search_path)


def _row(item: Protocol) -> dict:
    lab = item.lab
    return {
        "protocol": item.name,
        "module": _providers[item.name],
        "settings": item.settings.name if item.settings.fields else None,
        "settings_fields": sorted(item.settings.fields),
        "streaming": item.streaming,
        "receiver": lab.describe(item.name),
        "port": lab.port,
        "tools": list(lab.tools),
        "python_modules": [module for module, _ in lab.python_modules],
    }


def _table(rows: list[dict]) -> str:
    header = ("protocol", "module", "settings", "receiver")
    body = [(row["protocol"], row["module"], row["settings"] or "-", row["receiver"]) for row in rows]
    widths = [max(len(str(line[index])) for line in (header, *body)) for index in range(len(header))]
    return "\n".join("  ".join(str(value).ljust(width) for value, width in zip(line, widths)).rstrip()
                     for line in (header, *body))


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ftlbench protocols",
                                     description="List every discoverable protocol, its settings and its lab receiver.")
    parser.add_argument("--load", action="append", default=[], metavar="MODULE",
                        help="also load a protocol module by dotted name or path (repeatable)")
    parser.add_argument("--json", action="store_true", help="print the full records as JSON")
    args = parser.parse_args(argv)
    try:
        for reference in args.load:
            load(reference)
        rows = [_row(item) for item in protocols()]
    except ValueError as error:
        print(f"ftlbench protocols: {error}", file=sys.stderr)
        return 1
    print(json.dumps(rows, indent=2) if args.json else _table(rows))
    return 0


__all__ = [
    "ENTRY_POINT_GROUP", "Protocol", "load", "main", "protocol", "protocols", "provider", "search_path",
]
