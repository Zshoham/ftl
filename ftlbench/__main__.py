"""Benchmark file-transfer protocols over emulated network links."""

import argparse
import importlib
import sys

_COMMANDS = {
    "run": ("ftlbench.experiments.run", "Run every candidate of an experiment through the network lab"),
    "protocols": ("ftlbench.registry", "List discoverable protocols and their settings"),
    "schema": ("ftlbench.schema", "Regenerate or check the protocol-derived JSON Schemas"),
}


def main(argv=None):
    arguments = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(
        prog="ftlbench",
        description=__doc__,
    )
    parser.add_argument(
        "command",
        choices=_COMMANDS,
        help="; ".join(
            f"{name}: {description}" for name, (_, description) in _COMMANDS.items()
        ),
    )
    selected = parser.parse_args(arguments[:1])
    module_name, _description = _COMMANDS[selected.command]
    return importlib.import_module(module_name).main(arguments[1:])


if __name__ == "__main__":
    raise SystemExit(main())
