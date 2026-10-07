"""Run every candidate of an experiment document through the managed network lab."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

from ftlbench.experiments import compare
from ftlbench.experiments.document import load_experiment


def main(argv=None):
    parser = argparse.ArgumentParser(prog="ftlbench run", description=__doc__)
    parser.add_argument("--experiment", type=Path, required=True, help="experiment JSON document")
    parser.add_argument("--output", type=Path, required=True, help="new run directory; never overwritten")
    args = parser.parse_args(argv)
    try:
        return compare.run(load_experiment(args.experiment), args.output)
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"ftlbench run: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
