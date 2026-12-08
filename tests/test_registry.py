"""Protocol modules found by entry point or named by an experiment, from anywhere on disk."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import uuid

from ftlbench import registry
from ftlbench.api import Settings, integer, number
from ftlbench.experiments.document import load_experiment, resolve_experiment

PLUGIN = '''
from ftlbench.api import LabIntegration, Protocol, Settings, integer, number


class Lab(LabIntegration):
    port = 9999

    def describe(self, protocol):
        return "a test receiver"


def upload(source, files, options, timeout):
    return None


PROTOCOLS = (
    Protocol({name!r}, upload, Lab(),
             settings=Settings({name!r} + "-options", "Test options", {{
                 "chunk": integer(default=1, minimum=1),
                 "pace": number(exclusive_maximum=2 ** 54),  # optional, without a default
             }})),
)
'''


def plugin(directory: Path, protocol: str) -> tuple[str, Path]:
    """A protocol module file with a unique module name, defining one protocol."""
    module = f"plugin_{uuid.uuid4().hex}"
    path = directory / f"{module}.py"
    path.write_text(PLUGIN.format(name=protocol))
    return module, path


def experiment(protocol: str, **extra):
    return {"schema_version": 3, "candidates": [{"name": "c", "protocol": protocol, "settings": {"chunk": 4}}],
            "workload": {"files": [{"path": "data", "size_bytes": 1}]}, **extra}


class RegistryTests(unittest.TestCase):
    def test_installed_default_set_is_discovered_by_entry_point(self):
        self.assertEqual(registry.provider("bsr"), "protocols")

    def test_experiment_loads_a_protocol_module_by_path_relative_to_itself(self):
        name = f"proto-{uuid.uuid4().hex[:8]}"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "plugins").mkdir()
            module, _ = plugin(root / "plugins", name)
            document = root / "experiment.json"
            document.write_text(json.dumps(experiment(name, protocols=[f"plugins/{module}.py"])))
            resolved = load_experiment(document)
            self.assertEqual(resolved.candidates[0].settings, {"chunk": 4})
            # The saved document names the defining module, not the path it was found by.
            self.assertEqual(resolved.document["protocols"], [module])
            self.assertEqual(resolve_experiment(resolved.document).document, resolved.document)
            self.assertIn(str(root / "plugins"), registry.search_path())
            with self.assertRaisesRegex(ValueError, "unknown setting"):
                resolve_experiment(experiment(name) | {"candidates": [
                    {"name": "c", "protocol": name, "settings": {"typo": 1}}]})

    def test_plugin_settings_keep_omissions_and_reject_values_rounding_onto_a_bound(self):
        name = f"proto-{uuid.uuid4().hex[:8]}"
        with tempfile.TemporaryDirectory() as directory:
            module, _ = plugin(Path(directory), name)
            resolved = resolve_experiment(experiment(name, protocols=[f"{directory}/{module}.py"]))
        settings = registry.protocol(name).settings
        # The candidate records what was supplied; the adapter's value adds defaults but invents no "pace".
        self.assertEqual(resolved.candidates[0].settings, {"chunk": 4})
        self.assertEqual(settings.resolve(resolved.candidates[0].settings), {"chunk": 4})
        self.assertEqual(settings.resolve({}), {"chunk": 1})
        self.assertEqual(settings.resolve({"pace": 2 ** 53}), {"chunk": 1, "pace": float(2 ** 53)})
        # 2**54 - 1 is below the exclusive maximum, but the adapter's float would be exactly 2**54.
        with self.assertRaisesRegex(ValueError, r"candidate c settings\.pace as a float must be <"):
            resolve_experiment(experiment(name) | {"candidates": [
                {"name": "c", "protocol": name, "settings": {"pace": 2 ** 54 - 1}}]})
        with self.assertRaisesRegex(ValueError, "as a float"):
            settings.resolve({"pace": 2 ** 54 - 1})
        # A value that rounds but stays in range is recorded exactly; only the adapter sees the float.
        exact = resolve_experiment(experiment(name) | {"candidates": [
            {"name": "c", "protocol": name, "settings": {"pace": 2 ** 53 + 1}}]})
        self.assertEqual(exact.document["candidates"][0]["settings"], {"pace": 2 ** 53 + 1})

    def test_a_settings_default_must_satisfy_its_own_field(self):
        with self.assertRaisesRegex(ValueError, "bad.chunk default must be >= 1"):
            Settings("bad", "Bad", {"chunk": integer(default=0, minimum=1)})
        with self.assertRaisesRegex(ValueError, "bad.pace default as a float"):
            Settings("bad", "Bad", {"pace": number(default=2 ** 54 - 1, exclusive_maximum=2 ** 54)})

    def test_two_modules_cannot_define_the_same_protocol_name(self):
        name = f"proto-{uuid.uuid4().hex[:8]}"
        with tempfile.TemporaryDirectory() as directory:
            _, first = plugin(Path(directory), name)
            _, second = plugin(Path(directory), name)
            _, shadow = plugin(Path(directory), "http")
            registry.load(str(first))
            for path in (second, shadow):
                with self.subTest(path=path.name), self.assertRaisesRegex(ValueError, "defined by both"):
                    registry.load(str(path))

    def test_unusable_references_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            empty = Path(directory) / f"empty_{uuid.uuid4().hex}.py"
            empty.write_text("VALUE = 1\n")
            with self.assertRaisesRegex(ValueError, "must export PROTOCOLS"):
                registry.load(str(empty))
            with self.assertRaisesRegex(ValueError, "neither a .py file nor a package"):
                registry.load(str(Path(directory) / "missing.py"))
        with self.assertRaisesRegex(ValueError, "cannot import"):
            registry.load("no_such_protocol_module_anywhere")
        with self.assertRaisesRegex(ValueError, "unknown protocol 'nope'"):
            resolve_experiment(experiment("nope"))

    def test_protocols_command_lists_a_loaded_module(self):
        name = f"proto-{uuid.uuid4().hex[:8]}"
        with tempfile.TemporaryDirectory() as directory:
            module, path = plugin(Path(directory), name)
            completed = subprocess.run(
                [sys.executable, "-m", "ftlbench", "protocols", "--json", "--load", str(path)],
                capture_output=True, text=True, timeout=30,
            )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        rows = {row["protocol"]: row for row in json.loads(completed.stdout)}
        self.assertEqual(rows[name]["module"], module)
        self.assertEqual(rows["http"]["module"], "protocols")


if __name__ == "__main__":
    unittest.main()
