"""Contract every protocol of a protocol module must satisfy; a new entry is checked automatically.

The default set (module ``protocols``) is checked; set ``FTLBENCH_CONTRACT_MODULES`` to a
comma-separated list of module names or paths to check other protocol modules instead.
"""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

from ftlbench.experiments.lab_contract import PrepareContext, ReceiverContext, SenderContext
from ftlbench import registry
from ftlbench.schema import drift

_MODULES = [item for item in os.environ.get("FTLBENCH_CONTRACT_MODULES", "protocols").split(",") if item]


def protocols():
    """The protocols the checked modules define."""
    names = {registry.load(module) for module in _MODULES}
    return [item for item in registry.protocols() if registry.provider(item.name) in names]


class _Log:
    def line(self, message):
        pass


def _runner(arguments, description, *, cwd=None, env=None):
    import subprocess

    completed = subprocess.run(list(arguments), capture_output=True, text=True, timeout=60,
                               cwd=cwd, env=None if env is None else dict(env))
    if completed.returncode:
        raise RuntimeError(f"{description}: {completed.stderr.strip()}")


class ProtocolContractTests(unittest.TestCase):
    def test_generated_schemas_match_the_registry(self):
        if _MODULES == ["protocols"]:
            self.assertEqual(drift(modules=_MODULES), [],
                             "run `python -m ftlbench schema --module protocols` and commit the result")

    def test_settings_accept_their_defaults_and_reject_unknown_keys(self):
        seen = set()
        for item in protocols():
            settings = item.settings
            if settings.name in seen:
                continue
            seen.add(settings.name)
            with self.subTest(settings=settings.name):
                settings.validate({}, "settings")  # the defaults are also consistent together
                if settings.options is not None:
                    explicit = {key: spec.default for key, spec in settings.fields.items()}
                    self.assertEqual(settings.resolve({}), settings.resolve(explicit))
                with self.assertRaises(ValueError):
                    settings.validate({"not_a_setting": 1}, "settings")

    def test_lab_integrations_prepare_start_and_address_consistently(self):
        """prepare, receiver and adapter_options must agree on the settings keys they exchange."""
        for item in protocols():
            lab = item.lab
            missing = [tool for tool in lab.tools if shutil.which(tool) is None]
            with self.subTest(protocol=item.name):
                if missing:
                    self.skipTest(f"needs {', '.join(missing)}")
                self.assertTrue(1 <= lab.port <= 65535)
                self.assertTrue(lab.describe(item.name))
                with tempfile.TemporaryDirectory() as directory:
                    secrets_dir = Path(directory)
                    tools = {name: shutil.which(name) or "" for name in (*lab.tools, "sh")}
                    tools["python"] = sys.executable
                    prepared = lab.prepare(PrepareContext(
                        protocol=item.name, port=lab.port, secrets_dir=secrets_dir, tools=tools,
                        run=_runner, python_environment=dict(os.environ),
                    ))
                    self.assertTrue(all(secret for secret in prepared.redact))
                    lab.receiver(ReceiverContext(
                        protocol=item.name, port=lab.port, root=secrets_dir / "receiver",
                        scratch=secrets_dir / "receiver-scratch",
                        settings=prepared.settings, tools=tools, log=_Log(),
                    ))
                    options = lab.adapter_options(SenderContext(
                        protocol=item.name, port=lab.port, receiver_root=secrets_dir / "receiver",
                        settings=prepared.settings, options={},
                    ))
                    self.assertNotIn("protocol", options)
                    self.assertTrue(callable(lab.payload_decoder(["a", "b"])),
                                    "a lab integration must say which captured bytes are goodput")


if __name__ == "__main__":
    unittest.main()
