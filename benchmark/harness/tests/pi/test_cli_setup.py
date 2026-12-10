"""CLI selection contracts; fixture mocks are not native qualification."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import cli


class FixedSetupDispatchTests(unittest.TestCase):
    def test_singular_system_uses_the_same_method_for_setup_and_actual_integration_dispatch(self):
        # Retained legacy report tests adjust sys.path during suite collection.
        # Bind the maintained acceptance module explicitly for this CLI test.
        definition = importlib.util.spec_from_file_location(
            "pi_cli_recovery_acceptance", cli.ROOT / "benchmark/harness/recovery.py")
        recovery = importlib.util.module_from_spec(definition)
        definition.loader.exec_module(recovery)
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "result"
            prepared = dict(ready=True, artifact_id="selected-runtime")
            with patch("cli.runtime", return_value=prepared), \
                    patch("methods.contextfs.setup", return_value=dict(ready=True, build_dir='/owned/patched-build')) as setup, \
                    patch("fixtures.sdk_acceptance.acceptance", return_value=dict(status="passed")), \
                    patch.dict(sys.modules, {"recovery": recovery}), \
                    patch.object(recovery, "fixture_acceptance", return_value=dict(status="passed")) as native, \
                    contextlib.redirect_stdout(io.StringIO()):
                result = cli.main(["test", "--setup", "--system", "contextfs", "--level", "integration", "--output", str(output)])
            self.assertEqual(result, 0)
            setup.assert_called_once_with(cli.ROOT, offline=False, ebpf=True)
            self.assertEqual(native.call_args.args[:4], (cli.ROOT, prepared, output / "contextfs", "contextfs"))
            self.assertEqual(native.call_args.args[4], Path('/owned/patched-build'))
            native.assert_called_once()

    def test_context_integration_without_setup_selects_current_configuration_without_building(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / 'result'
            prepared = dict(ready=True, artifact_id='selected-runtime')
            with patch('cli.runtime', return_value=prepared), \
                    patch('methods.contextfs.setup') as setup, \
                    patch('methods.contextfs.prepared_build', return_value=dict(build_dir='/owned/current-off')) as select, \
                    patch('fixtures.sdk_acceptance.acceptance', return_value=dict(status='passed')), \
                    patch('recovery.fixture_acceptance', return_value=dict(status='passed')) as native, \
                    contextlib.redirect_stdout(io.StringIO()):
                result = cli.main(['test', '--systems', 'contextfs', '--level', 'integration',
                                   '--contextfs-ebpf', 'off', '--output', str(output)])
            self.assertEqual(result, 0)
            select.assert_called_once_with(cli.ROOT, ebpf=False)
            self.assertEqual(native.call_args.args[4], Path('/owned/current-off'))
            setup.assert_not_called()

    def test_checked_registered_examples_use_exact_existing_native_inputs(self):
        context = cli.json_file(cli.ROOT / "configs/pi/contextfs-registered.example.json")
        crab = cli.json_file(cli.ROOT / "configs/pi/crab-registered.example.json")
        self.assertEqual(context["system"], "contextfs")
        self.assertEqual(context["image"], cli.json_file(cli.ROOT / "configs/pi/agentsfs.example.json")["image"])
        self.assertEqual(crab["system"], "crab")
        self.assertEqual(crab["native_environment"], cli.json_file(cli.ROOT / "configs/pi/crab.example.json"))

    def test_registered_context_setup_selects_original_ebpf_profile(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "native.json"
            path.write_text(json.dumps(dict(system="contextfs", image="sha256:" + "1" * 64)))
            args = cli.parser().parse_args(["setup", "--systems", "registered-recovery-round",
                "--native-config", str(path), "--contextfs-ebpf", "on"])
            with patch("methods.contextfs.setup", return_value=dict(build_dir="owned-native-build")) as setup:
                result = cli.setup_systems(args, dict(ready=True))
            setup.assert_called_once_with(cli.ROOT, offline=False, ebpf=True)
            self.assertEqual(result["registered-recovery-round"]["build_dir"], "owned-native-build")

    def test_registered_crab_setup_requires_and_verifies_owned_environment(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "native.json"
            reference = dict(directory="/owned/crab", dataset_prefix="owned/unique", base_image="sha256:" + "1" * 64)
            path.write_text(json.dumps(dict(system="crab", native_environment=reference)))
            args = cli.parser().parse_args(["setup", "--systems", "registered-recovery-tool",
                "--native-config", str(path)])
            prepared = dict(artifact_id="exact-selected")
            receipt = dict(owner="agentsfs-pi-native", image="sha256:" + "2" * 64)
            with patch("native_environment.prepare_crab_environment", return_value=receipt) as prepare, \
                    patch("native_environment.inspect_crab_environment", return_value=receipt) as inspect:
                result = cli.setup_systems(args, prepared)
            prepare.assert_called_once_with(cli.ROOT, prepared, dict(reference, offline=False))
            inspect.assert_called_once_with(cli.ROOT, prepared, receipt)
            self.assertEqual(result["registered-recovery-tool"], receipt)
            path.write_text(json.dumps(dict(system="crab")))
            with self.assertRaisesRegex(ValueError, "requires native_environment"):
                cli.setup_systems(args, prepared)


if __name__ == "__main__":
    unittest.main()
