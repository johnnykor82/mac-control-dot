"""Opt-in installer flow using only synthetic file and mocked command fixtures."""
from contextlib import ExitStack, redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from scripts import install_mac_control as installer
from scripts import dependency_install_observer as observer
from scripts import dependency_registry_writer as writer


ROOT = Path(__file__).resolve().parents[2]


class DependencyRegistryInstallFlowTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=ROOT)
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name).resolve()
        self.pins, _ = observer.read_pins(ROOT / "requirements/dev-frozen.txt")

    def run_fixture(self, root, *, enabled, fail_pip=False, writer_fail=False, fail_final_sync=False,
                    interrupt_final_sync=False):
        calls = []
        terminal_calls = []
        interruption = KeyboardInterrupt("synthetic final Ctrl+C")
        dest = root / "releases/release-fixture"
        data = root / "data"
        site = dest / ".venv/lib/python3.13/site-packages"
        def paths(value):
            self.assertEqual(value, root)
            return {"root": root, "data": data, "releases": dest.parent,
                    "release": dest, "current": root / "current"}

        def copy_source(value):
            self.assertEqual(value, dest)
            copied = dest / "requirements/dev-frozen.txt"
            copied.parent.mkdir()
            copied.write_bytes((ROOT / "requirements/dev-frozen.txt").read_bytes())

        def fake_run(argv, **kwargs):
            calls.append(([str(arg).replace(str(root), "<ROOT>") for arg in argv], kwargs))
            self.assertEqual(argv[0], "/fixture-uv")
            if argv[1] == "venv":
                site.mkdir(parents=True, mode=0o700)
            elif argv[1:3] == ["pip", "install"]:
                if fail_pip:
                    raise RuntimeError("SYNTHETIC_INSTALL_FAILURE")
                for name, version in self.pins.items():
                    target = site / (name.replace("-", "_") + "-" + version + ".dist-info")
                    target.mkdir(mode=0o700)
                    (target / "METADATA").write_text(f"Name: {name}\nVersion: {version}\n\n")
            else:
                self.fail("Unexpected command in synthetic install")
            return SimpleNamespace(returncode=0)

        def activate(value, selected):
            self.assertEqual((value, selected), (root, dest))
            (root / "current").symlink_to(dest)

        # Only the existing local fixture directory creation is real. Every
        # installer operation involving commands, service, package manager or
        # user workspace is mocked; no real GUI/launchd/auth/network is touched.
        with ExitStack() as stack:
            stack.enter_context(patch.object(installer, "paths", side_effect=paths))
            stack.enter_context(patch.object(installer, "find_uv", return_value="/fixture-uv"))
            stack.enter_context(patch("mac_control.workspace_config.provision",
                                      return_value={"workspace_root": "synthetic"}))
            stack.enter_context(patch.object(installer, "copy_source", side_effect=copy_source))
            run = stack.enter_context(patch.object(installer, "run", side_effect=fake_run))
            stack.enter_context(patch.object(installer, "smoke"))
            stack.enter_context(patch.object(installer, "_verified_release", return_value=dest))
            activate_mock = stack.enter_context(patch.object(installer, "_activate_release_locked", side_effect=activate))
            stack.enter_context(patch.object(installer, "_install_manager_launcher"))
            stack.enter_context(patch("scripts.setup_cli_commands.register", return_value={"status": "fixture"}))
            stack.enter_context(patch("scripts.setup_tmux_dependency.ensure", return_value={"available": True}))
            stack.enter_context(patch.object(installer, "_release_cleanup_locked", return_value={"status": "fixture"}))
            # Never execute even the existing failure-path deletion, just verify its call.
            removal = stack.enter_context(patch.object(installer.shutil, "rmtree"))
            if writer_fail:
                stack.enter_context(patch.object(writer.DependencyRegistryWriter, "receipt",
                                                 side_effect=writer.RegistryWriterError("synthetic receipt error")))
            if fail_final_sync or interrupt_final_sync:
                original_finish = writer.DependencyRegistryWriter.finish
                def final_sync_fault(instance, **kwargs):
                    terminal_calls.append(True)
                    fault = interruption if interrupt_final_sync else OSError("synthetic final sync failure")
                    with patch.object(writer.os, "fsync", side_effect=fault):
                        return original_finish(instance, **kwargs)
                stack.enter_context(patch.object(writer.DependencyRegistryWriter, "finish", final_sync_fault))
            if fail_pip:
                with self.assertRaisesRegex(RuntimeError, "^SYNTHETIC_INSTALL_FAILURE$"):
                    installer.install(root, with_gui=False, record_dependencies=enabled)
                removal.assert_called_once_with(dest)
                activate_mock.assert_not_called()
                result = None
            elif interrupt_final_sync:
                with self.assertRaises(KeyboardInterrupt) as raised:
                    installer.install(root, with_gui=False, record_dependencies=enabled)
                self.assertIs(raised.exception, interruption)
                removal.assert_not_called()
                activate_mock.assert_called_once_with(root, dest)
                self.assertEqual(len(terminal_calls), 1)
                result = None
            else:
                result = installer.install(root, with_gui=False, record_dependencies=enabled)
                removal.assert_not_called()
                activate_mock.assert_called_once_with(root, dest)
            self.assertEqual(run.call_count, 2)
        return calls, result, data

    def test_opt_in_records_all_66_pins_and_default_does_not_change_commands(self):
        baseline_calls, baseline, base_data = self.run_fixture(self.tmp / "disabled", enabled=False)
        enabled_calls, enabled, data = self.run_fixture(self.tmp / "enabled", enabled=True)
        self.assertEqual(baseline_calls, enabled_calls)
        self.assertEqual(baseline_calls, [
            (["/fixture-uv", "venv", "--managed-python", "--python", "3.13",
              "<ROOT>/releases/release-fixture/.venv"], {"timeout": 180}),
            (["/fixture-uv", "pip", "install", "--python",
              "<ROOT>/releases/release-fixture/.venv/bin/python", "-r",
              "<ROOT>/releases/release-fixture/requirements/dev-frozen.txt"], {"timeout": 600}),
        ])
        self.assertNotIn("dependency_registry", baseline)
        self.assertFalse((base_data / "dependency-registry").exists())
        summary = enabled["dependency_registry"]
        self.assertEqual(summary["status"], "complete")
        self.assertIs(summary["completion_acknowledged_in_process"], True)
        self.assertEqual(summary["persisted_completion"], "unconfirmed")
        self.assertEqual(summary["pins_expected"], 66)
        self.assertEqual(summary["pins_recorded"], 66)
        self.assertEqual(summary["origin_counts"]["installed_by_this_run"], 66)
        self.assertIs(summary["cleanup_authorized"], False)
        rows = [json.loads(x) for x in (data / "dependency-registry/events.jsonl").read_text().splitlines()]
        records = [row["record"] for row in rows if row["type"] == "record"]
        self.assertEqual(len(records), 67)
        self.assertTrue(all(r["disposition"] == "preserve" for r in records))
        self.assertEqual(rows[-1]["status"], "completion_candidate")
        self.assertIs(rows[-1]["durable_completion_confirmed"], False)
        persisted = writer.classify_persisted_completion((data / "dependency-registry/events.jsonl").read_bytes())
        self.assertEqual(persisted["status"], "incomplete")
        self.assertEqual(persisted["terminal_marker"], "candidate")
        self.assertEqual(set(enabled) - set(baseline), {"dependency_registry"})
        for key in ("status", "created_new_release", "native_gui", "remote_https_oauth"):
            self.assertEqual(enabled[key], baseline[key])

    def test_pipeline_failure_preserves_existing_failure_decision(self):
        base_calls, _, base_data = self.run_fixture(self.tmp / "disabled-failure", enabled=False, fail_pip=True)
        enabled_calls, _, data = self.run_fixture(self.tmp / "enabled-failure", enabled=True, fail_pip=True)
        self.assertEqual(base_calls, enabled_calls)
        self.assertFalse((base_data / "dependency-registry").exists())
        rows = [json.loads(x) for x in (data / "dependency-registry/events.jsonl").read_text().splitlines()]
        self.assertEqual(rows[-1]["status"], "incomplete")
        records = [row["record"] for row in rows if row["type"] == "record"]
        # Aggregate venv evidence only; no fabricated package-addition receipt.
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["dependency"]["name"], "release-venv")
        self.assertIs(records[0]["cleanup_authorized"], False)

    def test_late_writer_failure_keeps_normal_command_flow_and_unknown(self):
        base_calls, _, _ = self.run_fixture(self.tmp / "base-writer", enabled=False)
        enabled_calls, result, _ = self.run_fixture(self.tmp / "bad-writer", enabled=True, writer_fail=True)
        self.assertEqual(base_calls, enabled_calls)
        self.assertEqual(result["dependency_registry"]["status"], "incomplete")
        self.assertEqual(result["dependency_registry"]["origin_counts"]["unknown"], 66)

    def test_final_sync_failure_retains_normal_flow_but_no_completion_ack(self):
        base_calls, _, _ = self.run_fixture(self.tmp / "base-final-sync", enabled=False)
        enabled_calls, result, data = self.run_fixture(self.tmp / "bad-final-sync", enabled=True,
                                                       fail_final_sync=True)
        self.assertEqual(base_calls, enabled_calls)
        summary = result["dependency_registry"]
        self.assertEqual(summary["status"], "incomplete")
        self.assertIs(summary["completion_acknowledged_in_process"], False)
        self.assertEqual(summary["persisted_completion"], "unconfirmed")
        raw = (data / "dependency-registry/events.jsonl").read_bytes()
        last = json.loads(raw.splitlines()[-1])
        self.assertEqual(last["status"], "completion_candidate")
        self.assertIs(last["durable_completion_confirmed"], False)
        persisted = writer.classify_persisted_completion(raw)
        self.assertEqual(persisted["status"], "incomplete")
        self.assertEqual(persisted["terminal_marker"], "candidate")
        self.assertIs(persisted["cleanup_authorized"], False)
        self.assertEqual(sum(json.loads(line)["type"] == "run_finished"
                             for line in raw.splitlines()), 1)

    def test_final_keyboard_interrupt_preserves_original_installer_outcome_no_retry(self):
        base_calls, _, _ = self.run_fixture(self.tmp / "base-interrupt", enabled=False)
        enabled_calls, result, data = self.run_fixture(self.tmp / "interrupted-final", enabled=True,
                                                       interrupt_final_sync=True)
        self.assertEqual(base_calls, enabled_calls)
        self.assertIsNone(result)
        raw = (data / "dependency-registry/events.jsonl").read_bytes()
        terminals = [json.loads(line) for line in raw.splitlines()
                     if json.loads(line)["type"] == "run_finished"]
        self.assertEqual(len(terminals), 1)
        self.assertEqual(terminals[0]["status"], "completion_candidate")
        self.assertIs(terminals[0]["durable_completion_confirmed"], False)
        persisted = writer.classify_persisted_completion(raw)
        self.assertEqual(persisted["status"], "incomplete")
        self.assertEqual(persisted["terminal_marker"], "candidate")
        self.assertIs(persisted["cleanup_authorized"], False)

    def test_writer_initialization_failure_stops_before_installer_or_packages(self):
        root = self.tmp / "writer-init-failure"
        info = {"root": root, "data": root / "data", "releases": root / "releases",
                "release": root / "releases/release-fixture", "current": root / "current"}
        with patch.object(installer, "paths", return_value=info), \
                patch.object(observer, "DependencyRegistryWriter",
                             side_effect=writer.RegistryWriterError("synthetic writer failure")), \
                patch.object(installer, "_install_locked") as install_path, \
                patch.object(installer, "run") as run:
            with self.assertRaisesRegex(writer.RegistryWriterError, "^synthetic writer failure$"):
                installer.install(root, record_dependencies=True)
        install_path.assert_not_called()
        run.assert_not_called()
        self.assertFalse((root / "releases").exists())
        self.assertFalse((root / "current").exists())

    def test_existing_product_rejected_before_lock_or_commands(self):
        root = self.tmp / "existing"
        root.mkdir(mode=0o700)
        marker = root / ".mac-control-dot-installer-owned"
        marker.write_text("synthetic existing installation")
        with patch.object(installer, "_lifecycle_lock") as lock, patch.object(installer, "run") as run:
            with self.assertRaisesRegex(observer.DependencyObservationError,
                                        "^Dependency recording requires a clean root$"):
                installer.install(root, record_dependencies=True)
        lock.assert_not_called()
        run.assert_not_called()
        self.assertEqual(marker.read_text(), "synthetic existing installation")

    def test_cli_rejects_all_noninstall_modes_before_mutation(self):
        for mode in ("--update", "--setup", "--rollback", "--uninstall", "--purge",
                     "--releases-cleanup", "--enable-funnel", "--status", "--plan"):
            with self.subTest(mode=mode), patch("sys.argv", ["installer", mode, "--record-dependencies"]), \
                    patch.object(installer, "paths") as paths, redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as result:
                    installer.main()
                self.assertEqual(result.exception.code, 2)
                paths.assert_not_called()

    def test_default_public_install_calls_do_not_pass_optional_flag(self):
        fake = self.tmp / "cli-default"
        with patch("sys.argv", ["installer", "--install", "--root", str(fake), "--without-gui"]), \
                patch("sys.stdin.isatty", return_value=False), \
                patch.object(installer, "paths", return_value={"root": fake}), \
                patch.object(installer, "install", return_value={"status": "setup_incomplete"}) as run, \
                redirect_stdout(io.StringIO()):
            installer.main()
        run.assert_called_once_with(fake, False, workspace_requested=None, install_tmux=False)


if __name__ == "__main__":
    unittest.main()
