"""Synthetic release-venv metadata fixtures: no actual interpreter or packages."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace

from scripts import dependency_install_observer as observer
from scripts import dependency_registry_writer as writer


ROOT = Path(__file__).resolve().parents[2]
OK = SimpleNamespace(returncode=0)
FAIL = SimpleNamespace(returncode=1)


class DependencyInstallObserverTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=ROOT)
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.data = self.root / "data"
        self.data.mkdir(mode=0o700)
        self.release = self.root / "releases/release-fixture"
        self.release.mkdir(parents=True, mode=0o700)
        self.copied = self.release / "requirements/dev-frozen.txt"
        self.copied.parent.mkdir()
        self.manifest = self.root / "pins.txt"
        self.manifest.write_text("fixture-a==1.0\nfixture-b==2.0\n")
        self.copied.write_bytes(self.manifest.read_bytes())
        self.venv = self.release / ".venv"
        self.site = self.venv / "lib/python3.13/site-packages"
        self.log = self.data / "dependency-registry/events.jsonl"

    def new(self):
        value = observer.DependencyInstallObserver(self.data, self.release, self.manifest)
        self.addCleanup(value.writer.close)
        return value

    def venv_fixture(self):
        self.site.mkdir(parents=True, mode=0o700)

    def distribution(self, name, version, *, metadata=None):
        target = self.site / (name.replace("-", "_") + "-" + version + ".dist-info")
        target.mkdir(mode=0o700)
        payload = metadata if metadata is not None else f"Name: {name}\nVersion: {version}\n\n"
        (target / "METADATA").write_text(payload)
        return target

    def records(self):
        return {row["record"]["dependency"]["name"]: row["record"]
                for row in map(json.loads, self.log.read_text().splitlines())
                if row["type"] == "record"}

    def receipts(self):
        return {row["dependency"]["name"]: row
                for row in map(json.loads, self.log.read_text().splitlines())
                if row["type"] == "receipt"}

    def test_exact_published_frozen_manifest_has_66_pins(self):
        pins, digest = observer.read_pins(ROOT / "requirements/dev-frozen.txt")
        self.assertEqual(len(pins), 66)
        self.assertEqual(digest, "eb0b64585fd55ee16b0f7e6f2ac85b753c9104dce2c16e1b38afc3f0c017f7c7")

    def test_verified_fresh_venv_addition_and_preexisting_pin(self):
        with self.new() as o:
            o.before_venv()
            self.venv_fixture()
            self.distribution("fixture-b", "1.5")
            o.after_venv(OK)
            o.before_pip()
            self.distribution("fixture-a", "1.0",
                              metadata="Name: fixture-a\nVersion: 1.0\nSummary: SYNTHETIC_PRIVATE_MARKER\n\n")
            # Existing different version upgrade is not newly owned.
            # Remove fixture metadata only, as a synthetic stand-in for the transaction.
            old = self.site / "fixture_b-1.5.dist-info"
            (old / "METADATA").unlink()
            old.rmdir()
            self.distribution("fixture-b", "2.0")
            o.after_pip(OK)
            summary = o.finish()
        registry = self.records()
        self.assertEqual(summary["status"], "complete")
        self.assertIs(summary["completion_acknowledged_in_process"], True)
        self.assertEqual(summary["persisted_completion"], "unconfirmed")
        persisted = writer.classify_persisted_completion(self.log.read_bytes())
        self.assertEqual(persisted["status"], "incomplete")
        self.assertEqual(persisted["terminal_marker"], "candidate")
        self.assertEqual(summary["pins_expected"], 2)
        self.assertEqual(summary["pins_recorded"], 2)
        self.assertEqual(summary["origin_counts"],
                         {"preexisting": 1, "installed_by_this_run": 1, "unknown": 0})
        self.assertEqual(summary["venv_origin"], "installed_by_this_run")
        self.assertEqual(registry["fixture-a"]["origin"], "installed_by_this_run")
        self.assertEqual(registry["fixture-b"]["origin"], "preexisting")
        self.assertTrue(all(not r["cleanup_authorized"] for r in registry.values()))
        self.assertNotIn("SYNTHETIC_PRIVATE_MARKER", self.log.read_text())

    def test_nonzero_transaction_and_mismatched_pin_are_unknown(self):
        with self.new() as o:
            o.before_venv()
            self.venv_fixture()
            o.after_venv(OK)
            o.before_pip()
            self.distribution("fixture-a", "1.0")
            self.distribution("fixture-b", "2.9")
            o.after_pip(FAIL)
            summary = o.finish()
        self.assertEqual(summary["status"], "incomplete")
        self.assertEqual(summary["origin_counts"]["unknown"], 2)
        self.assertTrue(all(r["disposition"] == "preserve" for r in self.records().values()))
        for name in ("fixture-a", "fixture-b"):
            self.assertEqual(self.receipts()[name]["result"], "unknown")
            self.assertIs(self.receipts()[name]["verified"], False)

    def test_success_wrong_version_never_claims_verified_addition(self):
        with self.new() as o:
            o.before_venv()
            self.venv_fixture()
            o.after_venv(OK)
            o.before_pip()
            self.distribution("fixture-a", "1.1")
            self.distribution("fixture-b", "2.0")
            o.after_pip(OK)
            summary = o.finish()
        self.assertEqual(summary["status"], "incomplete")
        self.assertEqual(self.records()["fixture-a"]["origin"], "unknown")
        self.assertEqual(self.records()["fixture-b"]["origin"], "installed_by_this_run")
        self.assertEqual(self.receipts()["fixture-a"]["result"], "unknown")
        self.assertIs(self.receipts()["fixture-a"]["verified"], False)
        self.assertIsNone(self.receipts()["fixture-a"]["version"])
        self.assertEqual(self.receipts()["fixture-b"]["result"], "installed")
        self.assertIs(self.receipts()["fixture-b"]["verified"], True)

    def test_replaced_site_identity_cannot_prove_addition(self):
        with self.new() as o:
            o.before_venv()
            self.venv_fixture()
            o.after_venv(OK)
            o.before_pip()
            self.site.rename(self.site.with_name("old-site-packages"))
            self.site.mkdir(mode=0o700)
            self.distribution("fixture-a", "1.0")
            self.distribution("fixture-b", "2.0")
            o.after_pip(OK)
            summary = o.finish()
        self.assertEqual(summary["status"], "incomplete")
        self.assertEqual(summary["origin_counts"]["unknown"], 2)

    def test_zero_exit_without_verified_venv_readback_keeps_receipt_unknown(self):
        with self.new() as o:
            o.before_venv()
            o.after_venv(OK)
            summary = o.finish()
        receipt = self.receipts()["release-venv"]
        self.assertEqual(receipt["result"], "unknown")
        self.assertIs(receipt["verified"], False)
        self.assertEqual(self.records()["release-venv"]["origin"], "unknown")
        self.assertEqual(summary["status"], "incomplete")

    def test_final_fsync_failure_cannot_acknowledge_completion(self):
        with self.new() as o:
            o.before_venv()
            self.venv_fixture()
            o.after_venv(OK)
            o.before_pip()
            self.distribution("fixture-a", "1.0")
            self.distribution("fixture-b", "2.0")
            o.after_pip(OK)
            before_finish = o._summary()
            self.assertEqual(before_finish["status"], "incomplete")
            self.assertIs(before_finish["completion_acknowledged_in_process"], False)
            with patch.object(writer.os, "fsync", side_effect=OSError("SYNTHETIC_PRIVATE_MARKER")) as sync:
                summary = o.finish()
            self.assertEqual(sync.call_count, 1)
            raw = self.log.read_bytes()
            self.assertEqual(summary["status"], "incomplete")
            self.assertIs(summary["completion_acknowledged_in_process"], False)
            self.assertEqual(summary["persisted_completion"], "unconfirmed")
            last = json.loads(raw.splitlines()[-1])
            self.assertEqual(last["status"], "completion_candidate")
            self.assertIs(last["durable_completion_confirmed"], False)
            persisted = writer.classify_persisted_completion(raw)
            self.assertEqual(persisted["status"], "incomplete")
            self.assertEqual(persisted["terminal_marker"], "candidate")
            self.assertIs(persisted["cleanup_authorized"], False)
            self.assertEqual(o.finish(), summary)
            self.assertEqual(self.log.read_bytes(), raw)

    def test_final_keyboard_interrupt_preserves_incomplete_without_context_retry(self):
        o = self.new()
        interruption = KeyboardInterrupt("synthetic Ctrl+C")
        with patch.object(o.writer, "finish", wraps=o.writer.finish) as finish:
            with self.assertRaises(KeyboardInterrupt) as raised:
                with o:
                    o.before_venv()
                    self.venv_fixture()
                    o.after_venv(OK)
                    o.before_pip()
                    self.distribution("fixture-a", "1.0")
                    self.distribution("fixture-b", "2.0")
                    o.after_pip(OK)
                    with patch.object(writer.os, "fsync", side_effect=interruption) as sync:
                        o.finish()
            self.assertIs(raised.exception, interruption)
            self.assertEqual(sync.call_count, 1)
            raw = self.log.read_bytes()
            summary = o.finish()
            self.assertEqual(finish.call_count, 1)
        self.assertEqual(summary["status"], "incomplete")
        self.assertIs(summary["completion_acknowledged_in_process"], False)
        self.assertEqual(summary["persisted_completion"], "unconfirmed")
        terminals = [json.loads(row) for row in raw.splitlines()
                     if json.loads(row)["type"] == "run_finished"]
        self.assertEqual(len(terminals), 1)
        self.assertEqual(terminals[0]["status"], "completion_candidate")
        persisted = writer.classify_persisted_completion(raw)
        self.assertEqual(persisted["status"], "incomplete")
        self.assertEqual(self.log.read_bytes(), raw)

    def test_interrupted_earlier_append_context_does_not_attempt_terminal(self):
        o = self.new()
        interruption = KeyboardInterrupt("synthetic earlier Ctrl+C")
        with patch.object(o.writer, "finish", wraps=o.writer.finish) as finish:
            with self.assertRaises(KeyboardInterrupt) as raised:
                with o:
                    o.before_venv()
                    self.venv_fixture()
                    with patch.object(writer.os, "fsync", side_effect=interruption):
                        o.after_venv(OK)
            self.assertIs(raised.exception, interruption)
            prior = self.log.read_bytes()
            summary = o.finish()
            finish.assert_not_called()
        self.assertEqual(summary["status"], "incomplete")
        self.assertIs(summary["completion_acknowledged_in_process"], False)
        self.assertNotIn(b"run_finished", prior)
        self.assertEqual(writer.classify_persisted_completion(prior)["status"], "incomplete")
        self.assertEqual(self.log.read_bytes(), prior)

    def test_manifest_mismatch_never_reaches_opt_in_package_step(self):
        with self.new() as o:
            o.before_venv()
            self.venv_fixture()
            o.after_venv(OK)
            self.copied.write_text("fixture-a==1.5\nfixture-b==2.0\n")
            with self.assertRaisesRegex(observer.DependencyObservationError,
                                        "^Dependency recording manifest changed$"):
                o.before_pip()
            summary = o.finish()
        self.assertEqual(summary["status"], "incomplete")
        self.assertEqual(summary["pins_recorded"], 0)

    def test_writer_failure_after_command_does_not_authorize_or_raise(self):
        with self.new() as o:
            o.before_venv()
            self.venv_fixture()
            with patch.object(o.writer, "receipt",
                              side_effect=writer.RegistryWriterError("synthetic write failure")):
                o.after_venv(OK)
            o.before_pip()
            self.distribution("fixture-a", "1.0")
            self.distribution("fixture-b", "2.0")
            o.after_pip(OK)
            summary = o.finish()
        self.assertEqual(summary["status"], "incomplete")
        self.assertEqual(summary["origin_counts"]["unknown"], 2)
        self.assertIs(summary["cleanup_authorized"], False)

    def test_scan_duplicate_malformed_or_aliased_metadata_fails_unknown(self):
        self.venv_fixture()
        self.distribution("fixture-a", "1.0")
        self.distribution("fixture-a", "1.1")
        self.distribution("fixture-b", "2.0", metadata="Name: fixture-b\nName: duplicate\nVersion: 2.0\n\n")
        identity, inventory = observer.scan_pins(self.venv, {"fixture-a": "1.0", "fixture-b": "2.0"})
        self.assertIsNotNone(identity)
        self.assertEqual(inventory, {"fixture-a": ("unknown", None, False),
                                     "fixture-b": ("unknown", None, False)})
        (self.site / "untrusted.pth").write_text("SYNTHETIC_PRIVATE_MARKER")
        identity, inventory = observer.scan_pins(self.venv, {"fixture-a": "1.0", "fixture-b": "2.0"})
        self.assertIsNone(identity)
        self.assertTrue(all(not v[2] for v in inventory.values()))

    def test_unavailable_or_symlink_site_cannot_prove_absence(self):
        identity, inventory = observer.scan_pins(self.venv, {"fixture-a": "1.0"})
        self.assertIsNone(identity)
        self.assertEqual(inventory["fixture-a"], ("unknown", None, False))
        self.site.parent.mkdir(parents=True)
        other = self.root / "synthetic-other"
        other.mkdir(mode=0o700)
        (other / "sentinel").write_text("synthetic")
        self.site.symlink_to(other, target_is_directory=True)
        identity, inventory = observer.scan_pins(self.venv, {"fixture-a": "1.0"})
        self.assertIsNone(identity)
        self.assertEqual(inventory["fixture-a"], ("unknown", None, False))
        self.assertEqual((other / "sentinel").read_text(), "synthetic")

    def test_clean_root_gate_is_nonmutating(self):
        root = self.root / "new-root"
        observer.require_fresh_root(root)
        self.assertFalse(root.exists())
        root.mkdir(mode=0o700)
        observer.require_fresh_root(root)
        data = root / "data"
        data.mkdir(mode=0o700)
        run = data / "run"
        run.mkdir(mode=0o700)
        lock = run / "install-lifecycle.lock"
        lock.touch(mode=0o600)
        observer.require_fresh_root(root, locked=True)
        (root / "current").symlink_to(self.release)
        with self.assertRaisesRegex(observer.DependencyObservationError,
                                    "^Dependency recording requires a clean root$"):
            observer.require_fresh_root(root, locked=True)
        self.assertTrue((root / "current").is_symlink())


if __name__ == "__main__":
    unittest.main()
