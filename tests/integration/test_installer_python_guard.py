"""Offline verification of the installer's Python 3.10 bootstrap guard.

src/mac_control uses 3.10+ syntax (slots dataclasses), so every installer
action that imports it in-process must re-exec a modern interpreter or refuse
with an actionable message — before any installation root is created.
"""
from __future__ import annotations

import argparse
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import install_mac_control as ic

OLD_PYTHON = (3, 9, 6, "final", 0)


def src_args(**overrides):
    values = {"install": False, "setup": False, "update": False,
              "rollback": False, "status": False, "purge": False,
              "uninstall": False, "releases_cleanup": False}
    values.update(overrides)
    return argparse.Namespace(**values)


class InstallerPythonGuardTests(unittest.TestCase):
    def test_src_action_refuses_without_modern_candidate(self):
        with patch.object(sys, "version_info", OLD_PYTHON), \
                patch.object(ic, "_candidate_pythons", return_value=[]):
            with self.assertRaisesRegex(RuntimeError, r"Python 3\.10\+ \(found 3\.9\.6\)"):
                ic._reexec_or_refuse_src_actions(src_args(install=True))

    def test_src_action_reexecs_found_modern_candidate(self):
        with patch.object(sys, "version_info", OLD_PYTHON), \
                patch.object(ic, "_candidate_pythons", return_value=["/fake/python3.13"]), \
                patch.object(ic, "_is_python_310_plus", return_value=True), \
                patch.object(ic.os, "execv") as execv, \
                patch.object(sys, "argv", ["install_mac_control.py", "--install"]):
            ic._reexec_or_refuse_src_actions(src_args(install=True))
        execv.assert_called_once()
        executable, argv = execv.call_args[0]
        self.assertEqual(executable, "/fake/python3.13")
        self.assertEqual(argv[0], "/fake/python3.13")
        self.assertTrue(argv[1].endswith("install_mac_control.py"))
        self.assertEqual(argv[2:], ["--install"])

    def test_non_src_actions_are_not_guarded_on_old_python(self):
        # --plan does not import src: no guard, no re-exec. (--uninstall and
        # --releases-cleanup DO import src lazily and are guarded; see below.)
        with patch.object(sys, "version_info", OLD_PYTHON), \
                patch.object(ic, "_candidate_pythons", return_value=[]), \
                patch.object(ic.os, "execv") as execv:
            ic._reexec_or_refuse_src_actions(src_args())
        execv.assert_not_called()

    def test_uninstall_and_releases_cleanup_reexec_found_modern_candidate(self):
        for flag in ("uninstall", "releases_cleanup"):
            with self.subTest(flag=flag), \
                    patch.object(sys, "version_info", OLD_PYTHON), \
                    patch.object(ic, "_candidate_pythons", return_value=["/fake/python3.13"]), \
                    patch.object(ic, "_is_python_310_plus", return_value=True), \
                    patch.object(ic.os, "execv") as execv, \
                    patch.object(sys, "argv", ["install_mac_control.py", "--" + flag.replace("_", "-")]):
                ic._reexec_or_refuse_src_actions(src_args(**{flag: True}))
            execv.assert_called_once()
            executable, argv = execv.call_args[0]
            self.assertEqual(executable, "/fake/python3.13")
            self.assertEqual(argv[0], "/fake/python3.13")
            self.assertTrue(argv[1].endswith("install_mac_control.py"))
            self.assertEqual(argv[2:], ["--" + flag.replace("_", "-")])

    def test_uninstall_and_releases_cleanup_refuse_without_modern_candidate(self):
        for flag in ("uninstall", "releases_cleanup"):
            with self.subTest(flag=flag), \
                    patch.object(sys, "version_info", OLD_PYTHON), \
                    patch.object(ic, "_candidate_pythons", return_value=[]):
                with self.assertRaisesRegex(RuntimeError,
                                             r"Python 3\.10\+ \(found 3\.9\.6\).*brew install python@3\.13"):
                    ic._reexec_or_refuse_src_actions(src_args(**{flag: True}))

    def test_uninstall_refusal_precedes_any_removal(self):
        # Guard fires inside main() before dispatch: refusal, nothing removed.
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve() / "installation"
            argv = ["install_mac_control.py", "--uninstall", "--root", str(root)]
            with patch.object(sys, "version_info", OLD_PYTHON), \
                    patch.object(sys, "argv", argv), \
                    patch.object(ic, "_candidate_pythons", return_value=[]):
                with self.assertRaisesRegex(RuntimeError, r"3\.10"):
                    ic.main()
            self.assertFalse(root.exists())

    @unittest.skipIf(sys.version_info < (3, 10), "test runner is already modern")
    def test_modern_interpreter_is_a_noop(self):
        ic._reexec_or_refuse_src_actions(src_args(install=True))

    def test_plan_runs_end_to_end_on_old_python_without_guard(self):
        with tempfile.TemporaryDirectory() as temp:
            # Resolve: the product-root guard rejects symlinked parents (macOS /var, /tmp).
            root = Path(temp).resolve() / "installation"
            argv = ["install_mac_control.py", "--plan", "--root", str(root)]
            with patch.object(sys, "version_info", OLD_PYTHON), \
                    patch.object(sys, "argv", argv), \
                    patch.object(ic, "_candidate_pythons", return_value=[]), \
                    patch.object(ic.os, "execv") as execv, \
                    patch("sys.stdout.write"):
                self.assertEqual(ic.main(), 0)
            execv.assert_not_called()
            self.assertFalse(root.exists())

    def test_install_refusal_precedes_root_creation(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve() / "installation"
            argv = ["install_mac_control.py", "--install", "--root", str(root)]
            with patch.object(sys, "version_info", OLD_PYTHON), \
                    patch.object(sys, "argv", argv), \
                    patch.object(ic, "_candidate_pythons", return_value=[]), \
                    patch.object(ic.sys.stdin, "isatty", return_value=False):
                with self.assertRaisesRegex(RuntimeError, r"3\.10"):
                    ic.main()
            self.assertFalse(root.exists())

    def test_candidate_scan_finds_real_modern_interpreter(self):
        # The test runner itself must qualify; guards the candidate/version logic.
        self.assertTrue(ic._is_python_310_plus(sys.executable))


if __name__ == "__main__":
    unittest.main()