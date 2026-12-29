"""Guard: release builds copy ONLY scripts/install_manifest.txt entries.

Every tracked ``src/mac_control/*.py`` module must be listed there, or a
release silently ships without it (remote_mount.py imports file_link_route
unconditionally -> ImportError at remote-service start on a release build).
"""
import subprocess
import unittest
from pathlib import Path


class InstallManifestCoverageTests(unittest.TestCase):
    def test_tracked_mac_control_modules_are_in_install_manifest(self):
        root = Path(__file__).resolve().parents[2]
        if not (root / ".git").exists():
            self.skipTest("manifest coverage guard requires a git checkout")
        tracked = subprocess.check_output(
            ["git", "-C", str(root), "ls-files", "src/mac_control/*.py"],
            text=True).splitlines()
        self.assertTrue(tracked, "pathspec matched no tracked modules")
        manifest = (root / "scripts" / "install_manifest.txt").read_text(
            encoding="utf-8").splitlines()
        missing = sorted(set(tracked) - set(manifest))
        self.assertEqual(missing, [],
                         f"tracked modules missing from install_manifest.txt: {missing}")


if __name__ == "__main__":
    unittest.main()