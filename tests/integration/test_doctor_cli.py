"""maccontrol doctor emits a structured, actionable JSON report."""
import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from scripts import maccontrol_manager as manager
from scripts import doctor_mac_control as doctor


class DoctorCliTests(unittest.TestCase):
    def test_doctor_prints_machine_readable_status(self):
        fake = doctor.combine({"terminal": {"status": "ready"}})
        with patch.object(doctor, "collect", return_value=fake) as collect:
            output = io.StringIO()
            with redirect_stdout(output):
                code = manager.main(["--root", "/tmp/doctor-fixture", "doctor"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output.getvalue())["status"], "INCOMPLETE")
        collect.assert_called_once_with(Path("/tmp/doctor-fixture").resolve())


    def test_doctor_uses_runtime_tmux_discovery_not_inherited_path(self):
        # The installed GUI/SSH service may inherit a minimal PATH.
        # Probe the same late-bound Homebrew detection used by MCP itself.
        with patch("mac_control.tmux_runtime.locate", return_value="/opt/homebrew/bin/tmux") as locate, \
             patch.object(doctor.shutil, "which", side_effect=lambda n: "/bin/zsh" if n=="zsh" else None), \
             patch("scripts.guided_setup._gui_call", return_value={"accessibility_trusted":False,"screen_capture_trusted":False}):
            report=doctor.collect(Path("/tmp/doctor-fixture").resolve())
        self.assertEqual(report["components"]["pty"]["status"],"ready")
        locate.assert_called_once()


if __name__ == "__main__":
    unittest.main()
