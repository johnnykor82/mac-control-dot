"""Regression tests for user-visible mclog/maccontrol CLI registration."""
from __future__ import annotations

import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from scripts import setup_cli_commands as cli


class CliRegistrationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name).resolve() / "owner"
        self.home.mkdir()
        self.root = self.home / "MacControlDot"
        (self.root / "current/bin").mkdir(parents=True)
        (self.root / "bin").mkdir()
        for command in ("mclog", "maccontrol"):
            path = self.root / ("current/bin/mclog" if command == "mclog" else "bin/maccontrol")
            path.write_text('#!/bin/sh\nprintf "%s\\n" ' + command + '\n')
            path.chmod(0o700)

    def register(self, path="/usr/bin:/bin"):
        return cli.register(self.root, home=self.home, environ={"PATH": path})

    def test_mclog_and_maccontrol_work_via_path_without_sudo(self):
        result = self.register()
        self.assertEqual(result["path"], "added_to_zprofile")
        self.assertEqual(result["mclog"], "registered")
        self.assertEqual(result["maccontrol"], "registered")
        self.assertTrue((self.home / ".zprofile").exists())
        for command in ("mclog", "maccontrol"):
            output = subprocess.check_output(
                [command+"-dot"], text=True, env={**os.environ,
                    "PATH": str(self.home / ".local/bin") + ":/usr/bin:/bin"})
            self.assertEqual(output.strip(), command)

    def test_registration_is_idempotent_and_uninstall_clean(self):
        first = self.register()
        original = (self.home / ".zprofile").read_text()
        second = self.register()
        self.assertEqual(second["mclog"], "already_registered")
        self.assertEqual(second["maccontrol"], "already_registered")
        self.assertEqual((self.home / ".zprofile").read_text(), original)
        removed = cli.unregister(self.root, home=self.home)
        self.assertEqual(removed["mclog"], "removed")
        self.assertEqual(removed["maccontrol"], "removed")
        self.assertEqual(removed["root_mclog"], "removed")
        self.assertNotIn(cli.START, (self.home / ".zprofile").read_text())
        self.assertEqual(cli.unregister(self.root, home=self.home)["mclog"], "preserved")

    def test_preserve_foreign_user_command_and_existing_profile(self):
        bin_dir = self.home / ".local/bin"
        bin_dir.mkdir(parents=True)
        foreign = bin_dir / "mclog-dot"
        foreign.write_text("#!/bin/sh\necho FOREIGN\n")
        existing = self.home / ".zprofile"
        existing.write_text("# my profile\nexport TEST=1\n")
        result = self.register()
        self.assertEqual(result["mclog"], "conflict")
        self.assertEqual(result["mclog_resolution"]["status"], "approval_required")
        self.assertIn("FOREIGN", foreign.read_text())
        self.assertEqual(result["maccontrol"], "registered")
        self.assertTrue(existing.read_text().startswith("# my profile\nexport TEST=1\n"))
        # Foreign launcher survives and may rely on the same local/bin PATH.
        outcome = cli.unregister(self.root, home=self.home)
        self.assertEqual(foreign.read_text(), "#!/bin/sh\necho FOREIGN\n")
        self.assertEqual(outcome["path"], "preserved")
        self.assertEqual(existing.read_text(), "# my profile\nexport TEST=1\n"+cli.PROFILE_BLOCK)

    def test_unrelated_root_uninstall_preserves_other_owner_cli_and_profile(self):
        self.register()
        profile = self.home/".zprofile"
        before = profile.read_bytes()
        alias = self.home/".local/bin/maccontrol-dot"
        original = alias.read_bytes()
        other = self.home/"different-installation"
        other.mkdir()
        result = cli.unregister(other, home=self.home)
        self.assertEqual(result["maccontrol"],"preserved")
        self.assertEqual(result["path"],"preserved")
        self.assertEqual(profile.read_bytes(),before)
        self.assertEqual(alias.read_bytes(),original)

    def test_uninstall_preserves_shared_path_if_unrelated_local_tool_remains(self):
        self.register()
        profile = self.home/".zprofile"
        before = profile.read_bytes()
        other = self.home/".local/bin/foreign-tool"
        other.write_text("owner tool")
        result = cli.unregister(self.root, home=self.home)
        self.assertEqual(result["maccontrol"],"removed")
        self.assertEqual(result["path"],"preserved")
        self.assertEqual(profile.read_bytes(),before)
        self.assertEqual(other.read_text(),"owner tool")

    def test_refuse_foreign_symlink_without_following(self):
        outside = self.home / "outside"
        outside.write_text("protected")
        userbin = self.home / ".local/bin"
        userbin.mkdir(parents=True)
        (userbin / "mclog-dot").symlink_to(outside)
        result = self.register()
        self.assertEqual(result["mclog"], "conflict")
        cli.unregister(self.root, home=self.home)
        self.assertTrue((userbin / "mclog-dot").is_symlink())
        self.assertEqual(outside.read_text(), "protected")

    def test_executable_handles_paths_with_spaces_and_metacharacters(self):
        spaced = self.home / "Mac Control (beta) & Spaces"
        self.root.rename(spaced)
        self.root = spaced
        self.register()
        output = subprocess.check_output(["mclog-dot"], text=True, env={**os.environ,
            "PATH": str(self.home / ".local/bin") + ":/usr/bin:/bin"})
        self.assertEqual(output.strip(), "mclog")

    def test_transient_existing_path_still_persists_login_profile(self):
        result = self.register(path=str(self.home / ".local/bin") + ":/usr/bin")
        self.assertEqual(result["path"], "added_to_zprofile")
        self.assertTrue(result["path_current"])
        self.assertIn(cli.PROFILE_BLOCK,(self.home / ".zprofile").read_text())

    def test_short_and_suffixed_aliases_work_from_clean_login_any_cwd(self):
        state = self.register()
        self.assertEqual(state["short_maccontrol"], "registered")
        self.assertEqual(state["short_mclog"], "registered")
        self.assertFalse(state["path_current"])
        env = {**os.environ,"HOME":str(self.home),"ZDOTDIR":str(self.home),"PATH":"/usr/bin:/bin"}
        for command, expected in (("maccontrol","maccontrol"),("mclog","mclog"),
                                  ("maccontrol-dot","maccontrol"),("mclog-dot","mclog")):
            result = subprocess.run(["/bin/zsh","-lc",command],cwd="/",env=env,
                                    capture_output=True,text=True,check=True)
            self.assertEqual(result.stdout.strip(), expected)
        report = cli.inspect(self.root,home=self.home,environ={"PATH":str(self.home/".local/bin")+":/usr/bin:/bin"})
        self.assertTrue(report["current_short_lookup"]["maccontrol"])
        self.assertTrue(report["current_short_lookup"]["mclog"])
        text = "\n".join(cli.guidance(self.root,state,language="ru"))
        self.assertIn("Для управления Mac Control Dot используйте: maccontrol",text)
        self.assertIn("Для просмотра активности используйте: mclog",text)
        self.assertIn('export PATH="$HOME/.local/bin:$PATH"',text)
        result = cli.unregister(self.root,home=self.home)
        for key in ("short_maccontrol","short_mclog","maccontrol","mclog"):
            self.assertEqual(result[key],"removed")

    def test_existing_short_local_conflict_preserved_and_alternatives_reported(self):
        user_bin = self.home/".local/bin"
        user_bin.mkdir(parents=True)
        other = user_bin/"maccontrol"
        other.write_bytes(b"\x00\xffforeign executable")
        other.chmod(0o700)
        state = self.register()
        self.assertEqual(state["short_maccontrol"],"conflict")
        self.assertEqual(state["conflicts"]["maccontrol"],str(other))
        self.assertEqual(state["maccontrol"],"registered")
        self.assertEqual(state["short_mclog"],"registered")
        text="\n".join(cli.guidance(self.root,state,language="ru"))
        self.assertIn("используйте: maccontrol-dot",text)
        self.assertIn("используйте: mclog",text)
        self.assertIn(str(other),text)
        self.assertEqual(other.read_bytes(),b"\x00\xffforeign executable")
        cli.unregister(self.root,home=self.home)
        self.assertEqual(other.read_bytes(),b"\x00\xffforeign executable")
        self.assertIn(cli.PROFILE_BLOCK,(self.home/".zprofile").read_text())

    def test_detect_foreign_executable_elsewhere_on_path_without_shadowing(self):
        old_bin=self.home/"original-bin";old_bin.mkdir()
        old=old_bin/"mclog"; old.write_text("#!/bin/sh\necho OLD\n");old.chmod(0o700)
        state=self.register(path=str(old_bin)+":/usr/bin:/bin")
        self.assertEqual(state["short_mclog"],"conflict")
        self.assertEqual(state["conflicts"]["mclog"],str(old))
        self.assertFalse((self.home/".local/bin/mclog").exists())
        self.assertEqual(state["mclog"],"registered")
        self.assertIn("mclog-dot","\n".join(cli.guidance(self.root,state)))
        self.assertEqual(old.read_text(),"#!/bin/sh\necho OLD\n")

    def test_custom_zdotdir_is_not_modified(self):
        custom=self.home/"other-profile"; custom.mkdir()
        profile=custom/".zprofile"; profile.write_text("# custom")
        state=cli.register(self.root,home=self.home,environ={"PATH":"/usr/bin:/bin","ZDOTDIR":str(custom)})
        self.assertEqual(state["path"],"profile_custom_location")
        self.assertEqual(profile.read_text(),"# custom")
        self.assertFalse((self.home/".zprofile").exists())
        guidance="\n".join(cli.guidance(self.root,state))
        self.assertIn(str(self.root/"bin/maccontrol"),guidance)
        self.assertIn("not configured",guidance)

    def test_uninstall_does_not_delete_user_edited_launcher(self):
        self.register()
        shim = self.home / ".local/bin/mclog-dot"
        shim.write_text("#!/bin/sh\necho CUSTOM\n")
        cli.unregister(self.root, home=self.home)
        self.assertEqual(shim.read_text(), "#!/bin/sh\necho CUSTOM\n")


if __name__ == "__main__":
    unittest.main()
