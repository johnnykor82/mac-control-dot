"""Regression for a fresh console Tailscale on Homebrew 7 returning null IPs."""
from contextlib import ExitStack, redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import Mock, patch

from scripts import setup_network as net, setup_tailscale as ts

CLI="/opt/homebrew/bin/tailscale"
BREW="/opt/homebrew/bin/brew"
NEW="sh.brew.tailscale"
OLD="homebrew.mxcl.tailscale"
PENDING={"BackendState":"NeedsLogin","CurrentTailnet":None,"TailscaleIPs":None,
         "Self":{"DNSName":None,"TailscaleIPs":None}}
LOCAL={"local_addresses":{"ipv4":["192.168.10.2"],"ipv6":[]},
       "external_ipv4":{"status":"not_checked"},"external_ipv6":{"status":"not_checked"},
       "locally_global_ip_candidates":[]}


def completed(code=0,stdout=""):
    return subprocess.CompletedProcess([],code,stdout,"")


class SetupRecoveryTests(unittest.TestCase):
    def test_actual_needs_login_status_null_ips_does_not_crash(self):
        with patch.object(net,"tailscale_cli",return_value=CLI), \
             patch.object(net,"run",side_effect=[completed(0,"1.106.7"),completed(1,json.dumps(PENDING))]):
            state=net.tailscale_state()
        self.assertTrue(state["installed"])
        self.assertFalse(state["logged_in"])
        self.assertEqual(state["backend_state"],"NeedsLogin")
        self.assertEqual(state["tailscale_ips"],[])
        with patch.object(net,"tailscale_state",return_value={**state,"tailscale_ips":None}):
            self.assertFalse(net._guided_tailscale(LOCAL)["interface_verified"])

    def test_malformed_ip_container_cannot_claim_matching_interface(self):
        for value in (None,"192.168.10.2",{"192.168.10.2":True},[{},[],None,"invalid"],23):
            with self.subTest(value=type(value).__name__), \
                 patch.object(net,"tailscale_state",return_value={"tailscale_ips":value}):
                state=net._guided_tailscale(LOCAL)
                self.assertFalse(state["interface_verified"])
                self.assertEqual(state["tailscale_ips"],[])
        with patch.object(net,"tailscale_state",return_value={"tailscale_ips":["192.168.10.2"]}):
            self.assertTrue(net._guided_tailscale(LOCAL)["interface_verified"])
        with patch.object(net,"tailscale_state",return_value={"tailscale_ips":["192.168.10.2"]}):
            self.assertFalse(net._guided_tailscale({"local_addresses":None})["interface_verified"])

    def test_modern_legacy_and_ambiguous_root_service_labels(self):
        for active in ((NEW,),(OLD,),(),(NEW,OLD)):
            with self.subTest(active=active),patch.object(ts,"_capture",side_effect=lambda args,**kw:
                    completed(0 if args[-1].removeprefix("system/") in active else 113)) as cmd:
                self.assertEqual(ts._registered_console_services(),active)
                self.assertEqual(ts._service_registered(),bool(active))
                self.assertEqual({call.args[0][-1] for call in cmd.call_args_list},
                                 {"system/"+NEW,"system/"+OLD})

    def test_modern_launchd_artifact_is_always_existing_installation(self):
        modern=Path("/Library/LaunchDaemons")/(NEW+".plist")
        self.assertIn(modern,ts._formula_service_plists())
        self.assertIn(Path.home()/"Library/LaunchAgents"/(NEW+".plist"),ts._formula_service_plists())
        with patch.object(ts,"_gui_present",return_value=False), \
             patch.object(ts.shutil,"which",return_value=None), \
             patch.object(Path,"exists",lambda self:self==modern), \
             patch.object(Path,"is_symlink",return_value=False), \
             patch.object(ts,"_capture") as command:
            self.assertTrue(ts.existing_installation())
            self.assertTrue(ts._daemon_artifacts_present())
            command.assert_not_called()

    def operator_fixture(self, *, status=PENDING, labels=(NEW,), cli=CLI):
        stack=ExitStack()
        self.addCleanup(stack.close)
        for obj,name,value in ((ts.sys,"platform","darwin"),):
            stack.enter_context(patch.object(obj,name,value))
        for obj,name,value in (
            (ts,"interactive_terminal",True),(ts.os,"geteuid",501),(ts.os,"getuid",501),
            (ts,"brew_cli",BREW),(ts,"_confirmed_formula_cli",cli),
            (ts,"_registered_console_services",labels),
            (ts,"_capture",completed(1,json.dumps(status))),
            (ts.pwd,"getpwuid",Mock(pw_name="testowner")),
            (ts,"_backend_reachable",True)):
            stack.enter_context(patch.object(obj,name,return_value=value))
        return stack

    def test_explicit_operator_recovery_only_sudo_set_no_daemon_restart(self):
        self.operator_fixture()
        with patch.object(ts,"_visible",return_value=True) as visible, \
             patch.object(ts,"_start_fresh_console") as start,redirect_stdout(io.StringIO()):
            result=ts.resume_console_operator(language="en")
        self.assertEqual(result["status"],"console_ready_for_login")
        self.assertFalse(result["public_forwarding"])
        visible.assert_called_once_with(["/usr/bin/sudo",CLI,"set","--operator=testowner"],45)
        start.assert_not_called()

    def test_operator_recovery_rejects_connected_ambiguous_and_unknown_variants(self):
        for state,labels,cli in (
            ({**PENDING,"BackendState":"Running"},(NEW,),CLI),
            ({**PENDING,"CurrentTailnet":{"Name":"fixture"}},(NEW,),CLI),
            ({**PENDING,"TailscaleIPs":["100.80.1.2"]},(NEW,),CLI),
            (PENDING,(NEW,OLD),CLI),(PENDING,(),CLI),(PENDING,(NEW,),None)):
            with self.subTest(backend=state["BackendState"],labels=labels,cli=bool(cli)):
                with self.operator_fixture(status=state,labels=labels,cli=cli), \
                     patch.object(ts,"_visible") as visible:
                    self.assertNotEqual(ts.resume_console_operator()["status"],"console_ready_for_login")
                    visible.assert_not_called()

    def test_operator_recovery_noninteractive_or_changed_service_refused(self):
        self.operator_fixture()
        with patch.object(ts,"interactive_terminal",return_value=False),patch.object(ts,"_visible") as visible:
            self.assertEqual(ts.resume_console_operator()["status"],"pending_owner_terminal")
            visible.assert_not_called()
        with patch.object(ts,"_registered_console_services",side_effect=[(NEW,),(OLD,)]), \
             patch.object(ts,"_visible") as visible:
            self.assertEqual(ts.resume_console_operator()["status"],"daemon_unverified")
            visible.assert_not_called()

    def test_guided_recovery_only_explicit_operator_prompt_then_pending(self):
        absent={"installed":True,"logged_in":False,"backend_state":"NeedsLogin","cli_path":CLI,"tailscale_ips":[]}
        answers=iter(["no","OPERATOR",""])
        with patch.object(net,"inspect",return_value=LOCAL), \
             patch.object(net,"_guided_tailscale",return_value=absent), \
             patch.object(ts,"resume_console_operator",return_value={"status":"console_ready_for_login"}) as op, \
             patch.object(ts,"interactive_join") as join,patch.object(net,"_publish_command") as publish, \
             redirect_stdout(io.StringIO()):
            result=net.guided_network(Path("/synthetic"),input_fn=lambda _:next(answers),language="en")
        op.assert_called_once_with(language="en")
        join.assert_not_called(); publish.assert_not_called()
        self.assertEqual(result["status"],"manual_setup_required")
        self.assertFalse(result["publication_performed"])


if __name__=="__main__":
    unittest.main()
