"""Console bootstrap and owner-visible login tests: no actual VPN or sudo."""
from contextlib import redirect_stdout, ExitStack
import io
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import Mock, patch

from scripts import setup_network as network, setup_tailscale as ts


CLI="/opt/homebrew/bin/tailscale"
BREW="/opt/homebrew/bin/brew"

def completed(code=0, stdout=""):
    return subprocess.CompletedProcess([],code,stdout,"")

class ConsoleBootstrapTests(unittest.TestCase):
    def authorized(self):
        stack=ExitStack()
        stack.enter_context(patch.object(ts.sys,"platform","darwin"))
        stack.enter_context(patch.object(ts.os,"geteuid",return_value=501))
        stack.enter_context(patch.object(ts.os,"getuid",return_value=501))
        stack.enter_context(patch.object(ts,"interactive_terminal",return_value=True))
        stack.enter_context(patch.object(ts,"existing_installation",return_value=False))
        stack.enter_context(patch.object(ts,"brew_cli",return_value=BREW))
        stack.enter_context(patch.object(ts,"_service_registered",return_value=False))
        stack.enter_context(patch.object(ts,"_daemon_artifacts_present",return_value=False))
        self.addCleanup(stack.close)
        return stack

    def test_noninteractive_never_installs_or_uses_sudo(self):
        with patch.object(ts,"interactive_terminal",return_value=False), patch.object(ts.subprocess,"run") as run:
            self.assertEqual(ts.install_console()["status"],"pending_owner_terminal")
            run.assert_not_called()

    def test_existing_variant_preserved(self):
        self.authorized()
        with patch.object(ts,"existing_installation",return_value=True), patch.object(ts.subprocess,"run") as run:
            self.assertEqual(ts.install_console()["status"],"existing_client_preserved")
            run.assert_not_called()

    def test_no_homebrew_remains_pending(self):
        self.authorized()
        with patch.object(ts,"brew_cli",return_value=None), patch.object(ts.subprocess,"run") as run:
            self.assertEqual(ts.install_console()["status"],"homebrew_required")
            run.assert_not_called()

    def test_install_console_exact_formula_root_service_and_current_operator(self):
        self.authorized()
        with patch.object(ts.subprocess,"run",return_value=completed()) as brew, \
             patch.object(ts,"console_cli",return_value=CLI), \
             patch.object(ts,"_gui_present",return_value=False), \
             patch.object(ts,"_formula_installed",return_value=True), \
             patch.object(ts,"_service_registered",side_effect=[False,False,True]), \
             patch.object(ts,"_daemon_artifacts_present",return_value=False), \
             patch.object(ts,"_backend_reachable",return_value=True), \
             patch.object(ts.pwd,"getpwuid",return_value=Mock(pw_name="testowner")), \
             patch.object(ts,"_visible",return_value=True) as visible, redirect_stdout(io.StringIO()):
            result=ts.install_console(language="en")
        self.assertEqual(result["status"],"console_ready_for_login")
        self.assertFalse(result["public_forwarding"])
        self.assertEqual(brew.call_args.args[0],[BREW,"install","--formula","tailscale"])
        self.assertEqual([x.args[0] for x in visible.call_args_list],[
            ["/usr/bin/sudo","--preserve-env=HOME",BREW,"services","start","tailscale"],
            ["/usr/bin/sudo",CLI,"set","--operator=testowner"]])
        self.assertNotIn("--cask",str(brew.call_args))
        self.assertNotIn("funnel",str(visible.call_args_list))

    def test_install_failure_does_not_start_daemon(self):
        self.authorized()
        with patch.object(ts.subprocess,"run",return_value=completed(1)), patch.object(ts,"_visible") as visible:
            self.assertEqual(ts.install_console()["status"],"formula_install_failed")
            visible.assert_not_called()

    def test_concurrent_daemon_is_preserved(self):
        self.authorized()
        with patch.object(ts.subprocess,"run",return_value=completed()), \
             patch.object(ts,"console_cli",return_value=CLI), \
             patch.object(ts,"_gui_present",return_value=False), \
             patch.object(ts,"_formula_installed",return_value=True), \
             patch.object(ts,"_service_registered",side_effect=[False,True]), \
             patch.object(ts,"_visible") as visible:
            self.assertEqual(ts.install_console()["status"],"existing_daemon_preserved")
            visible.assert_not_called()

    def test_sudo_timeout_does_not_duplicate_service_action(self):
        self.authorized()
        with patch.object(ts.subprocess,"run",return_value=completed()), \
             patch.object(ts,"console_cli",return_value=CLI), \
             patch.object(ts,"_gui_present",return_value=False), \
             patch.object(ts,"_formula_installed",return_value=True), \
             patch.object(ts,"_service_registered",return_value=False), \
             patch.object(ts,"_daemon_artifacts_present",return_value=False), \
             patch.object(ts,"_visible",side_effect=subprocess.TimeoutExpired("sudo",120)) as visible:
            self.assertEqual(ts.install_console()["status"],"bootstrap_interrupted_recheck")
            self.assertEqual(visible.call_count,1)

    def test_login_link_allowlist_no_userinfo_redirect_query_or_other_host(self):
        self.assertEqual(ts._official_login_url("https://login.tailscale.com/a/fixture123"),"https://login.tailscale.com/a/fixture123")
        for value in ("http://login.tailscale.com/a/a","https://login.tailscale.com.evil/a/a",
                      "https://foo@login.tailscale.com/a/a","https://login.tailscale.com:443/a/a",
                      "https://login.tailscale.com/a/a?key=secret","https://login.tailscale.com/a/a#fragment",
                      "https://login.tailscale.com/other/a","https://login.tailscale.com/a/a\n"):
            self.assertIsNone(ts._official_login_url(value),value)

    def test_streamed_json_handles_split_and_multiple_messages(self):
        objs,rest=ts._json_stream('{"AuthURL": "https://login.tailscale.com/a/fi')
        self.assertEqual(objs,[])
        objs,rest=ts._json_stream(rest+'xture"}\n{"BackendState":"Running"}\n')
        self.assertEqual(len(objs),2)
        self.assertEqual(rest,"")

    def test_login_link_displayed_locally_only_no_raw_qr_or_errors(self):
        self.authorized()
        process=Mock()
        process.stdout.fileno.return_value=7
        process.poll.return_value=0
        process.returncode=0
        first=json.dumps({"AuthURL":"https://login.tailscale.com/a/fixture123","QR":"SYNTHETIC_QR_MUST_NOT_PRINT","BackendState":"NeedsLogin"})
        second=json.dumps({"BackendState":"Running"})
        raw=first.encode()+b"\n"+second.encode()+b"\n"
        with patch.object(ts,"_executable",return_value=True), \
             patch.object(ts.subprocess,"Popen",return_value=process) as popen, \
             patch.object(ts.select,"select",return_value=([7],[],[])), \
             patch.object(ts.os,"read",side_effect=[raw[:35],raw[35:],b""]), redirect_stdout(io.StringIO()) as output:
            result=ts.interactive_join(CLI,language="en",timeout=10)
        self.assertIn("https://login.tailscale.com/a/fixture123",output.getvalue())
        self.assertNotIn("SYNTHETIC_QR",output.getvalue())
        self.assertNotIn("fixture123",str(result))
        self.assertEqual(result["status"],"login_cli_completed")
        self.assertEqual(popen.call_args.args[0],[CLI,"up","--json","--timeout=10s"])
        process.terminate.assert_not_called()

    def test_login_noninteractive_never_starts_cli(self):
        with patch.object(ts,"interactive_terminal",return_value=False), patch.object(ts.subprocess,"Popen") as popen:
            self.assertEqual(ts.interactive_join(CLI)["status"],"pending_owner_terminal")
            popen.assert_not_called()

    def test_login_invalid_host_not_displayed(self):
        self.authorized()
        process=Mock()
        process.stdout.fileno.return_value=7
        process.poll.return_value=0
        process.returncode=1
        raw=json.dumps({"AuthURL":"https://attacker.invalid/SECRET","Error":"RAW_ERROR_SECRET"}).encode()
        with patch.object(ts,"_executable",return_value=True), \
             patch.object(ts.subprocess,"Popen",return_value=process), \
             patch.object(ts.select,"select",return_value=([7],[],[])), \
             patch.object(ts.os,"read",side_effect=[raw,b""]),redirect_stdout(io.StringIO()) as output:
            result=ts.interactive_join(CLI,language="en",timeout=10)
        self.assertEqual(result["status"],"login_requires_owner_attention")
        self.assertNotIn("SECRET",output.getvalue()+str(result))

    def test_logged_out_nonzero_status_keeps_safe_backend_state(self):
        raw=json.dumps({"BackendState":"NeedsLogin","AuthURL":"https://login.tailscale.com/a/SECRET","Self":{}})
        with patch.object(network,"tailscale_cli",return_value=CLI),patch.object(network,"run",side_effect=[completed(0,"1.106.7\n"),completed(1,raw)]):
            state=network.tailscale_state()
        self.assertEqual(state["backend_state"],"NeedsLogin")
        self.assertEqual(state["cli_path"],CLI)
        self.assertFalse(state["logged_in"])
        self.assertNotIn("SECRET",str(state))

    def test_guided_install_connect_verified_before_oauth_no_funnel(self):
        absent={"installed":False,"logged_in":False,"interface_verified":False}
        login={"installed":True,"logged_in":False,"interface_verified":False,"cli_path":CLI,"backend_state":"NeedsLogin"}
        ready={"installed":True,"logged_in":True,"interface_verified":True,"cli_path":CLI,"device_dns_name":"mac.tailnet.ts.net","backend_state":"Running"}
        answers=iter(["no","INSTALL","CONNECT"])
        with patch.object(network,"inspect",return_value={"local_addresses":{"ipv4":["192.168.1.1"],"ipv6":[]}}), \
             patch.object(network,"_guided_tailscale",side_effect=[absent,login,ready]), \
             patch.object(ts,"install_console",return_value={"status":"console_ready_for_login"}) as install, \
             patch.object(ts,"interactive_join",return_value={"status":"login_cli_completed"}) as join, \
             patch.object(network,"check_oauth",side_effect=FileNotFoundError), \
             patch.object(network,"publication_state",return_value={"status":"empty"}), \
             patch.object(network,"enable_funnel",side_effect=AssertionError("not yet")) as funnel,redirect_stdout(io.StringIO()):
            result=network.guided_network(Path("/synthetic"),language="en",input_fn=lambda _:next(answers))
        self.assertEqual(result["status"],"ready_for_oauth")
        self.assertFalse(result["publication_performed"])
        install.assert_called_once_with(language="en")
        join.assert_called_once_with(CLI,language="en")
        funnel.assert_not_called()


    def test_partial_formula_resume_never_reinstalls_or_touches_prior_daemon(self):
        self.authorized()
        with patch.object(ts,"_confirmed_formula_cli",return_value=CLI), \
             patch.object(ts,"_start_fresh_console",return_value={"status":"console_ready_for_login"}) as start, \
             patch.object(ts.subprocess,"run") as run:
            self.assertEqual(ts.resume_console_start()["status"],"console_ready_for_login")
        start.assert_called_once_with(BREW,CLI,language="ru")
        run.assert_not_called()
        with patch.object(ts,"_confirmed_formula_cli",return_value=CLI), \
             patch.object(ts,"_gui_present",return_value=False), \
             patch.object(ts,"_daemon_artifacts_present",return_value=True), \
             patch.object(ts,"_visible") as visible:
            self.assertEqual(ts.resume_console_start()["status"],"existing_daemon_preserved")
            visible.assert_not_called()

    def test_feature_approval_url_is_narrow_and_never_redirects(self):
        good="https://login.tailscale.com/f/funnel?node=fixture"
        self.assertEqual(ts._official_feature_url(good),good)
        for link in ("https://login.tailscale.com/f/serve?node=fixture&redirect=x",
                     "https://login.tailscale.com/f/funnel?%72edirect=x",
                     "https://evil.invalid/f/funnel?node=x",
                     "https://login.tailscale.com/f/other?node=x",
                     "https://foo@login.tailscale.com/f/funnel?node=x"):
            self.assertIsNone(ts._official_feature_url(link))

    def test_funnel_stream_shows_only_official_owner_approval_not_raw_cli_output(self):
        self.authorized()
        process=Mock()
        process.stdout.fileno.return_value=7
        process.poll.return_value=0
        process.returncode=0
        raw=b"not for display SECRET_RAW\nhttps://login.tailscale.com/f/funnel?node=fixture\nhttps://evil.invalid/SECRET\n"
        argv=[CLI,"funnel","--bg","3211"]
        with patch.object(ts.subprocess,"Popen",return_value=process) as popen, \
             patch.object(ts.select,"select",return_value=([7],[],[])), \
             patch.object(ts.os,"read",side_effect=[raw[:41],raw[41:],b""]),redirect_stdout(io.StringIO()) as output:
            result=ts.interactive_funnel(argv,language="en",timeout=10)
        self.assertEqual(result.returncode,0)
        self.assertIn("https://login.tailscale.com/f/funnel?node=fixture",output.getvalue())
        self.assertNotIn("SECRET",output.getvalue())
        self.assertEqual(result.stdout,"")
        self.assertEqual(result.stderr,"")
        popen.assert_called_once()
        process.terminate.assert_not_called()

    def test_funnel_waiter_timeout_reconciles_exact_route_without_retry(self):
        connected={"installed":True,"logged_in":True,"cli_path":CLI,"device_dns_name":"mac.tailnet.ts.net"}
        config={"public_url":"https://mac.tailnet.ts.net","allowed_github_ids":["123"]}
        states=[{"status":"empty"},{"status":"empty"},{"status":"existing_matching"}]
        with patch.object(network,"tailscale_cli",return_value=CLI), \
             patch.object(network,"tailscale_state",return_value=connected), \
             patch.object(network,"_oauth_guard",return_value=config), \
             patch.object(network,"publication_state",side_effect=states), \
             patch.object(network.sys.stdin,"isatty",return_value=True), \
             patch.object(network,"_publish_command",side_effect=subprocess.TimeoutExpired("funnel",300)) as publish, \
             redirect_stdout(io.StringIO()):
            result=network.enable_funnel(Path("/synthetic"),input_fn=lambda _:"PUBLISH",language="en")
        self.assertEqual(result["status"],"funnel_command_succeeded")
        self.assertTrue(result["command_outcome_uncertain_reconciled"])
        self.assertEqual(publish.call_count,1)
