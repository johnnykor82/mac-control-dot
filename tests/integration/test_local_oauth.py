"""Local OAuth uses the real pinned SDK HTTP routes with a test-only key backend."""
from __future__ import annotations

from contextlib import closing
import base64
import hashlib
import hmac
import html
import os
import re
import subprocess
import json
from pathlib import Path
import secrets
import sqlite3
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from starlette.testclient import TestClient

from mac_control.local_oauth import CHATGPT_CALLBACK, CHATGPT_CLIENT, SCOPE, LocalOAuthProvider
from mac_control.local_oauth_store import LocalOAuthStore, StateError, PAIR_TTL, REFRESH_IDLE_TTL
from mac_control.remote_mount import create_remote_app
from mac_control.remote_http import remote_http_options
from scripts.dev_mcp_server import make_server

OWNER = "98ad0f1f-0c55-43c5-b8e3-dc387b393a46"
PUBLIC = "https://local-oauth.example.test"
HEADERS = {"Accept": "application/json,text/event-stream"}


class SyntheticKey:
    """Never shipped or selected by the real provider/config."""
    def __init__(self):
        self.key = secrets.token_bytes(32)
        self.approvals = 0

    def digest(self, domain, value):
        return hmac.new(self.key, (domain + "\0" + value).encode(), hashlib.sha256).hexdigest()

    def approve(self, payload):
        self.approvals += 1
        return self.digest("approval", payload)

    def verify_approval(self, payload, proof):
        return hmac.compare_digest(self.digest("approval", payload), proof)


class StoreFixture(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name).resolve()
        self.clock = [int(time.time())]
        self.key = SyntheticKey()
        self.store = LocalOAuthStore(self.path, OWNER, PUBLIC, self.key,
                                     create=True, now=lambda: self.clock[0])

    def pending(self):
        tx = self.store.create_pending(client="test-client", redirect=CHATGPT_CALLBACK,
                                       scope=SCOPE, challenge="A"*43, state="state",
                                       resource=PUBLIC+"/mcp", explicit=True)
        return tx, self.store.pending(tx)

    def confirm(self, record, payload):
        self.assertEqual(record["owner"], OWNER)
        return self.key.approve(payload)

    def code(self):
        tx, data = self.pending()
        self.store.approve(data["display"], self.confirm)
        data, code, until = self.store.finish_pending(tx)
        return code, {"challenge": data["challenge"], "redirect": data["redirect"],
                      "scope": data["scope"], "until": until}

    def tokens(self):
        code, expected = self.code()
        return self.store.exchange_code("test-client", code, expected)

    def test_pending_requires_owner_then_code_consumed_once(self):
        tx, data = self.pending()
        self.assertIsNone(self.store.finish_pending(tx))
        self.assertEqual(self.key.approvals, 0)
        self.store.approve(data["display"], self.confirm)
        loaded, code, until = self.store.finish_pending(tx)
        self.assertEqual(loaded, data)
        self.assertIsNone(self.store.finish_pending(tx))
        expected = {"challenge": data["challenge"], "redirect": data["redirect"], "scope": SCOPE, "until": until}
        tokens = self.store.exchange_code("test-client", code, expected)
        self.assertIsNotNone(self.store.load_access(tokens["access_token"]))
        with self.assertRaises(StateError):
            self.store.exchange_code("test-client", code, expected)
        self.assertEqual(self.key.approvals, 1)
        raw = self.store.path.read_bytes()
        for value in (code, tokens["access_token"], tokens["refresh_token"]):
            self.assertNotIn(value.encode(), raw)

    def test_expired_pending_and_failed_approval(self):
        tx, data = self.pending()
        with self.assertRaises(StateError):
            self.store.approve(data["display"], lambda *_: "0"*64)
        self.assertIsNone(self.store.finish_pending(tx))
        self.clock[0] += PAIR_TTL
        self.assertIsNone(self.store.pending(tx))
        with self.assertRaises(StateError):
            self.store.approve(data["display"], self.confirm)

    def test_tampering_approved_payload_cannot_issue(self):
        tx, data = self.pending()
        self.store.approve(data["display"], self.confirm)
        with closing(sqlite3.connect(self.store.path)) as con, con:
            row = con.execute("SELECT payload FROM pending WHERE id=?", (tx,)).fetchone()
            payload = json.loads(row[0]); payload["challenge"] = "B"*43
            con.execute("UPDATE pending SET payload=? WHERE id=?", (json.dumps(payload), tx))
        with self.assertRaises(StateError):
            self.store.finish_pending(tx)

    def test_code_client_challenge_and_expiry_checks(self):
        code, expected = self.code()
        self.assertIsNone(self.store.load_code("different-client", code))
        with self.assertRaises(StateError):
            self.store.exchange_code("test-client", code, {**expected,"challenge":"B"*43})
        self.assertIsNotNone(self.store.load_code("test-client", code))
        self.clock[0] += 100
        self.assertIsNone(self.store.load_code("test-client", code))

    def test_refresh_rotation_replay_revokes_family(self):
        a = self.tokens()
        b = self.store.refresh("test-client", a["refresh_token"])
        self.assertNotEqual(a["refresh_token"], b["refresh_token"])
        self.assertNotEqual(a["access_token"], b["access_token"])
        self.assertIsNotNone(self.store.load_access(b["access_token"]))
        self.assertIsNone(self.store.load_refresh("different-client", a["refresh_token"]))
        self.assertIsNotNone(self.store.load_access(b["access_token"]))
        self.assertIsNone(self.store.load_refresh("test-client", a["refresh_token"]))
        self.assertIsNone(self.store.load_access(a["access_token"]))
        self.assertIsNone(self.store.load_access(b["access_token"]))
        self.assertIsNone(self.store.load_refresh("test-client", b["refresh_token"]))

    def test_concurrent_refresh_cas_exactly_one_and_revoke_replay(self):
        a = self.tokens()
        barrier = threading.Barrier(2)
        results = []
        def run():
            barrier.wait()
            try:
                results.append(self.store.refresh("test-client", a["refresh_token"]))
            except StateError:
                results.append(None)
        workers = [threading.Thread(target=run) for _ in range(2)]
        for t in workers: t.start()
        for t in workers: t.join(10)
        self.assertEqual(len([v for v in results if v]), 1)
        self.assertEqual(len(results), 2)
        winner = next(v for v in results if v)
        self.assertIsNone(self.store.load_access(winner["access_token"]))

    def test_restart_expiry_and_revoke(self):
        a = self.tokens()
        restarted = LocalOAuthStore(self.path, OWNER, PUBLIC, self.key, now=lambda: self.clock[0])
        row = restarted.load_access(a["access_token"])
        self.assertEqual(row["subject"], OWNER)
        self.assertEqual(row["resource"], PUBLIC+"/mcp")
        restarted.revoke_token("access", a["access_token"], "wrong")
        self.assertIsNotNone(restarted.load_access(a["access_token"]))
        restarted.revoke_token("access", a["access_token"], "test-client")
        self.assertIsNone(self.store.load_access(a["access_token"]))
        a = self.tokens()
        self.clock[0] += REFRESH_IDLE_TTL
        self.assertIsNone(restarted.load_refresh("test-client", a["refresh_token"]))

    def test_owner_reset_clears_pending_codes_and_clients(self):
        a = self.tokens()
        code, expected = self.code()
        tx, _ = self.pending()
        self.store.register_client("test-registered-client")
        self.assertEqual(self.store.owner_revoke("all", self.key.approve), 1)
        self.assertIsNone(self.store.load_access(a["access_token"]))
        self.assertIsNone(self.store.load_code("test-client", code))
        self.assertIsNone(self.store.pending(tx))
        self.assertIsNone(self.store.registered_client("test-registered-client"))

    def test_invalid_keychain_or_db_owner_fails_closed(self):
        a = self.tokens()
        with patch.object(self.key, "digest", side_effect=RuntimeError("test-only unavailable")):
            with self.assertRaises(RuntimeError):
                self.store.load_access(a["access_token"])
        self.store.path.chmod(0o644)
        with self.assertRaises(PermissionError):
            self.store.load_access(a["access_token"])


class HttpFixture(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name).resolve()
        self.key = SyntheticKey()
        self.public = PUBLIC
        self.prefix = ""
        self.make()

    def make(self):
        self.store = LocalOAuthStore(self.path, OWNER, self.public, self.key, create=True)
        self.auth = LocalOAuthProvider(public_url=self.public, store=self.store, client_registration="dcr")
        self.server = make_server(include_mutations=True, auth=self.auth)
        # Match production mounting and origin guards, not a fake HTTP handler.
        self.app = create_remote_app(self.server, self.public, **remote_http_options(self.public))

    def register(self, c, **changes):
        request = {"redirect_uris":[CHATGPT_CALLBACK], "token_endpoint_auth_method":"none",
                   "grant_types":["authorization_code","refresh_token"],"response_types":["code"],
                   "scope":SCOPE,"client_name":"Isolated synthetic ChatGPT"}
        return c.post(self.prefix+"/register",json={**request, **changes})

    def authorize(self,c,client,**changes):
        verifier = secrets.token_urlsafe(32)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        args={"client_id":client,"redirect_uri":CHATGPT_CALLBACK,"response_type":"code",
              "code_challenge":challenge,"code_challenge_method":"S256","scope":SCOPE,
              "resource":self.public+"/mcp","state":"test-state"}
        r=c.get(self.prefix+"/authorize",params={**args,**changes},follow_redirects=False)
        return r,verifier

    def flow(self,c):
        registered=self.register(c)
        self.assertEqual(registered.status_code,201)
        client=registered.json()["client_id"]
        response,verifier=self.authorize(c,client)
        self.assertEqual(response.status_code,302)
        page=response.headers["location"]
        self.assertNotIn("code=",page)
        r=c.get(page)
        self.assertEqual(r.status_code,200)
        pending=self.store.pending_list()[0]
        self.assertIn(pending["display"],r.text)
        self.assertEqual(r.headers["cache-control"],"no-store")
        self.store.approve(pending["display"],lambda r,p:self.key.approve(p))
        r=c.get(page,follow_redirects=False)
        self.assertEqual(r.status_code,302)
        location=urlsplit(r.headers["location"])
        self.assertEqual(location._replace(query="").geturl(),CHATGPT_CALLBACK)
        values=parse_qs(location.query)
        self.assertEqual(values["state"],["test-state"])
        self.assertEqual(values["iss"],[self.auth.issuer])
        code=values["code"][0]
        args={"grant_type":"authorization_code","client_id":client,"code":code,
              "redirect_uri":CHATGPT_CALLBACK,"code_verifier":verifier,"resource":self.public+"/mcp"}
        return client,args

    def test_web_pairing_default_command_works_without_alias_on_path(self):
        self.auth.owner_cli_home_default = True
        with TestClient(self.app, base_url=PUBLIC) as c:
            client = self.register(c).json()["client_id"]
            response, _ = self.authorize(c, client)
            r = c.get(response.headers["location"])
            self.assertEqual(r.status_code, 200)
            display = self.store.pending_list()[0]["display"]
            content = html.unescape(re.search(r"<pre>([^<]+)</pre>", r.text).group(1))
            self.assertEqual(content, '"$HOME/MacControlDot/bin/maccontrol" auth pair '+display)
            # Fake executable, fake HOME, deliberately no ~/.local/bin.
            home = self.path / "isolated-home with spaces"
            binary = home / "MacControlDot/bin/maccontrol"
            binary.parent.mkdir(parents=True)
            binary.write_text('#!/bin/sh\nprintf "%s\n" "$@"\n')
            binary.chmod(0o700)
            r = subprocess.run(["/bin/zsh", "-fc", content], text=True,
                               env={**os.environ,"HOME":str(home),"PATH":"/usr/bin:/bin"},
                               capture_output=True, check=True)
            self.assertEqual(r.stdout.splitlines(),["auth","pair",display])
            # Merely copying or running a fake command did not authorize.
            self.assertEqual(self.store.pending_list()[0]["display"], display)

    def test_web_pairing_custom_root_not_disclosed_or_confused_with_default(self):
        self.auth.owner_cli_home_default = False
        with TestClient(self.app, base_url=PUBLIC) as c:
            client = self.register(c).json()["client_id"]
            response, _ = self.authorize(c, client)
            r = c.get(response.headers["location"])
            self.assertEqual(r.status_code, 200)
            display = self.store.pending_list()[0]["display"]
            self.assertIn("./bin/maccontrol auth pair "+display, r.text)
            self.assertIn("this Mac Control Dot installation directory",r.text)
            self.assertNotIn(str(self.path),r.text)
            self.assertNotIn("$HOME/MacControlDot",r.text)
            self.assertEqual(r.headers["cache-control"],"no-store")

    def test_runtime_selects_default_only_for_default_install_root(self):
        from mac_control import remote_auth
        home = self.path / "sandbox-home"
        config = {"provider":"local","owner_id":OWNER,"public_url":PUBLIC,
                  "helper_sha256":"a"*64,"client_registration":"dcr"}
        with patch.object(Path,"home",return_value=home), \
             patch.object(remote_auth,"load_config",return_value=config), \
             patch("mac_control.local_oauth_keychain.NativeKeychain"), \
             patch("mac_control.local_oauth_store.LocalOAuthStore"), \
             patch("mac_control.local_oauth.LocalOAuthProvider") as provider:
            remote_auth.build_auth(home/"MacControlDot/data/remote_auth.json")
            self.assertTrue(provider.call_args.kwargs["owner_cli_home_default"])
            remote_auth.build_auth(home/"custom private root/data/remote_auth.json")
            self.assertFalse(provider.call_args.kwargs["owner_cli_home_default"])

    def test_discovery_unauthorized_and_registration_constraints(self):
        with TestClient(self.app,base_url=PUBLIC) as c:
            meta=c.get("/.well-known/oauth-authorization-server").json()
            self.assertTrue(meta["authorization_response_iss_parameter_supported"])
            self.assertEqual(meta["token_endpoint_auth_methods_supported"],["none"])
            self.assertIn("/register",meta["registration_endpoint"])
            resource=c.get("/.well-known/oauth-protected-resource/mcp").json()
            self.assertEqual(resource["resource"],PUBLIC+"/mcp")
            self.assertEqual(resource["authorization_servers"],[meta["issuer"]])
            r=c.post("/mcp",json={"jsonrpc":"2.0","id":1,"method":"tools/list"},headers=HEADERS)
            self.assertEqual(r.status_code,401)
            self.assertIn("resource_metadata",r.headers["www-authenticate"])
            self.assertEqual(self.register(c,redirect_uris=["https://other.invalid/cb"]).status_code,400)
            self.assertEqual(self.register(c,token_endpoint_auth_method="client_secret_post").status_code,400)
            self.assertEqual(self.register(c,grant_types=["client_credentials"]).status_code,400)

    def test_real_sdk_pkce_refresh_and_authenticated_mcp(self):
        with TestClient(self.app,base_url=PUBLIC) as c:
            client,args=self.flow(c)
            r=c.post("/token",data={**args,"resource":"https://other.invalid/mcp"})
            self.assertEqual(r.status_code,400)
            self.assertEqual(r.json()["error"],"invalid_target")
            r=c.post("/token",data={**args,"code_verifier":"B"*43})
            self.assertGreaterEqual(r.status_code,400)
            r=c.post("/token",data=args)
            self.assertEqual(r.status_code,200)
            tokens=r.json()
            self.assertNotEqual(tokens["access_token"],tokens["refresh_token"])
            r=c.post("/token",data=args)
            self.assertGreaterEqual(r.status_code,400)
            access=tokens["access_token"]
            headers={**HEADERS,"Authorization":"Bearer "+access}
            init=c.post("/mcp",json={"jsonrpc":"2.0","id":1,"method":"initialize","params":{
                "protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"Synthetic","version":"1"}}},headers=headers)
            self.assertEqual(init.status_code,200)
            if init.headers.get("mcp-session-id"):
                headers["mcp-session-id"]=init.headers["mcp-session-id"]
            headers["MCP-Protocol-Version"]="2025-11-25"
            notice=c.post("/mcp",json={"jsonrpc":"2.0","method":"notifications/initialized"},headers=headers)
            self.assertLess(notice.status_code,400)
            with patch("mac_control.account_profile.load_config",return_value={
                "provider":"local","owner_id":OWNER,"public_url":PUBLIC}):
                r=c.post("/mcp",json={"jsonrpc":"2.0","id":2,"method":"tools/call","params":{
                    "name":"get_profile","arguments":{}}},headers=headers)
            self.assertEqual(r.status_code,200)
            self.assertIn(OWNER,r.text)
            self.assertNotIn(access,r.text)
            body=r.text.lstrip()
            message=json.loads(body) if body.startswith("{") else json.loads(
                next(line[5:].strip() for line in r.text.splitlines()
                     if line.startswith("data:")))
            result=message["result"]
            self.assertFalse(result.get("isError",False))
            self.assertEqual(result["structuredContent"]["id"],OWNER)
            refresh={"grant_type":"refresh_token","client_id":client,
                     "resource":PUBLIC+"/mcp","refresh_token":tokens["refresh_token"]}
            r=c.post("/token",data=refresh)
            self.assertEqual(r.status_code,200)
            next_token=r.json()
            self.assertNotEqual(next_token["refresh_token"],tokens["refresh_token"])
            r=c.post("/token",data=refresh)
            self.assertGreaterEqual(r.status_code,400)
            headers["Authorization"]="Bearer "+next_token["access_token"]
            r=c.post("/mcp",json={"jsonrpc":"2.0","id":3,"method":"tools/list"},headers=headers)
            self.assertEqual(r.status_code,401)

    def test_wrong_resource_and_redirect_and_pkce_cannot_create_pending(self):
        with TestClient(self.app,base_url=PUBLIC) as c:
            client=self.register(c).json()["client_id"]
            for change in ({"resource":"https://wrong.invalid"},{"redirect_uri":"https://wrong.invalid"},
                           {"code_challenge_method":"plain"},{"code_challenge":"bad"},
                           {"client_id":"unknown"}):
                result,_=self.authorize(c,client,**change)
                self.assertFalse(self.store.pending_list())
                self.assertNotIn("/local-oauth/pair",result.headers.get("location",""))

    def test_http_revoke_denies_previous_access(self):
        with TestClient(self.app,base_url=PUBLIC) as c:
            client,args=self.flow(c)
            tokens=c.post("/token",data=args).json()
            r=c.post("/revoke",data={"client_id":client,"token":tokens["refresh_token"],
                                      "token_type_hint":"refresh_token"})
            self.assertEqual(r.status_code,200)
            self.assertIsNone(self.store.load_access(tokens["access_token"]))

    def test_shared_funnel_prefix_is_exact(self):
        # Independent private data root for a mounted service.
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name).resolve()
        self.public=PUBLIC+"/maccontrol-dot"; self.prefix="/maccontrol-dot"
        self.make()
        with TestClient(self.app,base_url=PUBLIC) as c:
            meta=c.get("/.well-known/oauth-authorization-server/maccontrol-dot").json()
            self.assertEqual(meta["issuer"],self.public)
            self.assertEqual(meta["registration_endpoint"],self.public+"/register")
            resource=c.get("/.well-known/oauth-protected-resource/maccontrol-dot/mcp").json()
            self.assertEqual(resource["resource"],self.public+"/mcp")
            self.assertEqual(c.get("/.well-known/oauth-authorization-server").status_code,404)
            client,args=self.flow(c)
            self.assertEqual(c.post(self.prefix+"/token",data=args).status_code,200)
            self.assertEqual(c.post(self.prefix+"/mcp",headers=HEADERS,json={
                "jsonrpc":"2.0","id":1,"method":"tools/list"}).status_code,401)


if __name__=="__main__":
    unittest.main()
