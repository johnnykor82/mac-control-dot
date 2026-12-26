"""Owner-led installer behavior; all secrets and Keychain operations are synthetic."""
from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import setup_local_oauth, setup_oauth, doctor_mac_control
from mac_control import remote_auth, account_profile

ORIGIN = "https://local-oauth.example.test"


class SyntheticKeychain:
    keys = {}
    failed = False
    def __init__(self,data,owner,checksum):
        self.owner=owner
        self.key=self.keys.setdefault(owner,b"synthetic-test-"*4)
    def initialize(self):
        if self.failed:
            raise RuntimeError("synthetic owner refusal")
    def probe(self): pass
    def digest(self,domain,value):
        return hmac.new(self.key,(domain+"\0"+value).encode(),hashlib.sha256).hexdigest()
    def approve(self,payload):
        return self.digest("approval",payload)
    def verify_approval(self,payload,proof):
        return hmac.compare_digest(self.digest("approval",payload),proof)


class SetupTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name).resolve()
        self.data=self.root/"data"
        self.data.mkdir(mode=0o700)
        (self.root/".mac-control-dot-installer-owned").write_text("synthetic")
        SyntheticKeychain.keys.clear()
        SyntheticKeychain.failed=False

    def fake_build(self,stage):
        stage.write_bytes(b"synthetic executable")
        stage.chmod(0o700)

    def test_owner_decline_and_noninteractive_no_write(self):
        with patch.object(setup_local_oauth,"_compile_helper") as build:
            with self.assertRaises(RuntimeError):
                setup_local_oauth.configure(self.root,ORIGIN,interactive=False)
            with self.assertRaises(RuntimeError):
                setup_local_oauth.configure(self.root,ORIGIN,interactive=True,input_fn=lambda _:"NO")
        build.assert_not_called()
        self.assertFalse((self.data/"remote_auth.json").exists())
        self.assertFalse((self.data/setup_local_oauth.HELPER_NAME).exists())

    def test_local_setup_retries_without_changing_key_or_overwriting(self):
        with patch.object(setup_local_oauth,"_compile_helper",side_effect=self.fake_build) as build, \
             patch.object(setup_local_oauth,"NativeKeychain",SyntheticKeychain), \
             patch.object(setup_local_oauth,"_unlock_login_keychain"):
            SyntheticKeychain.failed=True
            with self.assertRaises(RuntimeError):
                setup_local_oauth.configure(self.root,ORIGIN,interactive=True,input_fn=lambda _:"LOCAL")
            pending=json.loads((self.data/setup_local_oauth.PENDING).read_text())
            self.assertFalse((self.data/"remote_auth.json").exists())
            SyntheticKeychain.failed=False
            result=setup_local_oauth.configure(self.root,ORIGIN,interactive=True,input_fn=lambda _:"LOCAL")
            self.assertEqual(result["provider"],"local")
            self.assertEqual(result["client_registration"],"dcr")
            self.assertEqual(result["keychain"],"ready")
            config=json.loads((self.data/"remote_auth.json").read_text())
            self.assertEqual(config,pending["config"])
            self.assertEqual((self.data/"remote_auth.json").stat().st_mode & 0o777,0o600)
            self.assertEqual(set(config),{"provider","owner_id","helper_sha256","public_url","client_registration"})
            self.assertEqual(remote_auth.load_config(self.data/"remote_auth.json"),config)
            self.assertFalse((self.data/setup_local_oauth.PENDING).exists())
            self.assertEqual(setup_oauth.check(self.root)["provider"],"local")
            with self.assertRaises(FileExistsError):
                setup_local_oauth.configure(self.root,ORIGIN,interactive=True,input_fn=lambda _:"LOCAL")
            self.assertEqual(build.call_count,1)
            with self.assertRaises(RuntimeError):
                setup_local_oauth.cli(self.root,"pair","1234567890",interactive=False)

    def test_legacy_config_preserved_and_provider_neutral_check(self):
        config={"github_client_id":"legacy_test_client","github_client_secret":"synthetic-only"*3,
                "github_allowed_ids":["123"],"public_url":ORIGIN,"jwt_signing_key":"synthetic-test-"*4}
        path=self.data/"remote_auth.json"
        path.write_text(json.dumps(config));path.chmod(0o600)
        before=path.read_bytes()
        with patch.object(setup_local_oauth,"_compile_helper") as build:
            with self.assertRaises(FileExistsError):
                setup_local_oauth.configure(self.root,ORIGIN,interactive=True,input_fn=lambda _:"LOCAL")
        build.assert_not_called()
        self.assertEqual(path.read_bytes(),before)
        checked=setup_oauth.check(self.root)
        self.assertEqual(checked["provider"],"github")
        self.assertEqual(checked["approved_owner_ids"],["123"])
        self.assertNotIn("github_client_secret",checked)
        self.assertNotIn("jwt_signing_key",checked)

    def test_local_profile_namespace_and_wrong_subject(self):
        owner="98ad0f1f-0c55-43c5-b8e3-dc387b393a46"
        config={"provider":"local","owner_id":owner,"public_url":ORIGIN}
        from types import SimpleNamespace
        good=SimpleNamespace(subject=owner,resource=ORIGIN+"/mcp",
                             claims={"provider":"local","aud":ORIGIN+"/mcp","iss":ORIGIN+"/"})
        with patch.object(account_profile,"load_config",return_value=config), \
             patch.object(account_profile,"get_access_token",return_value=good):
            self.assertEqual(account_profile.authenticated_profile(),{"id":owner})
            self.assertEqual(account_profile.authenticated_principal(),"local-owner:"+owner)
        for token in (None,SimpleNamespace(subject=owner,resource=ORIGIN+"/mcp",claims={"provider":"github"}),
                      SimpleNamespace(subject="123",resource=good.resource,claims=good.claims),
                      SimpleNamespace(subject=owner,resource="https://other.invalid/mcp",claims=good.claims)):
            with patch.object(account_profile,"load_config",return_value=config), \
                 patch.object(account_profile,"get_access_token",return_value=token):
                with self.assertRaises(PermissionError):
                    account_profile.authenticated_profile()

    def test_doctor_requires_real_active_local_grant_and_release(self):
        release=self.root/"release"
        release.mkdir()
        (self.root/"current").symlink_to(release)
        marker=self.data/"oauth-acceptance.json"
        marker.write_text(json.dumps({"authenticated_mcp_success":True,"provider":"local",
            "endpoint":ORIGIN+"/mcp","release":str(release),"grant":"synthetic-grant"}))
        marker.chmod(0o600)
        class Store:
            rows=[]
            def active_grants(self): return self.rows
        store=Store()
        with patch.object(setup_oauth,"check",return_value={"provider":"local","public_url":ORIGIN}), \
             patch.object(setup_local_oauth,"open_local",return_value=({},None,store)):
            self.assertFalse(doctor_mac_control._oauth_acceptance(self.root))
            store.rows=[{"id":"synthetic-grant","last_seen":123}]
            self.assertTrue(doctor_mac_control._oauth_acceptance(self.root))
            store.rows=[]
            self.assertFalse(doctor_mac_control._oauth_acceptance(self.root))


if __name__=="__main__":
    unittest.main()
