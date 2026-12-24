"""CIMD uses the real pinned cryptographic assertion validator with synthetic public key."""
from __future__ import annotations

import base64
import hashlib
from pathlib import Path
import secrets
import tempfile
import time
import unittest
from unittest.mock import AsyncMock
from urllib.parse import parse_qs, urlsplit

from joserfc import jwt
from joserfc.jwk import RSAKey
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastmcp.server.auth.cimd import CIMDClientManager, CIMDDocument
from fastmcp.server.auth.providers.jwt import JWTVerifier
from starlette.testclient import TestClient

from mac_control.local_oauth import LocalOAuthProvider, CHATGPT_CLIENT, CHATGPT_CALLBACK, CHATGPT_JWKS, SCOPE
from mac_control.local_oauth_store import LocalOAuthStore
from mac_control.remote_mount import create_remote_app
from mac_control.remote_http import remote_http_options
from scripts.dev_mcp_server import make_server
import hmac
class SyntheticKey:
    def __init__(self): self.key=secrets.token_bytes(32)
    def digest(self,domain,value): return hmac.new(self.key,(domain+"\0"+value).encode(),hashlib.sha256).hexdigest()
    def approve(self,payload): return self.digest("approval",payload)
    def verify_approval(self,payload,proof): return hmac.compare_digest(self.digest("approval",payload),proof)
OWNER="98ad0f1f-0c55-43c5-b8e3-dc387b393a46"
PUBLIC="https://local-oauth.example.test"


class CimdTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store=LocalOAuthStore(Path(tmp.name).resolve(),OWNER,PUBLIC,SyntheticKey(),create=True)
        self.manager=CIMDClientManager(default_scope=SCOPE,allowed_redirect_uri_patterns=[CHATGPT_CALLBACK])
        self.doc=CIMDDocument(client_id=CHATGPT_CLIENT,client_name="Synthetic ChatGPT",
                              redirect_uris=[CHATGPT_CALLBACK],token_endpoint_auth_method="private_key_jwt",
                              grant_types=["authorization_code","refresh_token"],jwks_uri=CHATGPT_JWKS)
        self.manager._fetcher.fetch=AsyncMock(return_value=self.doc)
        private=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        self.private=RSAKey.import_key(private.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        public=private.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
        # Replace ONLY network public-key retrieval with an equivalent synthetic
        # key, leaving the SDK signature, issuer, audience and jti checks intact.
        cache_key=f"{CHATGPT_JWKS}|{CHATGPT_CLIENT}|{PUBLIC}/token"
        self.manager._assertion_validator._verifier_cache[cache_key]=JWTVerifier(
            public_key=public.decode(),issuer=CHATGPT_CLIENT,audience=PUBLIC+"/token")
        self.provider=LocalOAuthProvider(public_url=PUBLIC,store=self.store,
                                         client_registration="cimd",cimd_manager=self.manager)
        server=make_server(include_mutations=True,auth=self.provider)
        self.app=create_remote_app(server,PUBLIC,**remote_http_options(PUBLIC))

    def assertion(self,**changes):
        now=int(time.time())
        fields={"iss":CHATGPT_CLIENT,"sub":CHATGPT_CLIENT,"aud":PUBLIC+"/token",
                "iat":now,"exp":now+90,"jti":secrets.token_urlsafe(24),**changes}
        return jwt.encode({"alg":"RS256","kid":"synthetic"},fields,self.private)

    def authorize(self,c,client=CHATGPT_CLIENT):
        verifier=secrets.token_urlsafe(32)
        challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        response=c.get("/authorize",params={"client_id":client,"redirect_uri":CHATGPT_CALLBACK,
            "response_type":"code","code_challenge":challenge,"code_challenge_method":"S256",
            "scope":SCOPE,"resource":PUBLIC+"/mcp","state":"cimd-test"},follow_redirects=False)
        return response,verifier

    def test_signed_cimd_flow_wrong_audience_and_assertion_replay(self):
        with TestClient(self.app,base_url=PUBLIC) as c:
            meta=c.get("/.well-known/oauth-authorization-server").json()
            self.assertTrue(meta["client_id_metadata_document_supported"])
            self.assertEqual(meta["token_endpoint_auth_methods_supported"],["private_key_jwt"])
            self.assertNotIn("registration_endpoint",meta)
            n=self.manager._fetcher.fetch.await_count
            r,_=self.authorize(c,"https://wrong.invalid/client.json")
            self.assertEqual(r.status_code,400)
            self.assertEqual(self.manager._fetcher.fetch.await_count,n)
            r,verifier=self.authorize(c)
            self.assertEqual(r.status_code,302)
            page=r.headers["location"]
            request=self.store.pending_list()[0]
            self.store.approve(request["display"],lambda r,p:self.store.key.approve(p))
            r=c.get(page,follow_redirects=False)
            code=parse_qs(urlsplit(r.headers["location"]).query)["code"][0]
            body={"grant_type":"authorization_code","client_id":CHATGPT_CLIENT,"code":code,
                "redirect_uri":CHATGPT_CALLBACK,"code_verifier":verifier,"resource":PUBLIC+"/mcp",
                "client_assertion_type":"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}
            self.assertEqual(c.post("/token",data=body).status_code,401)
            self.assertEqual(c.post("/token",data={**body,"client_assertion":self.assertion(aud="https://wrong.invalid/token")}).status_code,401)
            signed=self.assertion()
            r=c.post("/token",data={**body,"client_assertion":signed})
            self.assertEqual(r.status_code,200)
            tokens=r.json()
            refresh={"grant_type":"refresh_token","client_id":CHATGPT_CLIENT,"resource":PUBLIC+"/mcp",
                     "refresh_token":tokens["refresh_token"],"client_assertion_type":body["client_assertion_type"]}
            self.assertEqual(c.post("/token",data={**refresh,"client_assertion":signed}).status_code,401)
            self.assertEqual(c.post("/token",data={**refresh,"client_assertion":self.assertion()}).status_code,200)

    def test_wrong_jwks_origin_fails_closed(self):
        self.manager._fetcher.fetch.return_value=self.doc.model_copy(update={"jwks_uri":"https://wrong.invalid/jwks"})
        with TestClient(self.app,base_url=PUBLIC) as c:
            r,_=self.authorize(c)
            self.assertEqual(r.status_code,400)
            self.assertFalse(self.store.pending_list())
            self.assertEqual(c.post("/register",json={}).status_code,404)


if __name__=="__main__":
    unittest.main()
