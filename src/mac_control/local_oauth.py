"""Local owner OAuth 2.1: standard SDK endpoints, explicit local consent.

Public endpoints never approve a request. One configured client registration mode;
DCR and CIMD are not silently interchanged on network/metadata failure.
"""
from __future__ import annotations

from functools import partial
import html
import re
from urllib.parse import urlencode

import anyio
from fastmcp.server.auth import OAuthProvider
from fastmcp.server.auth.auth import AccessToken, PrivateKeyJWTClientAuthenticator, TokenHandler
from fastmcp.server.auth.cimd import CIMDClientManager
from fastmcp.server.auth.handlers.authorize import AuthorizationHandler
from mcp.server.auth.handlers.metadata import MetadataHandler
from mcp.server.auth.handlers.revoke import RevocationHandler
from mcp.server.auth.handlers.register import RegistrationHandler
from mcp.server.auth.middleware.client_auth import ClientAuthenticator
from mcp.server.auth.provider import AuthorizationCode, AuthorizeError, RefreshToken, RegistrationError, TokenError
from mcp.server.auth.routes import build_metadata, cors_middleware
from mcp.server.auth.settings import ClientRegistrationOptions, RevocationOptions
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from starlette.requests import Request
from starlette.datastructures import FormData
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route

from .local_oauth_store import SCOPE, StateError
from .local_oauth_keychain import TOKEN

CHATGPT_CLIENT = "https://chatgpt.com/oauth/client.json"
CHATGPT_CALLBACK = "https://chatgpt.com/connector_platform_oauth_redirect"
CHATGPT_JWKS = "https://chatgpt.com/oauth/jwks.json"
GRANT_TYPES = {"authorization_code", "refresh_token"}
CLIENT_ID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\Z")
VERIFIER = re.compile(r"[A-Za-z0-9._~-]{43,128}\Z")
NO_STORE = {
    "Cache-Control": "no-store", "Pragma": "no-cache",
    "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff",
}
PAGE_HEADERS = {**NO_STORE, "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
                "X-Frame-Options": "DENY"}


async def _work(fn, *args, **kwargs):
    return await anyio.to_thread.run_sync(partial(fn, *args, **kwargs))


def _fixed_error(error="invalid_request", status=400):
    return JSONResponse({"error": error}, status_code=status, headers=NO_STORE)


async def _bounded_input(request: Request, *, json_body=False):
    """Bound/query/form and reject duplicates before handing to pinned SDK."""
    if len(request.scope.get("query_string", b"")) > 8192:
        return None
    if request.method == "GET":
        params = request.query_params
        if len(params.multi_items()) != len(params):
            return None
        return params
    length = request.headers.get("content-length")
    if length is not None and (not length.isdecimal() or int(length) > 16384):
        return None
    content_type = request.headers.get("content-type", "").split(";", 1)[0].lower()
    if content_type != ("application/json" if json_body else "application/x-www-form-urlencoded"):
        return None
    chunks = []
    count = 0
    async for chunk in request.stream():
        count += len(chunk)
        if count > 16384:
            return None
        chunks.append(chunk)
    # Pinned Starlette Request caches the request body; SDK then parses normally.
    request._body = b"".join(chunks)
    if json_body:
        return request._body
    params = await request.form()
    if len(params.multi_items()) != len(params):
        return None
    return params


class LocalOAuthProvider(OAuthProvider):
    local_owner_provider = True

    def __init__(self, *, public_url: str, store, client_registration: str = "dcr",
                 cimd_manager=None, owner_cli_home_default: bool = False):
        if client_registration not in {"dcr", "cimd"}:
            raise ValueError("Invalid local OAuth registration mode")
        self.store = store
        self.mode = client_registration
        self.owner_cli_home_default = owner_cli_home_default
        self.public_url = public_url.rstrip("/")
        self.resource = self.public_url + "/mcp"
        if store.resource != self.resource:
            raise ValueError("Local OAuth resource mismatch")
        self.cimd = (cimd_manager or CIMDClientManager(
            enable_cimd=True, default_scope=SCOPE, allowed_redirect_uri_patterns=[CHATGPT_CALLBACK]
        )) if self.mode == "cimd" else None
        super().__init__(
            base_url=self.public_url, required_scopes=[SCOPE],
            client_registration_options=ClientRegistrationOptions(
                enabled=self.mode == "dcr", valid_scopes=[SCOPE], default_scopes=[SCOPE]),
            revocation_options=RevocationOptions(enabled=True),
        )

    @property
    def issuer(self):
        # RFC 9207 requires the exact serialized value in metadata and redirect.
        return str(self.issuer_url)

    async def get_client(self, client_id):
        if self.mode == "dcr":
            if not isinstance(client_id, str) or not CLIENT_ID.fullmatch(client_id):
                return None
            row = await _work(self.store.registered_client, client_id)
            if not row:
                return None
            return OAuthClientInformationFull(
                client_id=client_id, client_id_issued_at=row["created"],
                redirect_uris=[CHATGPT_CALLBACK], token_endpoint_auth_method="none",
                grant_types=["authorization_code", "refresh_token"],
                response_types=["code"], scope=SCOPE, client_name="ChatGPT connection",
            )
        # Never pass an arbitrary URL supplied by an anonymous caller to the
        # CIMD fetcher; use only the exact official OpenAI metadata identifier.
        if client_id != CHATGPT_CLIENT:
            return None
        client = await self.cimd.get_client(CHATGPT_CLIENT)
        if not client:
            return None
        doc = getattr(client, "cimd_document", None)
        if (not doc or str(doc.client_id) != CHATGPT_CLIENT
                or CHATGPT_CALLBACK not in doc.redirect_uris
                or client.token_endpoint_auth_method != "private_key_jwt"
                or str(doc.jwks_uri) != CHATGPT_JWKS or doc.jwks is not None
                or not GRANT_TYPES.issubset(set(client.grant_types))):
            return None
        # Never let remote metadata expand local scope or grant choices.
        client.scope = SCOPE
        client.grant_types = ["authorization_code", "refresh_token"]
        client.allowed_redirect_uri_patterns = [CHATGPT_CALLBACK]
        return client

    async def register_client(self, client_info):
        if (self.mode != "dcr" or not CLIENT_ID.fullmatch(client_info.client_id)
                or client_info.token_endpoint_auth_method != "none" or client_info.client_secret
                or set(client_info.grant_types) != GRANT_TYPES
                or set(client_info.response_types) != {"code"}
                or client_info.scope != SCOPE):
            raise RegistrationError("invalid_client_metadata", "Only the advertised public PKCE client is supported")
        if [str(uri) for uri in client_info.redirect_uris or []] != [CHATGPT_CALLBACK]:
            raise RegistrationError("invalid_redirect_uri", "Exact ChatGPT callback required")
        try:
            await _work(self.store.register_client, client_info.client_id)
        except (StateError, OSError, RuntimeError):
            raise RegistrationError("invalid_client_metadata", "Registration unavailable") from None

    async def authorize(self, client, params):
        if str(params.redirect_uri) != CHATGPT_CALLBACK or not params.redirect_uri_provided_explicitly:
            raise AuthorizeError("invalid_request", "Exact explicit callback required")
        if params.resource != self.resource:
            raise AuthorizeError("invalid_target", "Wrong protected resource")
        if (params.scopes or [SCOPE]) != [SCOPE]:
            raise AuthorizeError("invalid_scope", "Unsupported scope")
        if (not TOKEN.fullmatch(params.code_challenge)
                or params.state is not None and len(params.state) > 1024):
            raise AuthorizeError("invalid_request", "Invalid authorization parameters")
        try:
            tx = await _work(self.store.create_pending, client=client.client_id,
                             redirect=CHATGPT_CALLBACK, scope=SCOPE, challenge=params.code_challenge,
                             state=params.state, resource=self.resource, explicit=True)
        except StateError:
            raise AuthorizeError("temporarily_unavailable", "No pending-request capacity") from None
        except Exception:
            raise AuthorizeError("server_error", "Local authorization unavailable") from None
        return self.public_url + "/local-oauth/pair?" + urlencode({"id": tx})

    async def _pair(self, request: Request):
        params = await _bounded_input(request)
        if params is None or set(params) != {"id"}:
            return Response("Invalid request", status_code=400, headers=PAGE_HEADERS)
        tx = params.get("id")
        try:
            pending = await _work(self.store.pending, tx)
            if not pending or pending["redirect"] != CHATGPT_CALLBACK or pending["scope"] != SCOPE:
                return Response("Request expired. Reconnect in ChatGPT.", status_code=410, headers=PAGE_HEADERS)
            result = await _work(self.store.finish_pending, tx)
            if result:
                data, code, _ = result
                fields = {"code": code, "iss": self.issuer}
                if data["state"] is not None:
                    fields["state"] = data["state"]
                return RedirectResponse(CHATGPT_CALLBACK + "?" + urlencode(fields), status_code=302, headers=NO_STORE)
        except Exception:
            return Response("Local authorization unavailable. Reconnect in ChatGPT.", status_code=503, headers=PAGE_HEADERS)
        # The matching code is NOT an authorization secret; only native owner
        # consent over the full stored transaction will enable the redirect.
        display = html.escape(pending["display"], quote=True)
        # A non-login Terminal or existing tmux may not have the installed
        # ~/.local/bin alias on PATH. Do not expose a custom private root
        # (or username) on an unauthenticated public page.
        if self.owner_cli_home_default:
            command = '"$HOME/MacControlDot/bin/maccontrol" auth pair '
            location = "Open your local Terminal (not an AI chat) and run:"
        else:
            command = "./bin/maccontrol auth pair "
            location = ("Open your local Terminal (not an AI chat), change to "
                        "this Mac Control Dot installation directory, and run:")
        return HTMLResponse(
            '<!doctype html><html lang="en"><meta charset="utf-8"><meta http-equiv="refresh" content="3">'
            '<title>Mac Control Dot — owner confirmation</title>'
            '<h1>Confirm this connection on your Mac</h1>'
            '<p>' + location + '</p>'
            '<pre>' + html.escape(command, quote=True) + display + '</pre>'
            '<p>Check that the code matches, then approve using the macOS system authentication dialog. '
            'This page will continue automatically. Requests expire in five minutes. '
            'Do not share passwords or approval credentials.</p></html>',
            headers=PAGE_HEADERS)

    async def load_authorization_code(self, client, authorization_code):
        try:
            loaded = await _work(self.store.load_code, client.client_id, authorization_code)
        except Exception:
            return None
        if not loaded:
            return None
        data, until = loaded
        return AuthorizationCode(code=authorization_code, scopes=[SCOPE], expires_at=until,
                                 client_id=client.client_id, code_challenge=data["challenge"],
                                 redirect_uri=data["redirect"], redirect_uri_provided_explicitly=True,
                                 resource=self.resource, subject=self.store.owner_id)

    async def exchange_authorization_code(self, client, authorization_code):
        try:
            result = await _work(self.store.exchange_code, client.client_id, authorization_code.code,
                                 {"challenge": authorization_code.code_challenge,
                                  "redirect": str(authorization_code.redirect_uri),
                                  "scope": SCOPE, "until": int(authorization_code.expires_at)})
            return OAuthToken(**result)
        except Exception:
            raise TokenError("invalid_grant", "Authorization code cannot be exchanged") from None

    async def load_refresh_token(self, client, refresh_token):
        try:
            row = await _work(self.store.load_refresh, client.client_id, refresh_token)
        except Exception:
            return None
        if not row:
            return None
        return RefreshToken(token=refresh_token, client_id=client.client_id, scopes=[SCOPE],
                            expires_at=row["until"], resource=self.resource, subject=self.store.owner_id)

    async def exchange_refresh_token(self, client, refresh_token, scopes):
        if scopes != [SCOPE] or refresh_token.resource != self.resource:
            raise TokenError("invalid_scope", "Invalid scope or resource")
        try:
            return OAuthToken(**(await _work(self.store.refresh, client.client_id, refresh_token.token)))
        except Exception:
            raise TokenError("invalid_grant", "Refresh token cannot be exchanged") from None

    async def load_access_token(self, token):
        try:
            row = await _work(self.store.load_access, token)
        except Exception:
            return None
        if not row:
            return None
        return AccessToken(token=token, client_id=row["client"], scopes=[SCOPE], expires_at=row["until"],
                           resource=self.resource, subject=self.store.owner_id,
                           claims={"iss": self.issuer, "aud": self.resource,
                                   "local_grant": row["id"], "provider": "local"})

    async def revoke_token(self, token):
        kind = "refresh" if isinstance(token, RefreshToken) else "access"
        await _work(self.store.revoke_token, kind, token.token, token.client_id)

    async def _checked_token(self, request, handler):
        try:
            params = await _bounded_input(request)
            if params is None:
                return _fixed_error()
            grant = params.get("grant_type")
            # Pinned SDK does not enforce RFC 8707 on token requests; do so here
            # before consuming a code, and forbid a refresh audience change.
            resource = params.get("resource")
            if grant == "authorization_code":
                verifier = params.get("code_verifier", "")
                if resource != self.resource:
                    return _fixed_error("invalid_target")
                if not isinstance(verifier, str) or not VERIFIER.fullmatch(verifier):
                    return _fixed_error()
            elif grant == "refresh_token":
                if resource is not None and resource != self.resource:
                    return _fixed_error("invalid_target")
            else:
                return _fixed_error("unsupported_grant_type")
            response = await handler.handle(request)
            if response.status_code >= 400:
                # The SDK may include untrusted request fields in validation
                # error descriptions; keep only the fixed protocol code.
                import json
                try:
                    code = json.loads(response.body).get("error")
                except Exception:
                    code = None
                allowed = {"invalid_request", "invalid_grant", "invalid_client", "invalid_scope",
                           "unauthorized_client", "unsupported_grant_type", "invalid_target"}
                return _fixed_error(code if code in allowed else "invalid_request", response.status_code)
            return response
        except Exception:
            return _fixed_error("invalid_request")

    async def _checked_authorize(self, request, handler):
        try:
            params = await _bounded_input(request)
            if params is None:
                return _fixed_error()
            client_id = params.get("client_id", "")
            if (not isinstance(client_id, str) or
                    (not CLIENT_ID.fullmatch(client_id) if self.mode == "dcr" else client_id != CHATGPT_CLIENT)):
                return _fixed_error()
            return await handler.handle(request)
        except Exception:
            return _fixed_error()

    async def _checked_revoke(self, request, handler):
        try:
            params = await _bounded_input(request)
            if params is None:
                return _fixed_error()
            # MCP SDK 2.3.0's RevocationRequest declares nullable client_secret
            # as required even for public clients. No local mode uses a secret.
            if params.get("client_secret") not in (None, ""):
                return _fixed_error("invalid_client", 401)
            if "client_secret" not in params:
                request._form = FormData([*params.multi_items(), ("client_secret", "")])
            response = await handler.handle(request)
            if response.status_code >= 400:
                return _fixed_error("invalid_client" if response.status_code == 401 else "invalid_request",
                                    response.status_code)
            return response
        except Exception:
            return _fixed_error()

    async def _checked_register(self, request, endpoint):
        try:
            if await _bounded_input(request, json_body=True) is None:
                return _fixed_error("invalid_client_metadata")
            response = await endpoint(request)
            if response.status_code >= 400:
                import json
                try:
                    code = json.loads(response.body).get("error")
                except Exception:
                    code = None
                return _fixed_error(code if code in {"invalid_redirect_uri", "invalid_client_metadata"}
                                    else "invalid_client_metadata", response.status_code)
            return response
        except Exception:
            return _fixed_error("invalid_client_metadata")

    def get_routes(self, mcp_path=None):
        routes = super().get_routes(mcp_path)
        output = []
        authenticator = (PrivateKeyJWTClientAuthenticator(
            self, self.cimd, self.public_url + "/token") if self.mode == "cimd"
            else ClientAuthenticator(self))
        for route in routes:
            path = getattr(route, "path", "")
            if path.startswith("/.well-known/oauth-authorization-server"):
                metadata = build_metadata(self.base_url, self.service_documentation_url,
                                          self.client_registration_options, self.revocation_options)
                metadata.issuer = self.issuer_url
                metadata.authorization_response_iss_parameter_supported = True
                metadata.client_id_metadata_document_supported = self.mode == "cimd"
                metadata.token_endpoint_auth_methods_supported = ["private_key_jwt"] if self.mode == "cimd" else ["none"]
                handler = MetadataHandler(metadata)
                output.append(Route(path, cors_middleware(handler.handle, ["GET", "OPTIONS"]),
                                    methods=["GET", "OPTIONS"], name=route.name))
            elif path == "/authorize":
                handler = AuthorizationHandler(provider=self, base_url=self.base_url,
                                               issuer_url=self.issuer_url, server_name="Mac Control Dot")
                async def authorize_endpoint(request, _handler=handler):
                    return await self._checked_authorize(request, _handler)
                output.append(Route(path, authorize_endpoint, methods=["GET", "POST"]))
            elif path == "/token":
                handler = TokenHandler(provider=self, client_authenticator=authenticator)
                async def token_endpoint(request, _handler=handler):
                    return await self._checked_token(request, _handler)
                output.append(Route(path, cors_middleware(token_endpoint, ["POST", "OPTIONS"]),
                                    methods=["POST", "OPTIONS"]))
            elif path == "/revoke":
                handler = RevocationHandler(provider=self, client_authenticator=authenticator)
                async def revoke_endpoint(request, _handler=handler):
                    return await self._checked_revoke(request, _handler)
                output.append(Route(path, cors_middleware(revoke_endpoint, ["POST", "OPTIONS"]),
                                    methods=["POST", "OPTIONS"]))
            elif path == "/register":
                handler = RegistrationHandler(provider=self, options=self.client_registration_options)
                async def register_endpoint(request, _handler=handler):
                    return await self._checked_register(request, _handler.handle)
                output.append(Route(path, cors_middleware(register_endpoint, ["POST", "OPTIONS"]),
                                    methods=["POST", "OPTIONS"]))
            else:
                output.append(route)
        output.append(Route("/local-oauth/pair", self._pair, methods=["GET"]))
        return output
