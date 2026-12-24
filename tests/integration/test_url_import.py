"""Public HTTPS import network restrictions and shared binary core, no live Internet."""
import asyncio
import hashlib
import os
from pathlib import Path
from types import SimpleNamespace
import tempfile
from unittest.mock import Mock, patch

import pytest

from mac_control import attachment_import as a
from mac_control.audit_middleware import AuditMiddleware, attachment_audit_arguments, capture_arguments
from scripts.dev_mcp_server import make_server
from tests.integration.test_attachment_import import Response, BODY, SHA, ETAG

URL = "https://example.com/public.bin?sig=SYNTHETIC-SIGNED-VALUE"
OWNER = "test:owner"
CTX = {"task_id":"URL-TEST","action":"Synthetic file only","authorization_basis":"Owner approved test"}


@pytest.fixture
def importer():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td).resolve()
        target = root/"downloads"
        target.mkdir(mode=0o700)
        response = Response(BODY)
        conn = Mock()
        fetch = Mock(return_value=(response,conn))
        manager = a.ImportManager(lambda:root,fetch=fetch,inline=True)
        try:
            yield manager,fetch,target
        finally:
            for job in manager.jobs.values(): manager._close(job,unlink=True)


def test_generic_url_with_verified_bytes_hash(importer):
    m,fetch,target=importer
    result=m.start_url(OWNER,URL,"public.bin",len(BODY),SHA,len(BODY),"same-id")
    assert result["state"]=="completed"
    assert result["verified_sha256"]==SHA
    assert result["actual_sha256"]==SHA
    assert result["sha256_verification"]=="verified"
    assert result["received_bytes"]==len(BODY)
    assert (target/"public.bin").read_bytes()==BODY
    assert not list(target.glob(".mc-import-*"))
    assert m.status("other",result["transfer_id"])=={"state":"unknown","error_code":"TRANSFER_NOT_FOUND"}
    assert "SYNTHETIC" not in repr(result)
    retry=m.start_url(OWNER,URL,"public.bin",len(BODY),SHA,len(BODY),"same-id")
    assert retry==result and fetch.call_count==1
    conflict=m.start_url(OWNER,URL.replace("public.bin","other.bin"),"public.bin",len(BODY),SHA,len(BODY),"same-id")
    assert conflict["error_code"]=="REQUEST_ID_CONFLICT" and fetch.call_count==1


@pytest.mark.parametrize("headers",[{},{"Transfer-Encoding":"chunked"}, {"Content-Length":str(len(BODY))}])
def test_generic_unknown_size_sha_computed_not_verified(importer,headers):
    m,fetch,target=importer
    fetch.return_value=(Response(BODY,headers=headers),Mock())
    r=m.start_url(OWNER,URL,"unknown.bin",max_bytes=len(BODY))
    assert r["state"]=="completed",r
    assert r["expected_bytes"] is None
    assert r["verified_sha256"] is None
    assert r["actual_sha256"]==SHA
    assert r["sha256_verification"]=="calculated_without_expected"
    assert (target/"unknown.bin").stat().st_size==len(BODY)


def test_generic_max_and_length_are_bounded_no_partial_publish(importer):
    m,fetch,target=importer
    for headers in ({}, {"Content-Length":str(len(BODY))}):
        fetch.return_value=(Response(BODY,headers=headers),Mock())
        r=m.start_url(OWNER,URL,"large.bin",max_bytes=15)
        assert r["error_code"]=="MAX_BYTES_EXCEEDED"
        assert not list(target.iterdir())
    fetch.return_value=(Response(BODY,headers={"Content-Length":"1","Transfer-Encoding":"chunked"}),Mock())
    r=m.start_url(OWNER,URL,"ambiguous.bin")
    assert r["error_code"]=="AMBIGUOUS_TRANSFER_ENCODING"
    assert not list(target.iterdir())


def test_optional_expectations_strict_and_zero_file(importer):
    m,fetch,target=importer
    for updates,code in (({"expected_bytes":True},"INVALID_EXPECTED_BYTES"),
                         ({"max_bytes":True},"INVALID_MAX_BYTES"),
                         ({"max_bytes":a.MAX_BYTES+1},"INVALID_MAX_BYTES"),
                         ({"expected_sha256":"bad"},"INVALID_EXPECTED_SHA256"),
                         ({"expected_bytes":3,"max_bytes":2},"INVALID_EXPECTED_BYTES"),
                         ({"request_id":"a\"bad"},"INVALID_REQUEST_ID")):
        assert m.start_url(OWNER,URL,"out.bin",**updates)["error_code"]==code
    fetch.assert_not_called()
    fetch.return_value=(Response(b""),Mock())
    r=m.start_url(OWNER,URL,"zero.bin",0,hashlib.sha256(b"").hexdigest(),0)
    assert r["state"]=="completed" and r["sha256_verification"]=="verified"


def test_generic_size_hash_fail_and_no_overwrite(importer):
    m,fetch,target=importer
    fetch.return_value=(Response(BODY),Mock())
    assert m.start_url(OWNER,URL,"out.bin",len(BODY),"0"*64)["error_code"]=="SHA256_MISMATCH"
    assert not list(target.iterdir())
    existing=target/"out.bin"
    existing.write_bytes(b"old")
    assert m.start_url(OWNER,URL,"out.bin")["error_code"]=="DESTINATION_EXISTS"
    assert existing.read_bytes()==b"old"


def test_generic_interruption_has_no_implicit_resume(importer):
    m,fetch,target=importer
    fetch.return_value=(Response(BODY,interrupt=True),Mock())
    r=m.start_url(OWNER,URL,"interrupted.bin",max_bytes=len(BODY),request_id="retry-1")
    assert r["state"]=="failed" and r["resumable"] is False
    assert not list(target.iterdir())
    assert m.start_url(OWNER,URL,"interrupted.bin",max_bytes=len(BODY),request_id="retry-1")==r
    assert fetch.call_count==1


def test_attachment_descriptor_nonallowlist_public_host_and_separate_policy(importer):
    m,fetch,target=importer
    desc={"file_id":"synthetic-host-provided","download_url":URL}
    r=m.start(OWNER,desc,"attachment.bin",len(BODY),SHA)
    assert r["state"]=="completed" and r["verified_sha256"]==SHA
    assert "sha256_verification" not in r # existing attachment receipt shape
    strict=a.ImportManager(lambda:target.parent,fetch=fetch,inline=True,
             attachment_policy=a.SourcePolicy(frozenset({"files.oaiusercontent.com"})))
    denied=strict.start(OWNER,desc,"blocked.bin",len(BODY),SHA)
    assert denied["error_code"]=="SOURCE_URL_NOT_ALLOWED"
    assert fetch.call_count==1


@pytest.mark.parametrize("url",[
    "http://example.com/file", "file:///etc/passwd","https://127.0.0.1/a",
    "https://[::1]/a", "https://169.254.169.254/a", "https://localhost/a",
    "https://metadata.google.internal/a","https://home.local/a","https://example.com:8443/a",
    "https://user:pass@example.com/a","https://example.com/a#fragment",
    "https://example.com/\\private","https://example.com//a","https://example.com/a\n",
    "https://a_b.example.com/a","https://example.com./a"
])
def test_strict_public_https_url_shape(url,importer):
    m,fetch,_=importer
    assert m.start_url(OWNER,url,"out.bin")["error_code"]=="SOURCE_URL_NOT_ALLOWED"
    fetch.assert_not_called()


@pytest.mark.parametrize("ip",[
    "127.0.0.1","10.0.0.1","169.254.169.254","100.64.1.1","0.0.0.0",
    "::1","fe80::1","fc00::1","::ffff:10.0.0.1","64:ff9b::a9fe:a9fe",
    "2002:a9fe:a9fe::1","2001::1","fec0::1","ff02::1"
])
def test_any_private_or_special_dns_answer_blocks_connection(ip):
    with patch.object(a.socket,"getaddrinfo",return_value=[(2,1,6,"",("1.1.1.1",443)),(2,1,6,"",(ip,443))]):
        with pytest.raises(a.ImportFailure,match="SOURCE_DNS_NOT_PUBLIC"):
            a.resolve_public("example.com")


def test_international_domain_and_unchanged_ascii_signed_query():
    host,target=a._url("https://пример.рф/файл?signature=A%2Fb%3D&x=+")
    assert host=="xn--e1afmkfd.xn--p1ai"
    assert target.endswith("?signature=A%2Fb%3D&x=+")
    assert target.startswith("/%D1")
    assert a._url("https://example.com")==("example.com","/")


def connection(response):
    con=Mock()
    con.getresponse.return_value=response
    return con


def test_public_redirect_re_resolves_and_pins_each_hop_no_credentials():
    first=connection(Response(b"",status=302,headers={"Location":"https://example.net/final.bin?sig=SECOND"}))
    final=connection(Response(BODY))
    with patch.object(a,"resolve_public",side_effect=["1.1.1.1","8.8.8.8"]) as dns,          patch.object(a,"PinnedHTTPS",side_effect=[first,final]) as pinned:
        resp,con=a.open_response(URL,0,None)
    assert con is final
    assert [x.args for x in dns.call_args_list]==[("example.com",),("example.net",)]
    assert [x.args for x in pinned.call_args_list]==[("example.com","1.1.1.1"),("example.net","8.8.8.8")]
    assert first.close.called
    for request in (first.request,final.request):
        assert request.call_args.args[0]=="GET"
        assert set(request.call_args.kwargs["headers"])=={"Accept-Encoding","Connection"}
    assert not resp.closed


@pytest.mark.parametrize("destination",["http://example.net/a","https://127.0.0.1/a","https://metadata.google.internal/a","https://user:pw@example.net/a"])
def test_redirect_invalid_before_second_socket(destination):
    first=connection(Response(b"",status=302,headers={"Location":destination}))
    with patch.object(a,"resolve_public",return_value="1.1.1.1") as dns,          patch.object(a,"PinnedHTTPS",return_value=first) as pinned:
        with pytest.raises(a.ImportFailure,match="SOURCE_URL_NOT_ALLOWED|REDIRECT_NOT_ALLOWED"):
            a.open_response(URL,0,None)
    assert dns.call_count==pinned.call_count==1
    assert first.close.called


def test_redirect_public_name_resolves_to_private_no_socket():
    first=connection(Response(b"",status=302,headers={"Location":"https://example.net/metadata"}))
    with patch.object(a,"resolve_public",side_effect=["1.1.1.1",a.ImportFailure("SOURCE_DNS_NOT_PUBLIC")]),          patch.object(a,"PinnedHTTPS",return_value=first) as pinned:
        with pytest.raises(a.ImportFailure,match="SOURCE_DNS_NOT_PUBLIC"):
            a.open_response(URL,0,None)
    assert pinned.call_count==1
    assert first.close.called


def test_redirect_loop_and_limit():
    first=connection(Response(b"",status=302,headers={"Location":URL}))
    with patch.object(a,"resolve_public",return_value="1.1.1.1"),          patch.object(a,"PinnedHTTPS",return_value=first):
        with pytest.raises(a.ImportFailure,match="REDIRECT_LOOP"):
            a.open_response(URL,0,None)
    cs=[connection(Response(b"",status=302,headers={"Location":f"/hop-{i}"})) for i in range(6)]
    with patch.object(a,"resolve_public",return_value="1.1.1.1"),          patch.object(a,"PinnedHTTPS",side_effect=cs) as pinned:
        with pytest.raises(a.ImportFailure,match="REDIRECT_LIMIT"):
            a.open_response(URL,0,None)
    assert pinned.call_count==6 and all(c.close.called for c in cs)


def test_resume_does_not_send_validator_to_other_origin():
    first=connection(Response(b"",status=302,headers={"Location":"https://example.net/a"}))
    with patch.object(a,"resolve_public",return_value="1.1.1.1") as dns,          patch.object(a,"PinnedHTTPS",return_value=first) as pinned:
        with pytest.raises(a.ImportFailure,match="RESUME_ORIGIN_MISMATCH"):
            a.open_response(URL,42,ETAG,resume_host="example.com")
    assert dns.call_count==pinned.call_count==1 and first.close.called
    assert first.request.call_args.kwargs["headers"]["If-Range"]==ETAG


def test_generic_audit_redacts_url_request_id_and_signed_query(importer):
    m,_,target=importer
    arguments={"url":URL,"filename":"url.bin","request_id":"SECRET-REQUEST-ID",
               "max_bytes":len(BODY),"expected_sha256":SHA,
               "audit_context":{**CTX,"action":"URL "+URL}}
    safe=capture_arguments(attachment_audit_arguments("fs_import_url",arguments))
    assert "SYNTHETIC-SIGNED-VALUE" not in repr(safe)
    assert "SECRET-REQUEST-ID" not in repr(safe)
    assert SHA in repr(safe)
    middleware=AuditMiddleware(target/"audit")
    events=[]
    async def handler(_): return SimpleNamespace(is_error=False)
    with patch.object(middleware,"_record",side_effect=events.append):
        asyncio.run(middleware.on_call_tool(SimpleNamespace(message=SimpleNamespace(
            name="fs_import_url",arguments=arguments,meta=None)),handler))
    assert "SYNTHETIC-SIGNED-VALUE" not in repr(events)
    assert "SECRET-REQUEST-ID" not in repr(events)
    async def run():
        with patch.object(a,"ImportManager",return_value=m):
            server=make_server(include_mutations=True)
        result=await server.call_tool("fs_import_url",arguments)
        data=result.structured_content
        assert data["state"]=="completed",data
        status=await server.call_tool("fs_import_status",{"transfer_id":data["transfer_id"],"audit_context":CTX})
        assert data==status.structured_content
    asyncio.run(run())


def test_malformed_actual_import_mcp_errors_never_echo_signed_url_or_skip_audit():
    sentinel="SYNTHETIC-SIGNED-PROBE-NOT-SECRET"
    async def run():
        server=make_server(include_mutations=True)
        invalid=[
            ("fs_import_url",{"url":{"bad":sentinel},"filename":"out","audit_context":CTX}),
            ("fs_import_url",{"url":URL,"filename":"out","expected_bytes":sentinel,"audit_context":CTX}),
            ("fs_import_url",{"url":URL,"filename":"out","audit_context":{"task_id":sentinel}}),
            ("fs_import_url",{"url":URL,"filename":"out"}),
            ("fs_import_attachment",{"file":{"download_url":URL,"file_id":{sentinel:sentinel}},
                 "filename":"out","expected_bytes":0,"expected_sha256":"a"*64,"audit_context":CTX}),
            ("fs_import_status",{"transfer_id":{"bad":sentinel},"audit_context":CTX}),
        ]
        for name,arguments in invalid:
            with pytest.raises(Exception,match="INVALID_IMPORT_ARGUMENTS") as error:
                await server.call_tool(name,arguments)
            assert sentinel not in str(error.value)
            assert "SYNTHETIC-SIGNED-VALUE" not in str(error.value)
    asyncio.run(run())


def test_disk_reserve_guard_rechecks_during_unknown_stream(importer):
    m,fetch,target=importer
    enough=SimpleNamespace(f_bavail=a.DISK_RESERVE+len(BODY),f_frsize=1)
    too_little=SimpleNamespace(f_bavail=a.DISK_RESERVE,f_frsize=1)
    with patch.object(a.os,"fstatvfs",side_effect=[enough,too_little]):
        r=m.start_url(OWNER,URL,"unknown.bin")
    assert r["error_code"]=="INSUFFICIENT_FREE_SPACE"
    assert not list(target.iterdir())


def test_shared_attachment_capacity_blocks_generic_url(importer):
    m,fetch,_=importer
    unstable={"file_id":"fixture-shared","download_url":URL}
    fetch.return_value=(Response(BODY,interrupt=True),Mock())
    assert m.start(OWNER,unstable,"one.bin",len(BODY),SHA)["state"]=="interrupted"
    fetch.return_value=(Response(BODY,interrupt=True),Mock())
    assert m.start(OWNER,unstable,"two.bin",len(BODY),SHA)["state"]=="interrupted"
    assert m.start_url(OWNER,URL,"three.bin")["error_code"]=="IMPORT_CAPACITY"
    assert fetch.call_count==2
