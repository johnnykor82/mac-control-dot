"""Synthetic byte stream and actual MCP tool registration; never contact a live URL."""
import asyncio
import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from mac_control import attachment_import as a
from mac_control.audit_middleware import AuditMiddleware, attachment_audit_arguments, capture_arguments
from scripts.dev_mcp_server import make_server

DESCRIPTOR={"download_url":"https://files.oaiusercontent.com/fixture?sig=SYNTHETIC-SECRET-VALUE", "file_id":"fixture-file", "mime_type":"application/octet-stream","file_name":"test.bin"}
BODY=(b"fixture0123456789"*100000)+b"END"
SHA=hashlib.sha256(BODY).hexdigest()
ETAG='"fixture-etag"'

class Response:
    def __init__(self,data,*,status=200,headers=None,interrupt=False,after_read=None):
        self.status=status;self.data=data;self.offset=0;self.interrupt=interrupt;self.after_read=after_read
        self.headers={"ETag":ETAG,"Content-Length":str(len(data))} if headers is None else headers
        self.closed=False
    def getheader(self,k):return self.headers.get(k)
    def read1(self,n):
        assert n <= a.CHUNK_BYTES
        if self.interrupt and self.offset:raise ConnectionResetError("synthetic network interruption")
        d=self.data[self.offset:self.offset+n];self.offset+=len(d)
        if self.after_read is not None:self.after_read(self,d)
        return d
    def close(self):self.closed=True

class AttachmentImportTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve();self.downloads=self.root/'downloads';self.downloads.mkdir(mode=0o700)
        self.conn=Mock();self.fetch=Mock(return_value=(Response(BODY),self.conn))
        self.m=a.ImportManager(lambda:self.root,fetch=self.fetch,inline=True)
        self.addCleanup(self.cleanup)
    def cleanup(self):
        for job in self.m.jobs.values():self.m._close(job,unlink=True)
    def start(self,**changes):
        args=dict(owner="github:1",file=dict(DESCRIPTOR),filename="out.bin",expected_bytes=len(BODY),expected_sha256=SHA)
        args.update(changes);return self.m.start(**args)
    def test_binary_stream_hash_exact_atomic(self):
        r=self.start();self.assertEqual(r['state'],'completed',r)
        self.assertEqual(r['verified_sha256'],SHA);self.assertEqual(r['received_bytes'],len(BODY));self.assertEqual((self.downloads/'out.bin').read_bytes(),BODY)
        self.assertEqual((self.downloads/'out.bin').stat().st_mode & 0o777,0o600)
        self.assertEqual(list(self.downloads.glob('.mc-import-*')),[])
        self.assertEqual(self.m.status('github:2',r['transfer_id']),{'state':'unknown','error_code':'TRANSFER_NOT_FOUND'})
        self.assertEqual(self.m.status('github:1',r['transfer_id']),r)
        self.assertNotIn('SYNTHETIC-SECRET',str(r))
    def test_existing_file_no_overwrite(self):
        p=self.downloads/'out.bin';p.write_bytes(b'old')
        r=self.start();self.assertEqual(r['error_code'],'DESTINATION_EXISTS');self.assertEqual(p.read_bytes(),b'old');self.fetch.assert_not_called()
    def test_collision_at_completion(self):
        p=self.downloads/'out.bin'
        self.fetch.return_value=(Response(BODY,after_read=lambda _,d:p.write_bytes(b'other') if not d else None),self.conn)
        r=self.start();self.assertEqual(r['state'],'failed');self.assertEqual(r['error_code'],'DESTINATION_EXISTS');self.assertEqual(p.read_bytes(),b'other');self.assertEqual(list(self.downloads.glob('.mc-import-*')),[])
    def test_incorrect_sha_no_final(self):
        r=self.start(expected_sha256='0'*64);self.assertEqual(r['error_code'],'SHA256_MISMATCH');self.assertFalse((self.downloads/'out.bin').exists());self.assertEqual(list(self.downloads.iterdir()),[])
    def test_length_mismatch_and_overrun(self):
        for length,data in [(str(len(BODY)+1),BODY),(None,BODY+b'x')]:
            with self.subTest(length=length):
                h={'ETag':ETAG};h.update({'Content-Length':length} if length is not None else {})
                self.fetch.return_value=(Response(data,headers=h),self.conn)
                r=self.start();self.assertEqual(r['error_code'],'SIZE_MISMATCH');self.assertFalse((self.downloads/'out.bin').exists())
    def test_path_and_declared_limits_rejected_before_fetch(self):
        for n in ('../escape','/tmp/escape','a/b','a\\b','.','..','\x00bad',' .a','.mc-import-fake','x:y'):
            self.assertEqual(self.start(filename=n)['error_code'],'INVALID_FILENAME')
        for size in (-1,a.MAX_BYTES+1,True):self.assertEqual(self.start(expected_bytes=size)['error_code'],'INVALID_EXPECTED_BYTES')
        self.assertEqual(self.start(expected_sha256='not-a-hash')['error_code'],'INVALID_EXPECTED_SHA256');self.fetch.assert_not_called()
    def test_symlink_download_root_no_network(self):
        self.downloads.rmdir();outside=self.root/'outside';outside.mkdir();self.downloads.symlink_to(outside,target_is_directory=True)
        self.assertEqual(self.start()['state'],'failed');self.fetch.assert_not_called();self.assertEqual(list(outside.iterdir()),[])
    def test_url_ssrf(self):
        bad=['http://files.oaiusercontent.com/a','https://127.0.0.1/a','https://[::1]/a','https://evil@files.oaiusercontent.com/a','https://files.oaiusercontent.com:444/a','https://files.oaiusercontent.com/a#s','https://files.oaiusercontent.com//foo','https://files.oaiusercontent.com/\\evil','https://files.oaiusercontent.com/a\n']
        for url in bad:
            with self.subTest(url=url):self.assertEqual(self.start(file={**DESCRIPTOR,'download_url':url})['error_code'],'SOURCE_URL_NOT_ALLOWED')
        self.fetch.assert_not_called()
    def test_dns_all_answers_public_and_pinned_tls(self):
        for addr in ('127.0.0.1','10.1.1.1','169.254.169.254','100.64.0.1','::1','fe80::1','::ffff:127.0.0.1','224.0.0.1','0.0.0.0'):
            with self.subTest(addr=addr), patch.object(a.socket,'getaddrinfo',return_value=[(2,1,6,'',('1.1.1.1',443)),(2,1,6,'',(addr,443))]):
                with self.assertRaisesRegex(a.ImportFailure,'SOURCE_DNS_NOT_PUBLIC'):a.resolve_public('files.oaiusercontent.com')
        with patch.object(a.socket,'getaddrinfo',return_value=[(2,1,6,'',('1.1.1.1',443))]):self.assertEqual(a.resolve_public('files.oaiusercontent.com'),'1.1.1.1')
        fake=Mock();ctx=Mock()
        with patch.object(a.ssl,'create_default_context',return_value=ctx),patch.object(a.socket,'create_connection',return_value=fake) as connect:
            con=a.PinnedHTTPS('files.oaiusercontent.com','1.1.1.1');con.connect()
            connect.assert_called_once_with(('1.1.1.1',443),timeout=a.TIMEOUT)
            ctx.wrap_socket.assert_called_once_with(fake,server_hostname='files.oaiusercontent.com')
    def test_no_redirect_or_encoded_response(self):
        for resp,code in [(Response(b'',status=302,headers={'Location':'https://127.0.0.1/secret'}),'REDIRECT_NOT_ALLOWED'),(Response(BODY,headers={'Content-Encoding':'gzip'}),'ENCODING_NOT_ALLOWED')]:
            self.fetch.return_value=(resp,self.conn);r=self.start();self.assertEqual(r['error_code'],code);self.assertFalse((self.downloads/'out.bin').exists())
    def interrupted(self):
        self.fetch.return_value=(Response(BODY,interrupt=True),self.conn)
        r=self.start();self.assertEqual(r['state'],'interrupted',r);self.assertEqual(r['received_bytes'],a.CHUNK_BYTES);self.assertTrue(r['resumable']);self.assertFalse((self.downloads/'out.bin').exists());return r
    def test_resume_exact_validator(self):
        r=self.interrupted();rest=BODY[a.CHUNK_BYTES:]
        self.fetch.return_value=(Response(rest,status=206,headers={'ETag':ETAG,'Content-Length':str(len(rest)),'Content-Range':f'bytes {a.CHUNK_BYTES}-{len(BODY)-1}/{len(BODY)}'}),self.conn)
        result=self.start(resume_id=r['transfer_id'],file={**DESCRIPTOR,'download_url':'https://files.oaiusercontent.com/renewed?fixture=1'})
        self.assertEqual(result['state'],'completed',result);self.assertEqual((self.downloads/'out.bin').read_bytes(),BODY)
        self.assertEqual(self.fetch.call_args.args[1:],(a.CHUNK_BYTES,ETAG))
    def test_resume_unsupported_and_wrong_owner(self):
        r=self.interrupted();self.assertEqual(self.start(owner='github:2',resume_id=r['transfer_id'])['error_code'],'TRANSFER_NOT_FOUND')
        self.assertEqual(self.start(resume_id=r['transfer_id'],file={**DESCRIPTOR,'file_id':'other'})['error_code'],'RESUME_MISMATCH')
        self.fetch.return_value=(Response(BODY),self.conn)
        self.assertEqual(self.start(resume_id=r['transfer_id'])['error_code'],'RESUME_VALIDATOR_FAILED');self.assertEqual(list(self.downloads.iterdir()),[])
    def test_wrong_range_or_validator(self):
        rest=BODY[a.CHUNK_BYTES:]
        for k,v in [('Content-Range','bytes 1-2/3'),('ETag','"changed"')]:
            r=self.interrupted();h={'ETag':ETAG,'Content-Range':f'bytes {a.CHUNK_BYTES}-{len(BODY)-1}/{len(BODY)}'};h[k]=v
            self.fetch.return_value=(Response(rest,status=206,headers=h),self.conn)
            result=self.start(resume_id=r['transfer_id']);self.assertEqual(result['error_code'],'RESUME_VALIDATOR_FAILED');self.assertEqual(list(self.downloads.iterdir()),[])
    def test_interruption_without_strong_etag_not_resumable(self):
        self.fetch.return_value=(Response(BODY,interrupt=True,headers={'ETag':'W/"weak"'}),self.conn);r=self.start();self.assertEqual(r['state'],'failed');self.assertFalse(r['resumable']);self.assertEqual(list(self.downloads.iterdir()),[])
    def test_bounded_partial_capacity(self):
        self.interrupted();self.fetch.return_value=(Response(BODY,interrupt=True),self.conn);self.assertEqual(self.start(filename='second.bin')['state'],'interrupted');self.assertEqual(self.start(filename='third.bin')['error_code'],'IMPORT_CAPACITY')
    def test_metadata_redaction(self):
        supplied={'file':DESCRIPTOR,'filename':'https://secret-name.test/example','expected_sha256':SHA,'expected_bytes':len(BODY),'resume_id':'secret-resume','audit_context':{'task_id':'TST-01','action':'Fetch https://secret.example/?sig=rawtoken','authorization_basis':'Owner authorized synthetic import'}}
        output=str(capture_arguments(attachment_audit_arguments('fs_import_attachment',supplied)))
        for v in ('SYNTHETIC-SECRET-VALUE','fixture-file','secret-name.test','secret-resume','rawtoken'):self.assertNotIn(v,output)
        self.assertIn(SHA,output)
        other={'command':'echo retained'};self.assertEqual(attachment_audit_arguments('terminal_exec',other),other)
    def test_actual_audit_middleware_no_signed_url_or_capability(self):
        from types import SimpleNamespace
        middleware=AuditMiddleware(self.root/'audit')
        events=[]
        async def handler(_):return SimpleNamespace(is_error=False)
        args={'file':DESCRIPTOR,'filename':'out.bin','expected_bytes':len(BODY),
              'expected_sha256':SHA,'resume_id':'secret-resume','audit_context':{
                  'task_id':'TST-01','action':'Fetch https://secret.example/?sig=rawtoken',
                  'authorization_basis':'Owner authorized synthetic import'}}
        with patch.object(middleware,'_record',side_effect=events.append):
            asyncio.run(middleware.on_call_tool(SimpleNamespace(message=SimpleNamespace(name='fs_import_attachment',arguments=args,meta=None)),handler))
        captured=str(events)
        for v in ('SYNTHETIC-SECRET-VALUE','fixture-file','secret-resume','rawtoken'):self.assertNotIn(v,captured)
        self.assertIn(SHA,captured)
        self.assertEqual(events[-1]['status'],'ok')

    def test_mcp_call_and_status_use_descriptor_not_text_transport(self):
        ctx={"task_id":"MCDOT-TEST","action":"Synthetic bytes to isolated workspace","authorization_basis":"Owner approved isolated test"}
        async def run():
            with patch.object(a,"ImportManager",return_value=self.m):
                server=make_server(include_mutations=True)
            result=await server.call_tool("fs_import_attachment",{"file":DESCRIPTOR,"filename":"mcp.bin","expected_bytes":len(BODY),"expected_sha256":SHA,"audit_context":ctx})
            data=result.structured_content
            self.assertEqual(data["state"],"completed",data)
            status=await server.call_tool("fs_import_status",{"transfer_id":data["transfer_id"],"audit_context":ctx})
            self.assertEqual(status.structured_content,data)
            self.assertEqual((self.downloads/"mcp.bin").read_bytes(),BODY)
        asyncio.run(run())

    def test_actual_mcp_schema(self):
        async def run():
            full=await make_server(include_mutations=True).list_tools(run_middleware=False)
            preview=await make_server().list_tools(run_middleware=False)
            return {x.name:x for x in full},{x.name for x in preview}
        full,preview=asyncio.run(run());tool=full['fs_import_attachment'];schema=tool.parameters
        self.assertEqual(tool.meta['openai/fileParams'],['file']);ref=schema['properties']['file']['$ref'].split('/')[-1];obj=schema['$defs'][ref]
        self.assertEqual(set(obj['properties']),{'download_url','file_id','mime_type','file_name'});self.assertTrue(all(v['type']=='string' for v in obj['properties'].values()));self.assertEqual(set(obj['required']),{'download_url','file_id'});self.assertFalse(obj['additionalProperties']);self.assertIn('audit_context',schema['required']);self.assertTrue(full['fs_import_status'].annotations.read_only_hint);self.assertFalse(tool.annotations.read_only_hint);self.assertNotIn('fs_import_status',preview);self.assertNotIn('fs_import_attachment',preview);self.assertNotIn('fs_import_url',preview);self.assertIn('fs_import_url',full);self.assertNotIn('openai/fileParams',full['fs_import_url'].meta or {})
