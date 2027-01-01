"""Independent candidate acceptance, against the captured original runtime contract."""
import asyncio
import inspect
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from mac_control import account_profile, background_native_ops
from mac_control.legacy_adapter import inspect_existing_handlers
from mac_control.tool_annotation_policy import TOOL_ANNOTATIONS
from scripts.dev_mcp_server import make_server
from scripts import install_mac_control, maccontrol_manager, setup_gui_dependency
from scripts import setup_remote_service, shared_funnel_routes, setup_cli_commands
from scripts.release_payload_audit import build_archive, inspect_archive
ROOT=Path(__file__).resolve().parents[2]
BASE=json.loads((ROOT/'contracts/dot-baseline.json').read_text())['tools']
KEEP={k for k,v in BASE.items() if v['action']=='keep'}
DROP=set(BASE)-KEEP
CTX={'task_id':'DOT-TEST','action':'Inspect isolated catalog without mutation','authorization_basis':'Owner authorized isolated development tests'}

class DotProductTests(unittest.TestCase):
    def test_exact_published_full_registry(self):
        async def run():
            with patch.object(background_native_ops,'enabled',return_value=True):
                server=make_server(include_mutations=True)
                account_profile.register(server)
                return await server.list_tools(run_middleware=False)
        tools={t.name:t for t in asyncio.run(run())}
        self.assertEqual(len(tools),101)
        self.assertEqual(set(tools),KEEP | {"fs_import_attachment","fs_import_status","fs_import_url"})
        self.assertEqual(set(TOOL_ANNOTATIONS),KEEP | {"fs_import_attachment","fs_import_status","fs_import_url"})
        self.assertEqual(len(DROP),46)
        for name,tool in tools.items():
            if name not in KEEP: continue
            with self.subTest(name=name):
                self.assertEqual(dict(TOOL_ANNOTATIONS[name]),BASE[name]['annotations'])
                self.assertEqual(tool.annotations.model_dump(by_alias=True,exclude_none=True),BASE[name]['annotations'])
                expected=BASE[name]['schema']
                if name=='self_update_start':
                    expected=json.loads(json.dumps(expected));expected['properties'].pop('with_chatbridge')
                self.assertEqual(tool.parameters,expected)
                self.assertEqual(tool.output_schema,BASE[name]['output_schema'])
                if name=='get_profile':
                    # OpenAI profile contract: empty argument object, no audit_context.
                    self.assertEqual(tool.parameters['properties'],{})
                    self.assertNotIn('audit_context',tool.parameters.get('required',[]))
                else:
                    self.assertIn('audit_context',tool.parameters['required'])
    def test_nested_inventory_and_permissions(self):
        actual=inspect_existing_handlers()
        expected={k:v for k,v in BASE.items() if k in KEEP and v['nested'] is not None}
        self.assertEqual(len(actual),73)
        self.assertEqual(set(actual),set(expected))
        for name,item in actual.items():
            self.assertEqual(str(inspect.signature(item.handler)),expected[name]['nested'])
            self.assertEqual(item.read_only,expected[name]['nested_read_only'])
    def test_dispatch_does_not_find_removed_operations(self):
        async def run():
            server=make_server(include_mutations=True)
            result=await server.call_tool('custom_query',{'operation':'help','audit_context':CTX})
            self.assertFalse(result.is_error)
            for name in DROP:
                for dispatcher in ('custom_query','custom_command'):
                    with self.assertRaisesRegex(Exception,'unknown or disabled'):
                        await server.call_tool(dispatcher,{'operation':name,'audit_context':CTX})
        asyncio.run(run())
    def test_preview_and_local_modes(self):
        async def run():
            with patch.object(background_native_ops,'enabled',return_value=False):
                return await make_server().list_tools(),await make_server(include_mutations=True).list_tools()
        preview,local=asyncio.run(run());self.assertEqual(len(preview),19)
        self.assertTrue(all(t.annotations.read_only_hint for t in preview))
        self.assertEqual(len(local),93);self.assertNotIn('get_profile',{t.name for t in local})
    def test_distinct_install_and_endpoint_identity(self):
        self.assertEqual(install_mac_control.DEFAULT_ROOT.name,'MacControlDot')
        self.assertEqual(setup_remote_service.LABEL,'org.maccontrol.dot.remote')
        self.assertEqual(setup_remote_service.PORT,3211)
        self.assertEqual(shared_funnel_routes.backend_for('/maccontrol-dot'),'http://127.0.0.1:3211/maccontrol-dot')
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'old';root.mkdir();(root/'.mac-control-installer-owned').write_text('legacy')
            with self.assertRaisesRegex(RuntimeError,'another product'):
                install_mac_control.paths(root)
            with self.assertRaisesRegex(RuntimeError,'another product'):
                install_mac_control.paths(root/'child')
            new=Path(d)/'new';alias=Path(d)/'alias';alias.symlink_to(root)
            with self.assertRaisesRegex(RuntimeError,'symlink'):
                install_mac_control.paths(alias)
            self.assertEqual(install_mac_control.paths(new)['root'],new)
    def test_external_cli_coexistence(self):
        with tempfile.TemporaryDirectory() as d:
            home=Path(d);user_bin=home/'.local/bin';user_bin.mkdir(parents=True)
            for name in ('mclog','maccontrol'):(user_bin/name).write_text('old')
            root=home/'MacControlDot';(root/'bin').mkdir(parents=True)
            state=setup_cli_commands.register(root,home=home)
            self.assertEqual(state['mclog'],'registered')
            for name in ('mclog','maccontrol'):
                self.assertEqual((user_bin/name).read_text(),'old')
                self.assertTrue((user_bin/(name+'-dot')).is_file())
            setup_cli_commands.unregister(root,home=home)
            for name in ('mclog','maccontrol'):
                self.assertEqual((user_bin/name).read_text(),'old')
                self.assertFalse((user_bin/(name+'-dot')).exists())
    def test_distinct_update_feed_and_unpublished_native_pin(self):
        self.assertIn('/mac-control-dot/releases',maccontrol_manager.API)
        self.assertEqual(setup_gui_dependency.RELEASE_SHA256,'')
        with tempfile.TemporaryDirectory() as d:
            with patch.dict('os.environ',{'MACCONTROL_GUI_RC_ARCHIVE':''}),patch.object(setup_gui_dependency,'BUNDLED_GUI_ARCHIVE',Path(d)/'absent.tar.gz'),patch.object(setup_gui_dependency.urllib.request,'urlopen') as fetch:
                with self.assertRaisesRegex(RuntimeError,'pin is missing'):
                    setup_gui_dependency._download(Path(d)/'package')
            fetch.assert_not_called()
    def test_no_removed_modules_in_install_payload(self):
        installed=install_mac_control.install_sources()
        self.assertFalse(any(any(p in str(x.relative_to(ROOT)).lower() for p in ('watcher_runtime','watcher_ops','chrome_orchestrator_ops','chatbridge','background_browser_ops','setup_watcher_service')) for x in installed))
        self.assertIn(ROOT/'src/mac_control/dot_product.py',installed)
        archive=build_archive(ROOT)
        self.assertEqual(archive,build_archive(ROOT))
        self.assertGreater(inspect_archive(archive,ROOT)['files'],70)
