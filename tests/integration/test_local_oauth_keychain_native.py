"""Opt-in native test: a new disposable keychain, never the owner's login keychain."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[2]


@unittest.skipUnless(sys.platform=="darwin" and os.environ.get("MACCONTROL_TEST_SYNTHETIC_KEYCHAIN")=="1",
                     "Explicit disposable macOS VM Keychain test only")
class NativeKeychainTests(unittest.TestCase):
    def run_checked(self,argv,timeout=120):
        result=subprocess.run(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE,timeout=timeout,check=False)
        self.assertEqual(result.returncode,0, "native test step failed: "+Path(argv[0]).name)
        return result.stdout

    def test_isolated_keychain_key_persistence_lock_acl_cleanup(self):
        before_list=self.run_checked(["/usr/bin/security","list-keychains","-d","user"])
        before_default=self.run_checked(["/usr/bin/security","default-keychain","-d","user"])
        # Both temporary keychain and test binary are new; no existing keychain
        # data is read. The fixture generates a password internally, never logs it.
        with tempfile.TemporaryDirectory() as temporary:
            directory=Path(temporary).resolve()
            source=directory/"native.swift"
            helper=directory/"owner"
            other=directory/"other"
            chain=directory/"disposable.keychain"
            production=(ROOT/"scripts/local_oauth_keychain.swift").read_text()
            fixture=(ROOT/"tests/fixtures/local_oauth_keychain_test.swift.part").read_text()
            source.write_text(production.split("do { try run() }",1)[0]+fixture)
            self.run_checked(["/usr/bin/xcrun","swiftc","-O",str(source),"-o",str(helper)])
            shutil.copyfile(helper,other);other.chmod(0o700)
            for binary,identifier in ((helper,"org.maccontrol.dot.synthetic-owner"),
                                      (other,"org.maccontrol.dot.synthetic-other")):
                self.run_checked(["/usr/bin/codesign","--force","--sign","-","--options","runtime",
                                  "--identifier",identifier,str(binary)])
                self.run_checked(["/usr/bin/codesign","--verify","--strict",str(binary)])
            result=self.run_checked([str(helper),"parent",str(chain),str(other)],timeout=60)
            self.assertEqual(result.strip(),b"KEYCHAIN_SYNTHETIC_LOCAL_CREATE_RESTART_LOCK_ACL_PASS")
            self.assertFalse(chain.exists())
            self.assertFalse(chain.with_name(chain.name+"-db").exists())
        self.assertEqual(before_list,self.run_checked(["/usr/bin/security","list-keychains","-d","user"]))
        self.assertEqual(before_default,self.run_checked(["/usr/bin/security","default-keychain","-d","user"]))


if __name__=="__main__":
    unittest.main()
