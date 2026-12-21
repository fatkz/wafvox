from pathlib import Path
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

class Gate(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root=Path(d.name)
        folder=self.root/"quality"
        folder.mkdir()
        for f in ["gate.py","stages.json"]:
            shutil.copyfile(Path(__file__).parent/f,folder/f)
        qa=self.root/"tools"/"qa"
        qa.mkdir(parents=True)
        (qa/"affected.py").write_text('''import hashlib
from pathlib import Path
def fingerprints(root, stages):
    out = {}
    for stage in stages:
        mode = Path(root) / stage
        data = (mode.read_bytes() if mode.exists() else b"pass") + (Path(root) / "sample.py").read_bytes()
        out[stage] = {"digest": hashlib.sha256(data).hexdigest(), "files": 2}
    return out
''')
        (self.root/"Makefile").write_text("qa-%:\n\t@python3 sample.py\n")
        (self.root/"sample.py").write_text('''from pathlib import Path
import os,sys
i=os.environ["QA_STAGE"]
out=Path(os.environ["JUNIT_XML"])
p=Path(i)
mode=p.read_text() if p.exists() else "pass"
with open("calls","a") as f:
 f.write(i+" ")
if mode=="missing":sys.exit(0)
if mode=="invalid":
 out.write_text("<broken")
 sys.exit(2)
name="changed" if mode=="rename" else "test"+i
t='<testcase name="'+name+'">'+{"fail":"<failure/>","error":"<error/>","skip":"<skipped/>"}.get(mode,"")+"</testcase>"
if mode=="empty":t=""
out.write_text("<testsuite>"+t+"</testsuite>")
sys.exit(1 if mode in ("fail","error","nonzero") else 0)
''')

    def call(self,action,stage,ok):
        p=subprocess.run([sys.executable,"quality/gate.py",action,stage],cwd=self.root,capture_output=True,text=True,timeout=25)
        self.assertEqual(p.returncode==0,ok,p.stderr+p.stdout)

    def mode(self,i,m):
        (self.root/i).write_text(m)

    def green(self):
        self.call("check","00",True)
        self.mode("01","fail")
        self.call("red","01",True)
        self.mode("01","pass")
        self.call("check","01",True)

    def test_advance(self):
        self.green()
        self.assertEqual((self.root/"calls").read_text().split(),["00","01","01"])

    def test_unaffected_stage_is_not_run_again(self):
        self.green()
        self.mode("02","fail")
        self.call("red","02",True)
        self.mode("02","pass")
        self.call("check","02",True)
        self.assertEqual((self.root/"calls").read_text().split(),["00","01","01","02","02"])
        self.assertTrue((self.root/".gate-local/pass-00.json").exists())

    def test_changed_inputs_are_reported_and_left_to_ci(self):
        self.green()
        self.mode("00","pass ")
        self.call("check","01",True)
        self.assertEqual((self.root/"calls").read_text().split(),["00","01","01","01"])
        p=subprocess.run([sys.executable,"quality/gate.py","status"],cwd=self.root,capture_output=True,text=True,timeout=25)
        self.assertIn("00 PASSED, inputs changed",p.stdout)
        self.mode("00","fail")
        self.call("ci","01",False)

    def test_missing_pass_is_run_without_a_chain(self):
        self.green()
        self.mode("02","fail")
        self.call("red","02",True)
        self.mode("02","pass")
        (self.root/".gate-local/pass-01.json").unlink()
        self.call("check","02",True)
        self.assertEqual((self.root/"calls").read_text().split(),["00","01","01","02","01","02"])
        self.assertTrue((self.root/".gate-local/pass-01.json").exists())

    def test_stage_without_red_cannot_pass(self):
        self.call("check","00",True)
        self.mode("01","pass")
        self.call("check","01",False)
        self.assertFalse((self.root/".gate-local/pass-01.json").exists())

    def test_without_input_list_only_the_target_runs(self):
        (self.root/"tools"/"qa"/"affected.py").unlink()
        self.green()
        self.assertEqual((self.root/"calls").read_text().split(),["00","01","01"])

    def test_skip_stage(self):
        self.call("red","02",False)
        self.call("check","00",True)
        self.call("check","01",False)

    def test_unexpected_green(self):
        self.call("check","00",True)
        self.call("red","01",False)

    def test_infrastructure(self):
        self.call("check","00",True)
        for invalid in ("error","skip","invalid","missing","nonzero","empty"):
            with self.subTest(invalid=invalid):
                self.mode("01",invalid)
                self.call("red","01",False)

    def test_no_false_green(self):
        for invalid in ("error","skip","invalid","missing","nonzero","empty","fail"):
            with self.subTest(invalid=invalid):
                self.mode("00",invalid)
                self.call("check","00",False)

    def test_removed_test(self):
        self.green()
        self.mode("01","rename")
        self.call("check","01",False)

    def test_regression(self):
        self.green()
        self.mode("02","fail")
        self.call("red","02",True)
        self.mode("02","pass")
        self.mode("00","fail")
        self.call("check","02",True)
        self.call("ci","02",False)
        self.assertTrue((self.root/".gate-local/pass-00.json").exists())
        (self.root/".gate-local/pass-00.json").unlink()
        self.call("check","02",False)
        self.assertFalse((self.root/".gate-local/pass-00.json").exists())
        self.assertTrue((self.root/".gate-local/pass-01.json").exists())
        self.assertFalse((self.root/".gate-local/pass-02.json").exists())

    def test_stale(self):
        self.green()
        self.mode("01","missing")
        self.call("check","01",False)
        self.assertTrue((self.root/".gate-local/pass-00.json").exists())
        self.assertFalse((self.root/".gate-local/pass-01.json").exists())

    def test_fresh_ci(self):
        self.call("ci","17",True)
        self.assertEqual(len((self.root/"calls").read_text().split()),18)
        self.assertFalse((self.root/".gate-local/pass-17.json").exists())
        self.mode("06","fail")
        self.call("ci","17",False)

if __name__=="__main__":
    unittest.main(verbosity=2)
