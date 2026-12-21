import argparse
import datetime
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parent.parent
HERE = ROOT / "quality"
DIR = ROOT / ".gate-local"
STAGES = json.loads((HERE / "stages.json").read_text(encoding="utf-8"))
IDS = [s["id"] for s in STAGES]
if not IDS or IDS != [f"{i:02d}" for i in range(len(STAGES))]:
    raise SystemExit("Invalid stage list.")

class Block(Exception):
    pass

def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()

def junit(path):
    if not path.is_file() or path.is_symlink() or path.stat().st_size > 32 * 1024 * 1024:
        raise Block("No new JUnit file, or the file is invalid.")
    data = path.read_bytes()
    if b"<!DOCTYPE" in data.upper() or b"<!ENTITY" in data.upper():
        raise Block("A JUnit DTD is not accepted.")
    top = ET.fromstring(data)
    if top.tag not in ("testsuites","testsuite"):
        raise Block("Invalid JUnit root.")
    states = {}
    for suite in top.iter():
        if suite.tag not in ("testsuite","testsuites"):
            continue
        if any(int(suite.attrib.get(k,"0")) > 0 for k in ("errors","skipped","disabled")):
            raise Block("There is an error or a skipped mandatory test.")
        if any(suite.find(k) is not None for k in ("error","failure","skipped")):
            raise Block("There is a suite-level error.")
        local = list(suite.iter("testcase"))
        if "tests" in suite.attrib and int(suite.attrib["tests"]) != len(local):
            raise Block("Inconsistent JUnit test count.")
        if "failures" in suite.attrib and int(suite.attrib["failures"]) != sum(t.find("failure") is not None for t in local):
            raise Block("Inconsistent JUnit failure count.")
    for t in top.iter("testcase"):
        name = t.get("name","").strip()
        key = t.get("classname","") + "::" + name
        if not name or key in states:
            raise Block("Missing or duplicate test identity.")
        if t.get("status","").lower() not in ("","run","passed","pass","success","completed") or t.find("error") is not None or t.find("skipped") is not None:
            raise Block("There is a skipped test or an infrastructure error.")
        states[key] = "failed" if t.find("failure") is not None else "passed"
    if not states:
        raise Block("No test ran.")
    return states,hashlib.sha256(data).hexdigest()

def execute(stage,folder,timeout):
    report = folder / ("result-" + stage + ".xml")
    env = dict(os.environ, JUNIT_XML=str(report),QA_STAGE=stage)
    command = ["make","qa-"+stage]
    proc = subprocess.Popen(command,cwd=ROOT,env=env,start_new_session=True)
    try:
        rc = proc.wait(timeout=timeout)
    except (subprocess.TimeoutExpired,KeyboardInterrupt):
        try:
            os.killpg(proc.pid,signal.SIGTERM)
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid,signal.SIGKILL)
            proc.wait()
        except ProcessLookupError:
            pass
        raise Block("The test was interrupted or timed out.")
    states,sha = junit(report)
    return {"at":now(),"stage":stage,"rc":rc,"sha256":sha,"tests":sorted(states),"failed":[k for k,v in states.items() if v=="failed"]}

def write(path,data):
    temp = path.with_suffix(".partial")
    temp.write_text(json.dumps(data,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    temp.replace(path)

def read(name):
    p = DIR / name
    return json.loads(p.read_text(encoding="utf-8")) if p.is_file() else {}

def fingerprints(stages):
    path = ROOT / "tools" / "qa" / "affected.py"
    if not path.is_file():
        return {}
    spec = importlib.util.spec_from_file_location("affected", path)
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
        return module.fingerprints(ROOT, stages)
    except SystemExit as err:
        raise Block("Stage inputs could not be computed: " + str(err))

def unchanged(stage, prints):
    old = read("pass-" + stage + ".json")
    now_ = prints.get(stage)
    return bool(old and now_ and old.get("inputs", {}).get("digest") == now_.get("digest"))

def main():
    parser = argparse.ArgumentParser(description="WAF staged test runner")
    parser.add_argument("action",choices=["status","red","check","ci"])
    parser.add_argument("step",nargs="?",choices=IDS)
    parser.add_argument("--timeout",type=int,default=900)
    args = parser.parse_args()
    if args.timeout < 1:
        parser.error("Enter a valid timeout.")
    if args.action in ("red","check") and not args.step:
        parser.error("A stage is required.")
    stage = args.step or IDS[-1]
    idx = IDS.index(stage)
    if args.action=="status":
        prints = fingerprints(IDS)
        for item in STAGES:
            i = item["id"]
            status = "PASSED" if read("pass-"+i+".json") else "RED" if read("red-"+i+".json") else "PENDING"
            if status == "PASSED" and not unchanged(i, prints):
                status = "PASSED, inputs changed"
            print(i,status,item["name"])
        return
    if args.action=="red" and stage=="00":
        raise Block("Use check directly for 00.")
    if args.action=="red" and any(not read("pass-"+s+".json") for s in IDS[:idx]):
        raise Block("Earlier stages must be verified in order.")
    prints = {}
    plan = [stage] if args.action=="red" else IDS[:idx+1]
    carried = {}
    if args.action=="check":
        prints = fingerprints(IDS[:idx+1])
        plan = [i for i in IDS[:idx+1] if i==stage or not read("pass-"+i+".json")]
        carried = {i: {"pass_at": read("pass-"+i+".json").get("at"), "inputs": prints.get(i), "inputs_changed": not unchanged(i, prints)} for i in IDS[:idx+1] if i not in plan}
        missing = [i for i in plan if i!="00" and not read("red-"+i+".json")]
        if missing:
            raise Block("First show that the new acceptance test fails for the expected reason: " + ", ".join(missing))
    DIR.mkdir(exist_ok=True,mode=0o700)
    if args.action=="red":
        for i in IDS[idx:]:
            (DIR / f"pass-{i}.json").unlink(missing_ok=True)
        (DIR / f"red-{stage}.json").unlink(missing_ok=True)
    if args.action=="check":
        for i in plan:
            (DIR / f"pass-{i}.json").unlink(missing_ok=True)
    run=Path(tempfile.mkdtemp(prefix=args.action+"-"+stage+"-",dir=DIR))
    print("Evidence folder",run,flush=True)
    for i, info in carried.items():
        note = "inputs changed since the last pass, the full check is done with ci" if info["inputs_changed"] else "inputs unchanged"
        print("Passed before, not run again",i,STAGES[int(i)]["name"],"("+note+")",flush=True)
    checked=[]
    for i in plan:
        print("Running",i,STAGES[int(i)]["name"],flush=True)
        try:
            result=execute(i,run,args.timeout)
        except (Block, OSError, ValueError, ET.ParseError):
            raise
        write(run/(i+".json"),result)
        failed=result["failed"]
        if args.action=="red":
            if result["rc"]<=0 or not failed:
                raise Block("The expected functional failure did not occur.")
            write(DIR/f"red-{i}.json",result)
            print("RED verified. Failed tests",failed)
            return
        if result["rc"]!=0 or failed:
            raise Block("Regression or failed test, stage "+i)
        if args.action!="ci":
            red=read(f"red-{i}.json")
            old=read(f"baseline-{i}.json")
            required=set(red.get("tests",[]))|set(old.get("tests",[]))
            if not required.issubset(set(result["tests"])):
                raise Block("An acceptance or regression test was removed, stage "+i)
        checked.append(result)
        if args.action=="check":
            passed=dict(result,inputs=prints.get(i,{}))
            write(DIR/f"baseline-{i}.json",passed)
            write(DIR/f"pass-{i}.json",passed)
    write(run/"complete.json",{"mode":args.action,"at":now(),"through":stage,"results":checked,"carried":carried})
    print("PASSED",args.action,"00–"+stage,"Stages run",",".join(r["stage"] for r in checked),"Carried",",".join(carried) or "none","Tests run",sum(len(r["tests"]) for r in checked))

if __name__=="__main__":
    try:
        main()
    except (Block, OSError, ValueError, ET.ParseError) as err:
        print("STOPPED",err,file=sys.stderr)
        sys.exit(1)
