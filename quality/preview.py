import argparse
import datetime as dt
import ipaddress
import json
from pathlib import Path
import re
from urllib.parse import quote, urlsplit

ROOT=Path(__file__).resolve().parents[1]
EXAMPLES=ROOT/"examples"
MASK="Bearer [REDACTED]"
NETWORKS=tuple(map(ipaddress.ip_network,["192.0.2.0/24","198.51.100.0/24","203.0.113.0/24","2001:db8::/32"]))

def require(test,reason):
    if not test:
        raise ValueError(reason)

def time_of(text):
    require(isinstance(text,str) and text.endswith("Z"),"A UTC time is required.")
    return dt.datetime.fromisoformat(text[:-1]+"+00:00")

def validate(config,e,as_of):
    require(config["mode"]=="dry_run" and config["follow_redirects"] is False,"Offline preview only.")
    require(config["version"]==1 and config["connector"]=="custom_rest","Invalid template type.")
    require(config["auth"]["type"]=="bearer" and set(config["auth"])=={"type","secret_ref"} and re.fullmatch(r"agent://secret/[a-z0-9_-]{1,64}",config["auth"]["secret_ref"]),"A plain key cannot be entered.")
    url=urlsplit(config["base_url"])
    require(url.scheme=="https" and re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)*\.invalid",url.netloc) and config["base_url"]=="https://"+url.netloc,"Only an .invalid address for testing.")
    ip=ipaddress.ip_address(e["ip"])
    require(e["subject"]=="ip" and any(ip in net for net in NETWORKS),"A documentation address is required.")
    require(e["environment"]=="test" and {k:e[k] for k in ("environment","host","method","path")}==config["scope"],"Scope does not match.")
    require(re.fullmatch(r"[a-z0-9.-]+\.example\.com",e["host"]) and e["method"] in ("GET","POST") and re.fullmatch(r"/[A-Za-z0-9/_-]+",e["path"]),"Invalid sample scope.")
    require(all(re.fullmatch(r"[A-Za-z0-9_-]{1,80}",e[k]) for k in ("remote_id","action_id","reason_code")),"Invalid identifier.")
    begin=time_of(e["requested_at"])
    end=time_of(e["expires_at"])
    t=time_of(as_of)
    require(type(e["ttl_seconds"]) is int and 0<e["ttl_seconds"]<=config["max_ttl_seconds"]<=3600 and (end-begin).total_seconds()==e["ttl_seconds"],"Invalid duration.")
    require(begin<=t<end and (end-t).total_seconds()>=1,"Request too late or too early.")
    require(0<config["timeout_ms"]<=10000 and 1<=config["max_attempts"]<=5,"Invalid run limit.")
    return dict(e,ip=str(ip),remaining_seconds=int((end-t).total_seconds()))

def resolve(v,ctx):
    if isinstance(v,dict):
        return {k:resolve(x,ctx) for k,x in v.items()}
    if isinstance(v,str) and re.fullmatch(r"\{[a-z_]+\}",v):
        k=v[1:-1]
        require(k in ("action_id","operation_id","ip","host","method","path","remaining_seconds","expires_at","reason_code","remote_id"),"Field not allowed.")
        return ctx[k]
    require(type(v) in (int,float,bool) or v is None,"Use only typed fields in the preview.")
    return v

def preview(c,e,as_of=None):
    values=validate(c,e,as_of or e["requested_at"])
    require(set(c["operations"])=={"ban","status","unban"},"Missing operation.")
    ops=[]
    for op in ("ban","status","unban","status"):
        desc=c["operations"][op]
        require(desc["method"] in {"ban":["POST","PUT"],"status":["GET"],"unban":["DELETE","POST"]}[op],"Invalid method.")
        path=desc["path"]
        require(re.fullmatch(r"/[a-zA-Z0-9_-]+(?:/[a-zA-Z0-9_-]+)*(?:/\{remote_id\})?",path),"Only a defined path.")
        require(("{remote_id}" in path)==(op!="ban"),"A record identifier is required.")
        ctx=dict(values,operation_id=values["action_id"]+"-"+op)
        headers=desc.get("headers",{})
        require(headers==({} if op=="status" else {"Idempotency-Key":"{operation_id}"}),"Invalid header.")
        require(desc["accept"] and all(type(n) is int and 200<=n<300 for n in desc["accept"]),"Invalid response status.")
        require(all(re.fullmatch(r"(?:/[A-Za-z0-9_-]+)+",v) for k,v in desc.items() if k.endswith("_pointer")),"Invalid response path.")
        req=dict(operation=op,method=desc["method"],url=c["base_url"]+path.replace("{remote_id}",quote(ctx["remote_id"],safe="")),headers={"Authorization":MASK,**resolve(headers,ctx)})
        if op=="ban":
            require("remote_id_pointer" in desc and all("{"+k+"}" in desc["body"].values() for k in ("ip","host","method","path","remaining_seconds","expires_at","action_id")),"Request scope is incomplete.")
        if op=="status":
            require(desc["active"] and desc["removed"] and not set(desc["active"])&set(desc["removed"]) and "state_pointer" in desc,"Response states are ambiguous.")
        if "body" in desc:
            require(desc["method"]!="GET","A GET request cannot have a body.")
            req["headers"]["Content-Type"]="application/json"
            req["body"]=resolve(desc["body"],ctx)
        ops.append(req)
    prefix="https://api.cloudflare.com/client/v4/accounts/{account_id}/rules/lists/"
    url=prefix+"{list_id}/items"
    poll=prefix+"bulk_operations/{operation_id}"
    check=url+"?search="+quote(values["ip"],safe="")
    cf=[{"method":"GET","url":check},{"method":"POST","url":url,"body":[{"ip":values["ip"]}]},{"method":"GET","url":poll},{"method":"GET","url":check},{"method":"DELETE","url":url,"body":{"items":[{"id":"{owned_item_id}"}]}},{"method":"GET","url":poll},{"method":"GET","url":check}]
    return {"mode":"dry_run","network_requests":0,"note":"Ordering example. Removal applies only once the last reason is gone. Provider responses are not simulated. Identifiers are illustrative.","custom":ops,"cloudflare":cf}

if __name__=="__main__":
    p=argparse.ArgumentParser(description="Shows two request sequences without opening a network connection.")
    p.add_argument("--config",type=Path,default=EXAMPLES/"custom-waf.json")
    p.add_argument("--event",type=Path,default=EXAMPLES/"restriction.json")
    p.add_argument("--at")
    a=p.parse_args()
    try:
        print(json.dumps(preview(json.loads(a.config.read_text()),json.loads(a.event.read_text()),a.at),ensure_ascii=False,indent=2))
    except (ValueError,KeyError,TypeError,AttributeError,OSError) as ex:
        p.error("The sample configuration or data could not be validated. "+type(ex).__name__)
