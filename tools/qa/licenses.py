import json
import re
from pathlib import Path

POLICY = json.loads((Path(__file__).resolve().parent / "license-policy.json").read_text(encoding="utf-8"))
TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+-]*")


def identifiers(expression):
    return [t for t in TOKEN.findall(expression) if t not in ("OR", "AND", "WITH")]


def allowed(expression, package=""):
    expression = (expression or "").strip()
    if not expression:
        return False
    names = identifiers(expression)
    if not names:
        return False
    ok = [single_allowed(name, package) for name in names]
    if " OR " in expression and " AND " not in expression:
        return any(ok)
    return all(ok)


def single_allowed(name, package):
    if name in POLICY["allowed"]:
        return True
    for item in POLICY["conditional"]:
        if item["license"] == name and any(package.startswith(prefix) for prefix in item["packages"]):
            return True
    return False
