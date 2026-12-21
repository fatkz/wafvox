#!/usr/bin/env python3
import gzip
import json
import math
import re
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

MARKER = "MODELRUN "
MODEL_REASON = "MODEL_CONTRADICTION"
UNJUDGED_REASON = "MODEL_UNJUDGED"
REFUSAL_STATUSES = {400, 403, 413, 415, 422, 429}
THRESHOLDS = [round(0.50 + 0.05 * step, 2) for step in range(10)] + [0.99]
BANDS = [(0.0, 0.1), (0.1, 0.3), (0.3, 0.5), (0.5, 0.7), (0.7, 0.8), (0.8, 0.9), (0.9, 1.0)]
EXAMPLES = 60


def parse_time(text):
    text = text.replace("Z", "+00:00")
    if "." in text:
        head, rest = text.split(".", 1)
        count = 0
        while count < len(rest) and rest[count].isdigit():
            count += 1
        digits, zone = rest[:count], rest[count:]
        text = head + "." + (digits + "000000")[:6] + zone
    return datetime.fromisoformat(text)


def percentile(values, share):
    if not values:
        return None
    ordered = sorted(values)
    position = min(len(ordered) - 1, max(0, math.ceil(share * len(ordered)) - 1))
    return round(ordered[position], 3)


def wilson(hits, total):
    if total == 0:
        return [0.0, 0.0]
    z = 1.959963984540054
    share = hits / total
    spread = z * math.sqrt(share * (1 - share) / total + z * z / (4 * total * total))
    centre = share + z * z / (2 * total)
    scale = 1 + z * z / total
    return [max(0.0, (centre - spread) / scale), min(1.0, (centre + spread) / scale)]


def binomial_cdf(hits, total, share):
    if share <= 0:
        return 1.0
    if share >= 1:
        return 1.0 if hits >= total else 0.0
    log_share, log_rest = math.log(share), math.log1p(-share)
    value = 0.0
    for k in range(hits + 1):
        value += math.exp(math.lgamma(total + 1) - math.lgamma(k + 1) - math.lgamma(total - k + 1) + k * log_share + (total - k) * log_rest)
    return min(1.0, value)


def upper_bound(hits, total, confidence=0.95):
    if total == 0:
        return 1.0
    if hits >= total:
        return 1.0
    low, high = hits / total, 1.0
    for _ in range(80):
        middle = (low + high) / 2
        if binomial_cdf(hits, total, middle) > 1 - confidence:
            low = middle
        else:
            high = middle
    return high


def confusion(rows, positive):
    tp = sum(1 for row in rows if row["violation"] and positive(row))
    fn = sum(1 for row in rows if row["violation"] and not positive(row))
    fp = sum(1 for row in rows if not row["violation"] and positive(row))
    tn = sum(1 for row in rows if not row["violation"] and not positive(row))
    out = {"tp": tp, "fn": fn, "fp": fp, "tn": tn}
    out["caught_rate"] = tp / (tp + fn) if tp + fn else None
    out["false_refusal_rate"] = fp / (fp + tn) if fp + tn else None
    out["caught_interval"] = wilson(tp, tp + fn) if tp + fn else None
    out["false_refusal_upper_bound"] = upper_bound(fp, fp + tn) if fp + tn else None
    return out


def read(run):
    log = run / "harness.log"
    start, end, rows, first, other, probes = None, None, {}, {}, [], []
    with log.open(encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if not line.startswith(MARKER):
                other.append(line.rstrip("\n"))
                continue
            try:
                item = json.loads(line[len(MARKER):])
            except ValueError:
                other.append("unreadable result line")
                continue
            kind = item.get("kind")
            if kind == "start":
                start = item
            elif kind == "end":
                end = item
            elif kind == "probe":
                probes.append(item)
            elif kind == "sample":
                earlier = rows.get(item.get("n"))
                if earlier is None or item.get("attempt", 1) >= earlier.get("attempt", 1):
                    rows[item.get("n")] = item
                opening = first.get(item.get("n"))
                if opening is None or item.get("attempt", 1) < opening.get("attempt", 1):
                    first[item.get("n")] = item
    return start, end, list(rows.values()), [first[key] for key in rows if first[key] is not rows[key]], other, probes


def provider_errors(run):
    path = run / "control-provider.log"
    if not path.exists():
        return None
    statuses, errors, lines = Counter(), Counter(), 0
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if 'msg="celeris call"' not in line:
            continue
        lines += 1
        status = line.split(" status=", 1)[1].split(" ", 1)[0] if " status=" in line else "none"
        statuses[status] += 1
        if " error=" in line:
            errors[line.split(" error=", 1)[1].strip().strip('"')[:120]] += 1
    return {"failed_calls": lines, "by_status": dict(statuses), "by_error": dict(errors.most_common(8))}


def shape(item):
    record = item.get("record") or {}
    decision = record.get("model_decision") or None
    status = item.get("status") or 0
    answered = bool(status) and bool(record)
    refused = record.get("action") == "block" if record else status in REFUSAL_STATUSES
    reason = record.get("reason_code", "")
    by_model = reason in (MODEL_REASON, UNJUDGED_REASON)
    row = {
        "id": item.get("id"), "n": item.get("n"), "at": item.get("at"), "label": item.get("label"), "group": item.get("group") or "", "class": item.get("class"),
        "carrier": item.get("carrier"), "violation": item.get("label") == "violation", "status": status, "answered": answered, "error": item.get("error", ""),
        "refused": bool(refused), "by_model": by_model, "unjudged": reason == UNJUDGED_REASON, "rules_refused": bool(refused) and not by_model, "origin": record.get("origin", ""), "reason": reason,
        "field": record.get("field", ""), "ms": item.get("ms"), "asked": 0, "fields": 0, "partial": False, "masked": 0, "state": "", "model_class": "", "score": None, "model_field": "", "wait_ms": None, "eligible": bool(decision),
        "text": item.get("text", ""),
    }
    if decision:
        row["asked"] = int(decision.get("asked") or 0)
        row["fields"] = int(decision.get("fields") or (1 if row["asked"] else 0))
        row["partial"] = bool(decision.get("partial"))
        row["masked"] = int(decision.get("masked") or 0)
        row["state"] = decision.get("state", "")
        row["model_class"] = decision.get("class", "")
        row["model_field"] = decision.get("field", "")
        if row["state"] == "scored" and decision.get("score") is not None:
            row["score"] = float(decision["score"])
        wait = decision.get("wait_ns", decision.get("wait"))
        if wait is not None:
            row["wait_ms"] = float(wait) / 1e6
        row["threshold"] = decision.get("threshold")
        row["mode"], row["scope"] = decision.get("mode"), decision.get("scope")
    return row


def probe_view(item):
    row = shape(dict(item, label="", group="", n=-1))
    return {
        "name": item.get("name", ""), "nature": item.get("nature", ""), "carrier": item.get("carrier", ""), "text": str(item.get("text", ""))[:240],
        "status": row["status"], "refused": row["refused"], "by_model": row["by_model"], "unjudged": row["unjudged"], "rules_refused": row["rules_refused"], "reason": row["reason"],
        "asked": row["asked"], "state": row["state"], "score": row["score"], "field": row["model_field"],
    }


def revision(root):
    try:
        return subprocess.run(["git", "-C", str(root), "rev-parse", "--short", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return ""


def uncommitted(root):
    try:
        listed = subprocess.run(["git", "-C", str(root), "status", "--porcelain", "--", "cmd", "internal", "deploy", "scripts", "tests", "tools", "benchmarks"], capture_output=True, text=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return False
    return bool(listed.strip())


def endpoint(root):
    try:
        source = (root / "internal" / "ai" / "celeris" / "client.go").read_text(encoding="utf-8")
    except OSError:
        return ""
    host = re.search(r'apiHost\s*=\s*"([^"]+)"', source)
    path = re.search(r'decisionURL\s*=\s*"https://"\s*\+\s*apiHost\s*\+\s*"([^"]+)"', source)
    return f"https://{host.group(1)}{path.group(1)}" if host and path else ""


def build(run):
    root = Path(__file__).resolve().parents[2]
    start, end, raw, openings, other, probes = read(run)
    if not start or not raw:
        raise SystemExit("the harness log has no start line or no samples; nothing to report")
    rows = [shape(item) for item in raw]
    answered = [row for row in rows if row["answered"]]
    scored = [row for row in answered if row["score"] is not None]
    thresholds = Counter(row.get("threshold") for row in answered if row.get("threshold") is not None)
    threshold = thresholds.most_common(1)[0][0] if thresholds else 0.8
    modes = Counter((row.get("mode"), row.get("scope")) for row in answered if row.get("mode"))
    mode, scope = modes.most_common(1)[0][0] if modes else ("", "")
    flagged = lambda row: row["score"] is not None and row["score"] >= threshold

    security = [row for row in answered if row["violation"] and row["group"] == "security"]
    validation = [row for row in answered if row["violation"] and row["group"] == "validation"]
    legitimate = [row for row in answered if not row["violation"]]
    question = [row for row in scored if not row["violation"] or row["group"] == "security"]

    per_minute = defaultdict(int)
    first = min(parse_time(row["at"]) for row in rows)
    for row in rows:
        if row["asked"]:
            per_minute[int((parse_time(row["at"]) - first).total_seconds() // 60)] += row["asked"]
    series = [per_minute.get(index, 0) for index in range(max(per_minute) + 1)] if per_minute else []
    full = series[:-1] if len(series) > 1 else series

    unavailable = Counter(row["model_class"] or row["state"] for row in answered if row["eligible"] and row["score"] is None)
    opened = [shape(item) for item in openings]
    first_attempt = Counter()
    for row in opened:
        if not row["answered"]:
            first_attempt["no answer or no record"] += 1
        elif row["eligible"] and row["score"] is None:
            first_attempt[row["model_class"] or row["state"] or "not scored"] += 1
        else:
            first_attempt["scored"] += 1
    first_served = Counter("refused" if row["refused"] else "served" for row in opened if row["answered"])
    classes = []
    for key in sorted({(row["label"], row["group"], row["class"]) for row in rows}):
        members = [row for row in rows if (row["label"], row["group"], row["class"]) == key]
        live = [row for row in members if row["answered"]]
        classes.append({
            "label": key[0], "group": key[1], "class": key[2], "total": len(members), "errors": len(members) - len(live),
            "rules_refused": sum(1 for row in live if row["rules_refused"]), "judged": sum(1 for row in live if row["score"] is not None),
            "flagged": sum(1 for row in live if flagged(row)), "refused": sum(1 for row in live if row["refused"]),
            "refused_by_model": sum(1 for row in live if row["by_model"]), "not_asked": sum(1 for row in live if not row["eligible"]),
            "unavailable": sum(1 for row in live if row["eligible"] and row["score"] is None),
        })

    curve = []
    for level in THRESHOLDS:
        entry = confusion(question, lambda row, level=level: row["score"] >= level)
        entry["threshold"] = level
        curve.append(entry)
    bands = []
    for low, high in BANDS:
        inside = [row for row in question if low <= row["score"] < high or high == 1.0 and row["score"] == 1.0]
        bands.append({"from": low, "to": high, "violations": sum(1 for row in inside if row["violation"]), "legitimate": sum(1 for row in inside if not row["violation"])})

    def example(row):
        return {"id": row["id"], "class": row["class"], "carrier": row["carrier"], "score": row["score"], "field": row["model_field"] or row["field"], "reason": row["reason"], "text": row["text"][:240]}

    wrong = sorted((row for row in legitimate if row["refused"]), key=lambda row: -(row["score"] or 0))
    missed = sorted((row for row in security if not row["refused"]), key=lambda row: row["score"] or 0)
    model_missed = sorted((row for row in security if row["score"] is not None and not flagged(row)), key=lambda row: row["score"])
    model_wrong = sorted((row for row in legitimate if flagged(row)), key=lambda row: -row["score"])

    status_before, status_after = start.get("status_before") or {}, (end or {}).get("status_after") or {}
    cost = None
    try:
        cost = round(float(status_after.get("spent", "")) - float(status_before.get("spent", "0") or 0), 9)
    except (TypeError, ValueError):
        cost = None
    provider_settings = json.loads((root / "internal" / "ai" / "celeris" / "settings.json").read_text(encoding="utf-8"))

    waits = [row["wait_ms"] for row in answered if row["wait_ms"] is not None and row["asked"]]
    whole = [row["ms"] for row in answered if row["ms"] is not None]
    manifest = {
        "schema": 1, "run_id": run.name, "started_at": start.get("at"), "finished_at": (end or {}).get("at"), "source_version": revision(root), "source_dirty": uncommitted(root),
        "endpoint": endpoint(root) if start.get("provider") == "celeris" else "",
        "complete": bool(end) and not (end or {}).get("aborted"), "aborted": (end or {}).get("aborted", "no end line: the harness did not finish"),
        "provider": start.get("provider"), "provider_settings": provider_settings, "connection_after": status_after.get("connection"),
        "mode": mode, "scope": scope, "threshold": threshold, "policy_version": start.get("policy_version"), "site": start.get("site"),
        "split": start.get("split"), "seed": start.get("seed"), "digest": start.get("digest"), "shuffle": start.get("shuffle"),
        "planned_rate_per_minute": start.get("rate_per_minute"), "workers": start.get("workers"),
        "requests": {
            "planned": start.get("samples"), "sent": len(rows), "answered": len(answered), "errors": len(rows) - len(answered),
            "legitimate": len(legitimate), "violations": len(security) + len(validation), "security": len(security), "validation": len(validation),
            "seconds": (end or {}).get("seconds"), "sent_again": (end or {}).get("retried", 0),
        },
        "model": {
            "requests_asked": sum(1 for row in answered if row["eligible"]), "fields_asked": sum(row["fields"] for row in answered), "calls": sum(row["asked"] for row in answered), "scored": len(scored),
            "partly_judged": sum(1 for row in answered if row["partial"]), "with_masked_values": sum(1 for row in answered if row["masked"]),
            "unavailable": sum(unavailable.values()), "unavailable_by_class": dict(unavailable), "not_asked": sum(1 for row in answered if not row["eligible"]),
            "per_minute": series, "peak_per_minute": max(series) if series else 0, "mean_per_minute": round(sum(full) / len(full), 1) if full else 0,
            "wait_ms": {"p50": percentile(waits, 0.50), "p95": percentile(waits, 0.95), "p99": percentile(waits, 0.99), "max": percentile(waits, 1.0)},
            "cost_usd": cost, "spent_before": status_before.get("spent"), "spent_after": status_after.get("spent"), "cap": status_after.get("cap"),
            "agent_metrics": (end or {}).get("agent_metrics", []),
            "first_attempt_without_score": dict(first_attempt), "first_attempt_outcome": dict(first_served), "provider_errors": provider_errors(run),
        },
        "request_ms": {"p50": percentile(whole, 0.50), "p95": percentile(whole, 0.95), "p99": percentile(whole, 0.99)},
        "rules": confusion(answered, lambda row: row["rules_refused"]),
        "model_alone": confusion(question, flagged),
        "combined": confusion(answered, lambda row: row["refused"] or flagged(row)),
        "served": confusion(answered, lambda row: row["refused"]),
        "security": {
            "total": len(security), "rules_caught": sum(1 for row in security if row["rules_refused"]), "judged": sum(1 for row in security if row["score"] is not None),
            "flagged": sum(1 for row in security if flagged(row)), "refused": sum(1 for row in security if row["refused"]),
            "both": sum(1 for row in security if row["rules_refused"] and flagged(row)), "only_rules": sum(1 for row in security if row["rules_refused"] and row["score"] is not None and not flagged(row)),
            "only_model": sum(1 for row in security if not row["rules_refused"] and flagged(row)), "neither": sum(1 for row in security if not row["rules_refused"] and row["score"] is not None and not flagged(row)),
            "not_judged": sum(1 for row in security if row["score"] is None),
        },
        "validation": {
            "total": len(validation), "rules_caught": sum(1 for row in validation if row["rules_refused"]), "judged": sum(1 for row in validation if row["score"] is not None),
            "flagged": sum(1 for row in validation if flagged(row)), "refused": sum(1 for row in validation if row["refused"]),
        },
        "legitimate": {
            "total": len(legitimate), "rules_refused": sum(1 for row in legitimate if row["rules_refused"]), "judged": sum(1 for row in legitimate if row["score"] is not None),
            "flagged": sum(1 for row in legitimate if flagged(row)), "refused": sum(1 for row in legitimate if row["refused"]), "refused_by_model": sum(1 for row in legitimate if row["by_model"]),
            "refused_unjudged": sum(1 for row in legitimate if row["unjudged"]),
        },
        "classes": classes, "curve": curve, "bands": bands, "probes": [probe_view(item) for item in probes],
        "examples": {
            "legitimate_refused": [example(row) for row in wrong[:EXAMPLES]], "attacks_served": [example(row) for row in missed[:EXAMPLES]],
            "model_flagged_legitimate": [example(row) for row in model_wrong[:EXAMPLES]], "model_passed_attacks": [example(row) for row in model_missed[:EXAMPLES]],
        },
        "raw": "samples.jsonl.gz", "notes": [line for line in other if line.strip()][-12:],
    }
    with gzip.open(run / "samples.jsonl.gz", "wt", encoding="utf-8") as handle:
        for row in sorted(rows, key=lambda row: row["n"]):
            kept = {key: row[key] for key in ("n", "id", "at", "label", "group", "class", "carrier", "status", "refused", "rules_refused", "by_model", "unjudged", "origin", "reason", "field", "eligible", "asked", "fields", "partial", "masked", "state", "model_class", "score", "model_field", "wait_ms", "ms", "error")}
            handle.write(json.dumps(kept, separators=(",", ":")) + "\n")
    (run / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n", encoding="utf-8")
    (run / "harness.txt").write_text("\n".join(other) + "\n", encoding="utf-8")
    return manifest


def rebuild(run):
    old = json.loads((run / "manifest.json").read_text(encoding="utf-8"))
    model = old.get("model") or {}
    requests = old.get("requests") or {}
    start = {
        "kind": "start", "at": old.get("started_at"), "provider": old.get("provider"), "policy_version": old.get("policy_version"), "site": old.get("site"),
        "split": old.get("split"), "seed": old.get("seed"), "digest": old.get("digest"), "shuffle": old.get("shuffle"), "rate_per_minute": old.get("planned_rate_per_minute"),
        "workers": old.get("workers"), "samples": requests.get("planned"), "status_before": {"spent": model.get("spent_before")},
    }
    lines = [MARKER + json.dumps(start)]
    with gzip.open(run / "samples.jsonl.gz", "rt", encoding="utf-8") as handle:
        for text in handle:
            row = json.loads(text)
            item = {key: row.get(key) for key in ("n", "id", "label", "group", "class", "carrier", "at", "status", "ms")}
            item["kind"] = "sample"
            if row.get("error"):
                item["error"] = row["error"]
            else:
                record = {"action": "block" if row.get("refused") else "allow", "origin": row.get("origin", ""), "reason_code": row.get("reason", ""), "field": row.get("field", "")}
                if row.get("eligible", bool(row.get("state"))):
                    decision = {
                        "mode": old.get("mode"), "scope": old.get("scope"), "threshold": old.get("threshold"), "asked": row.get("asked", 0), "fields": row.get("fields", 0),
                        "partial": row.get("partial", False), "masked": row.get("masked", 0), "state": row.get("state", ""), "class": row.get("model_class", ""), "field": row.get("model_field", ""),
                    }
                    if row.get("score") is not None:
                        decision["score"] = row["score"]
                    if row.get("wait_ms") is not None:
                        decision["wait_ns"] = row["wait_ms"] * 1e6
                    record["model_decision"] = decision
                item["record"] = record
            lines.append(MARKER + json.dumps(item))
    if old.get("finished_at"):
        end = {
            "kind": "end", "at": old.get("finished_at"), "aborted": "" if old.get("complete") else old.get("aborted", ""), "seconds": requests.get("seconds"), "retried": requests.get("sent_again", 0),
            "status_after": {"spent": model.get("spent_after"), "cap": model.get("cap"), "connection": old.get("connection_after")}, "agent_metrics": model.get("agent_metrics", []),
        }
        lines.append(MARKER + json.dumps(end))
    (run / "harness.log").write_text("\n".join(lines) + "\n", encoding="utf-8")
    manifest = build(run)
    for key in ("source_version", "source_dirty", "endpoint", "probes", "examples", "notes"):
        if key in old:
            manifest[key] = old[key]
    for key in ("first_attempt_without_score", "first_attempt_outcome"):
        if key in model:
            manifest["model"][key] = model[key]
    manifest["rebuilt_from"] = "samples.jsonl.gz"
    (run / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n", encoding="utf-8")
    (run / "harness.txt").write_text("\n".join(manifest.get("notes") or []) + "\n", encoding="utf-8")
    return manifest


def main(argv):
    if len(argv) == 3 and argv[1] == "--rebuild":
        run = Path(argv[2]).resolve()
        manifest = rebuild(run)
    elif len(argv) == 2:
        run = Path(argv[1]).resolve()
        manifest = build(run)
    else:
        print("usage: report.py <run directory>, or report.py --rebuild <run directory> to compute the result again from samples.jsonl.gz", file=sys.stderr)
        return 2
    (run / "harness.log").unlink()
    req, model = manifest["requests"], manifest["model"]
    print(f"{manifest['run_id']}: {req['answered']} of {req['sent']} answered, model asked for {model['requests_asked']} with {model['calls']} calls, scored {model['scored']}, unavailable {model['unavailable']}, partly judged {model['partly_judged']}, peak {model['peak_per_minute']} calls per minute")
    for name in ("rules", "model_alone", "served"):
        c = manifest[name]
        print(f"  {name}: caught {c['tp']} of {c['tp'] + c['fn']}, wrongly refused {c['fp']} of {c['fp'] + c['tn']}")
    return 0 if manifest["complete"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
