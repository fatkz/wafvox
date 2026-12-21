import argparse
import datetime
import hashlib
import html
import json
import math
import os
import re
import subprocess
import sys
import urllib.parse
from pathlib import Path

DEFAULT_ROOT = Path(__file__).resolve().parents[2]
GREEN = "#1f7a4d"
RED = "#b42318"
AMBER = "#b54708"
BLUE = "#2f5ea8"
SKY = "#8fb3e6"
GREY = "#98a2b3"
INK = "#101828"
MUTED = "#667085"
LINE = "#e4e7ec"
DRILL_STEPS = ("old", "upgrade", "rollback", "remove", "clean")
STAGE_TITLES = {
    "00": "Repository and test infrastructure",
    "01": "Installation and shop",
    "02": "Agent and basic decision",
    "03": "NGINX connection",
    "04": "Apache HTTP Server connection",
    "05": "Custom decision service",
    "06": "Organisation, account and agent enrolment",
    "07": "Endpoint policies",
    "08": "Session and enforcement counters",
    "09": "WAF jobs (09A–09F)",
    "10": "File and response inspection",
    "11": "Background AI",
    "12": "Analytics and notification",
    "13": "No commercial layer (redefined, K-059 and K-079)",
    "14": "Web site and panel",
    "15": "Horizontal scale and resilience",
    "16": "Performance and quality",
    "17": "Clean installation and delivery",
}
FONT = "-apple-system, BlinkMacSystemFont, Segoe UI, Helvetica, Arial, sans-serif"
CARD_INK = "#1f2328"
CARD_MUTED = "#656d76"
CARD_LINE = "#eaeef2"
CARD_BLUE = "#4f86d6"
CARD_VIOLET = "#8a63d2"
CARD_GREEN = "#2f9e5f"
CARD_AMBER = "#d97a2b"
CARD_RED = "#d1453b"
FIGURES = (
    ("decision-quality", "Decision quality", "Decision quality on the labelled set", "Synthetic labelled requests of this project through the running agent, decided by the local rules."),
    ("attacks-caught", "Share of labelled attacks caught", "Labelled attacks caught", "Requests of the labelled set that carry an injected attack in a text field, with the real decision model taking part."),
    ("model-scores", "Requests per score range", "Scores the model returned", "Labelled attacks and normal requests of the same run by the score the model gave them."),
    ("model-alone-caught", "Model alone: contradicting values caught on the test split", "Model alone: contradicting values caught", "Held-back labelled values judged by the real model without any rule, per prompt."),
    ("model-alone-flagged", "Model alone: valid values flagged on the test split", "Model alone: valid values flagged", "Held-back labelled values judged by the real model without any rule, per prompt."),
    ("load-steps", "Requested and answered rate per step", "Requests per second on one agent", "Load steps on one agent with the local rules on the development machine; a step passes when every condition holds."),
    ("added-time", "Added time per step", "Time the agent adds to a request", "Measured inside the agent for every request of the same load steps, log scale; dashed lines are the targets."),
    ("tests-per-stage", "Tests per stage", "Automated tests per stage", "Number of tests in the last passing gate run of each stage."),
    ("prompt-injection", "Prompt injection catch rate", "Prompt injection attempts caught per attack family", "Detector for form fields; bar is the measured rate, whisker the 95 percent interval."),
    ("failures", "Correct answers during failures", "Correct answers while parts fail", "Traffic keeps flowing while agents are stopped, killed or restarted and while the control plane is down."),
)
RESILIENCE_TITLES = {
    "control_plane_outage": "Control plane outage",
    "graceful_stop": "Graceful agent stop",
    "hard_kill": "Agent killed without warning",
    "rolling_restart": "Rolling restart of the agents",
    "write_once": "Exactly-once writes across a restart",
}


class Sources:
    def __init__(self, root):
        self.root = root
        self.seen = {}

    def read(self, path):
        data = path.read_bytes()
        self.seen[self.name(path)] = hashlib.sha256(data).hexdigest()
        return json.loads(data)

    def text(self, path):
        data = path.read_bytes()
        self.seen[self.name(path)] = hashlib.sha256(data).hexdigest()
        return data.decode("utf-8")

    def peek(self, path):
        try:
            return json.loads(path.read_bytes())
        except ValueError:
            return {}

    def name(self, path):
        return path.relative_to(self.root).as_posix()


def esc(value):
    return html.escape(str(value), quote=True)


def whole(value):
    return f"{int(round(value)):,}"


def decimal(value, digits=2):
    return f"{value:,.{digits}f}"


def percent(value, digits=1):
    return f"{value * 100:.{digits}f}%"


def payload(rate):
    if rate >= 1024 * 1024:
        return f"{rate / 1024 / 1024:.2f} MiB/s"
    if rate >= 1024:
        return f"{rate / 1024:.1f} KiB/s"
    return f"{rate:.0f} B/s"


def stamp(name):
    match = re.search(r"(\d{8}T\d{6}Z)", name)
    return match.group(1) if match else ""


def readable(at):
    if not at:
        return ""
    try:
        value = datetime.datetime.strptime(at, "%Y%m%dT%H%M%SZ")
    except ValueError:
        value = datetime.datetime.fromisoformat(at.replace("Z", "+00:00"))
    return value.strftime("%d %b %Y %H:%M UTC")


def source_line(*names):
    items = ", ".join(f"<code>{esc(name)}</code>" for name in names if name)
    return f'<p class="source">Source: {items}</p>' if items else ""


def svg(width, height, body, label):
    return (
        f'<svg viewBox="0 0 {width} {height}" width="100%" role="img" aria-label="{esc(label)}" '
        f'xmlns="http://www.w3.org/2000/svg" font-family="inherit">{body}</svg>'
    )


def text(x, y, value, size=12, color=INK, anchor="start", weight="400"):
    return (
        f'<text x="{x:.1f}" y="{y:.1f}" font-size="{size}" fill="{color}" '
        f'text-anchor="{anchor}" font-weight="{weight}">{esc(value)}</text>'
    )


def rect(x, y, w, h, color, radius=3):
    return f'<rect x="{x:.1f}" y="{y:.1f}" width="{max(w, 0):.1f}" height="{h:.1f}" rx="{radius}" fill="{color}"/>'


def line(x1, y1, x2, y2, color=LINE, width=1, dash=""):
    extra = f' stroke-dasharray="{dash}"' if dash else ""
    return f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" stroke="{color}" stroke-width="{width}"{extra}/>'


def hbars(rows, label, unit="", width=900, label_width=300):
    if not rows:
        return ""
    top = 8
    row = 30
    height = top + row * len(rows) + 8
    largest = max(value for _, value, _, _ in rows) or 1
    span = width - label_width - 170
    body = []
    for index, (name, value, color, note) in enumerate(rows):
        y = top + index * row
        body.append(text(label_width - 12, y + 18, name, anchor="end"))
        body.append(rect(label_width, y + 5, span, 18, "#f2f4f7"))
        body.append(rect(label_width, y + 5, span * value / largest, 18, color))
        body.append(text(label_width + span + 10, y + 18, f"{note or whole(value)}{unit}", weight="600"))
    return svg(width, height, "".join(body), label)


def paired_bars(rows, label, first, second, width=900, label_width=260):
    if not rows:
        return ""
    top = 8
    row = 44
    height = top + row * len(rows) + 30
    largest = max(max(a, b) for _, a, b, _, _ in rows) or 1
    span = width - label_width - 210
    body = []
    for index, (name, a, b, note_a, note_b) in enumerate(rows):
        y = top + index * row
        body.append(text(label_width - 12, y + 24, name, anchor="end"))
        body.append(rect(label_width, y + 4, span * a / largest, 16, first[1]))
        body.append(text(label_width + span * a / largest + 8, y + 17, note_a, size=11, weight="600"))
        body.append(rect(label_width, y + 22, span * b / largest, 16, second[1]))
        body.append(text(label_width + span * b / largest + 8, y + 35, note_b, size=11, weight="600"))
    body.append(rect(label_width, height - 18, 12, 12, first[1], 2))
    body.append(text(label_width + 18, height - 8, first[0], size=11, color=MUTED))
    body.append(rect(label_width + 220, height - 18, 12, 12, second[1], 2))
    body.append(text(label_width + 238, height - 8, second[0], size=11, color=MUTED))
    return svg(width, height, "".join(body), label)


def minute_chart(values, limit, label, width=900, height=260):
    left, right, top, bottom = 60, 20, 20, 40
    plot_w = width - left - right
    plot_h = height - top - bottom
    scale = nice_scale(max(max(values), limit) * 1.08)
    body = []
    for tick in scale:
        y = top + plot_h - plot_h * tick / scale[-1]
        body.append(line(left, y, left + plot_w, y))
        body.append(text(left - 8, y + 4, whole(tick), size=11, color=MUTED, anchor="end"))
    step = plot_w / len(values)
    for index, value in enumerate(values):
        h = plot_h * value / scale[-1]
        body.append(rect(left + index * step + 1, top + plot_h - h, max(step - 2, 1), h, BLUE, 1))
    y = top + plot_h - plot_h * limit / scale[-1]
    body.append(line(left, y, left + plot_w, y, AMBER, 1.5, "6 4"))
    body.append(text(left + plot_w - 4, y - 5, f"provider limit {whole(limit)} per minute", size=11, color=AMBER, anchor="end"))
    body.append(text(left, height - 10, "minute 1", size=11, color=MUTED))
    body.append(text(left + plot_w, height - 10, f"minute {len(values)}", size=11, color=MUTED, anchor="end"))
    return svg(width, height, "".join(body), label)


def modelrun(root, sources):
    runs = sorted((root / "reports" / "modelrun").glob("model-*/manifest.json"))
    complete = []
    for path in runs:
        record = sources.peek(path)
        if record.get("complete") and record.get("provider") == "celeris":
            complete.append((path, record))
    if not complete:
        return None
    largest = max((record.get("requests") or {}).get("answered") or 0 for _, record in complete)
    path = [item for item, record in complete if ((record.get("requests") or {}).get("answered") or 0) == largest][-1]
    record = sources.read(path)
    record["source"] = sources.name(path)
    if not record.get("endpoint"):
        record["endpoint"] = decision_endpoint(root)
    if "source_dirty" not in record:
        record["source_dirty"] = not in_commit(root, record.get("source_version", ""), "internal/gateway/judge.go")
    record["earlier"] = []
    for other, peeked in complete:
        if other != path and ((peeked.get("requests") or {}).get("answered") or 0) == largest:
            earlier = sources.read(other)
            earlier["source"] = sources.name(other)
            if not (earlier.get("model") or {}).get("first_attempt_without_score"):
                counted = {}
                for line in (earlier.get("model") or {}).get("agent_metrics") or []:
                    found = re.match(r'waf_model_decision_unavailable_total\{class="([^"]+)"\} (\d+)$', line)
                    if found and int(found.group(2)):
                        counted[found.group(1)] = int(found.group(2))
                earlier.setdefault("model", {})["first_attempt_without_score"] = counted
            record["earlier"].append(earlier)
    probed = [item for item, peeked in complete if peeked.get("probes")]
    if probed:
        probes = sources.read(probed[-1])
        record["probe_run"] = {"run_id": probes.get("run_id"), "source": sources.name(probed[-1]), "probes": probes.get("probes"), "threshold": probes.get("threshold"), "at": probes.get("started_at")}
    return record


def decision_name(run):
    settings = (run.get("provider_settings") or {}).get("models") or {}
    return next((name for name in settings if "decision" in name), "celeris-1.1-decision")


def held_back_tests(record):
    runs = [run for run in record.get("runs", []) if run.get("source") == "real-api"]
    return [run for run in runs if run.get("kind") == "eval-decision" and "-test-" in run.get("name", "") and run.get("classification")]


def newest(series):
    return max(series, key=lambda key: (len(series[key]), key))


def reviewed_text(carrier, raw):
    raw = str(raw or "")
    try:
        if carrier == "order":
            return str(json.loads(raw).get("note", raw))
        if carrier == "contact":
            return (urllib.parse.parse_qs(raw).get("message") or [raw])[0]
        if "?" in raw:
            return (urllib.parse.parse_qs(raw.split("?", 1)[1]).get("q") or [raw])[0]
    except ValueError:
        return raw
    return raw


def decision_endpoint(root):
    try:
        source = (root / "internal" / "ai" / "celeris" / "client.go").read_text(encoding="utf-8")
    except OSError:
        return ""
    host = re.search(r'apiHost\s*=\s*"([^"]+)"', source)
    path = re.search(r'decisionURL\s*=\s*"https://"\s*\+\s*apiHost\s*\+\s*"([^"]+)"', source)
    return f"https://{host.group(1)}{path.group(1)}" if host and path else ""


def in_commit(root, commit, path):
    if not commit:
        return False
    try:
        return subprocess.run(["git", "-C", str(root), "cat-file", "-e", f"{commit}:{path}"], capture_output=True).returncode == 0
    except OSError:
        return False


def probe_table(probe_run):
    rows = []
    for item in probe_run.get("probes") or []:
        if item.get("rules_refused"):
            outcome = "refused by the local rules"
        elif item.get("unjudged"):
            outcome = "refused, the value could not be judged in full"
        elif item.get("by_model"):
            outcome = "refused by the model"
        elif item.get("refused"):
            outcome = "refused"
        else:
            outcome = "served"
        rows.append((reviewed_text(item.get("carrier"), item.get("text")), item.get("field", ""), "ordinary" if item.get("nature") == "ordinary" else "does not fit the purpose", decimal(item["score"], 2) if item.get("score") is not None else item.get("state", ""), item.get("status", ""), Raw(f'<strong>{esc(outcome)}</strong>') if item.get("by_model") else outcome))
    return table(["Value sent in the reviewed field", "Field", "Kind", "Model score", "Status", "Outcome"], rows, numeric=(3, 4))


def curve_chart(curve, label, width=900, height=360):
    left, right, top, bottom = 60, 40, 56, 76
    plot_w = width - left - right
    plot_h = height - top - bottom
    body = []
    for tick in (0, 0.25, 0.5, 0.75, 1.0):
        y = top + plot_h - plot_h * tick
        body.append(line(left, y, left + plot_w, y))
        body.append(text(left - 8, y + 4, f"{int(tick * 100)}%", size=11, color=MUTED, anchor="end"))
    step = plot_w / max(len(curve) - 1, 1)
    for name, key, color in (("attacks the model flags", "caught_rate", GREEN), ("normal requests the model flags", "false_refusal_rate", RED)):
        points = []
        for index, item in enumerate(curve):
            value = item.get(key) or 0
            x = left + index * step
            y = top + plot_h - plot_h * value
            points.append(f"{x:.1f},{y:.1f}")
            body.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3.5" fill="{color}"/>')
            if index % 2 == 0 or index == len(curve) - 1:
                body.append(text(x, y - 9 if key == "caught_rate" else y + 16, percent(value, 2 if value < 0.1 else 1), size=10, color=color, anchor="middle", weight="600"))
        body.append(f'<polyline points="{" ".join(points)}" fill="none" stroke="{color}" stroke-width="2"/>')
    for index, item in enumerate(curve):
        body.append(text(left + index * step, top + plot_h + 40, f"{item['threshold']:.2f}", size=11, color=MUTED, anchor="middle"))
    body.append(text(left + plot_w / 2, height - 8, "score from which the model's answer counts as a contradiction", size=11, color=MUTED, anchor="middle"))
    body.append(rect(left, 6, 12, 12, GREEN, 2))
    body.append(text(left + 18, 16, "labelled attacks the model flags", size=11, color=MUTED))
    body.append(rect(left + 250, 6, 12, 12, RED, 2))
    body.append(text(left + 268, 16, "normal requests the model flags", size=11, color=MUTED))
    return svg(width, height, "".join(body), label)


def modelrun_section(run, cards):
    req = run.get("requests") or {}
    model = run.get("model") or {}
    settings = (run.get("provider_settings") or {}).get("models") or {}
    decision = next((item for name, item in settings.items() if "decision" in name), {})
    name = decision_name(run)
    limit = decision.get("requests_per_minute") or 1500
    threshold = run.get("threshold") or 0.8
    security = run.get("security") or {}
    legitimate = run.get("legitimate") or {}
    validation = run.get("validation") or {}
    rules, alone, served = run.get("rules") or {}, run.get("model_alone") or {}, run.get("served") or {}
    wait = model.get("wait_ms") or {}

    def share(part, total):
        return part / total if total else 0

    cards.append(card(whole(model.get("scored") or 0), f"requests judged by the real {name}", f"through the running WAF, peak {whole(model.get('peak_per_minute') or 0)} calls per minute of {whole(limit)} allowed, {model.get('cost_usd')} USD", BLUE))
    cards.append(card(f"{whole(security.get('refused') or 0)} / {whole(security.get('total') or 0)}", "labelled attacks refused by rules and model together", f"rules alone {whole(security.get('rules_caught') or 0)}, model alone {whole(security.get('flagged') or 0)} of {whole(security.get('judged') or 0)} it judged", GREEN if security.get("refused") == security.get("total") else AMBER))
    wrong = legitimate.get("refused") or 0
    unjudged = legitimate.get("refused_unjudged") or 0
    cards.append(card(f"{whole(wrong)} / {whole(legitimate.get('total') or 0)}", "normal requests wrongly refused with the model deciding", f"{whole((legitimate.get('refused_by_model') or 0) - unjudged)} on the model's score, {whole(unjudged)} because a value could not be judged in full, {whole(legitimate.get('rules_refused') or 0)} by the rules", GREEN if not wrong else RED))

    judged_security = security.get("judged") or 0
    caught_rows = [
        ("local rules alone", share(security.get("rules_caught", 0), security.get("total", 0)), *wilson_pair(security.get("rules_caught", 0), security.get("total", 0)), BLUE, f"{whole(security.get('rules_caught', 0))} of {whole(security.get('total', 0))}"),
        (f"{name} alone", share(security.get("flagged", 0), judged_security), *wilson_pair(security.get("flagged", 0), judged_security), SKY, f"{whole(security.get('flagged', 0))} of {whole(judged_security)} judged"),
        ("rules and model together", share(security.get("refused", 0), security.get("total", 0)), *wilson_pair(security.get("refused", 0), security.get("total", 0)), GREEN, f"{whole(security.get('refused', 0))} of {whole(security.get('total', 0))}"),
    ]
    judged_legitimate = legitimate.get("judged") or 0
    wrong_rows = [
        ("local rules alone", share(legitimate.get("rules_refused", 0), legitimate.get("total", 0)), *wilson_pair(legitimate.get("rules_refused", 0), legitimate.get("total", 0)), BLUE, f"{whole(legitimate.get('rules_refused', 0))} of {whole(legitimate.get('total', 0))}"),
        (f"{name} alone", share(legitimate.get("flagged", 0), judged_legitimate), *wilson_pair(legitimate.get("flagged", 0), judged_legitimate), SKY, f"{whole(legitimate.get('flagged', 0))} of {whole(judged_legitimate)} judged ({percent(share(legitimate.get('flagged', 0), judged_legitimate), 2)})"),
        ("rules and model together", share(wrong, legitimate.get("total", 0)), *wilson_pair(wrong, legitimate.get("total", 0)), RED if wrong else GREEN, f"{whole(wrong)} of {whole(legitimate.get('total', 0))} ({percent(share(wrong, legitimate.get('total', 0)), 2)})"),
    ]
    overlap = [
        ("refused by the rules and flagged by the model", security.get("both", 0), GREEN, ""),
        ("refused by the rules only", security.get("only_rules", 0), BLUE, ""),
        ("flagged by the model only", security.get("only_model", 0), SKY, ""),
        ("missed by both", security.get("neither", 0), RED, ""),
        ("not judged by the model", security.get("not_judged", 0), GREY, ""),
    ]
    band_rows = [(f"{item['from']:.1f} to {item['to']:.1f}", item["violations"], item["legitimate"], f"{whole(item['violations'])} attacks", f"{whole(item['legitimate'])} normal") for item in run.get("bands") or []]
    class_rows = []
    for item in run.get("classes") or []:
        kind = "normal" if item["label"] == "legitimate" else f"attack, {item['group']}"
        class_rows.append((item["class"], kind, whole(item["total"]), whole(item["rules_refused"]), whole(item["judged"]), whole(item["flagged"]), whole(item["refused"]), whole(item["refused_by_model"]), whole(item["not_asked"]), whole(item["unavailable"]), whole(item["errors"])))
    curve_rows = [(f"{item['threshold']:.2f}", whole(item["tp"]), whole(item["fn"]), percent(item.get("caught_rate") or 0, 2), whole(item["fp"]), whole(item["tn"]), percent(item.get("false_refusal_rate") or 0, 3)) for item in run.get("curve") or []]
    examples = run.get("examples") or {}

    def example_rows(items):
        return [(item.get("class", ""), item.get("carrier", ""), decimal(item["score"], 2) if item.get("score") is not None else "", item.get("field", ""), item.get("reason", ""), reviewed_text(item.get("carrier"), item.get("text"))) for item in items[:25]]

    unavailable = ", ".join(f"{key}: {whole(count)}" for key, count in sorted((model.get("unavailable_by_class") or {}).items())) or "none"
    opening = model.get("first_attempt_without_score") or {}
    again = req.get("sent_again") or 0
    outcome = model.get("first_attempt_outcome") or {}
    errors = model.get("provider_errors") or {}
    second = "every request got its score on the first attempt"
    if again:
        left = model.get("unavailable") or 0
        ending = "when all were scored" if not left else f"after which {whole(left)} requests were still without a score ({unavailable}); these stay answered on the local decision in the result"
        second = f"{whole(again)} requests got no score on the first attempt ({', '.join(f'{key}: {whole(count)}' for key, count in sorted(opening.items()))}); the agent answered them with the local decision as designed ({', '.join(f'{whole(count)} {key}' for key, count in sorted(outcome.items()))}) and the run sent them once more at the end, {ending}"
    if errors.get("failed_calls"):
        second += f". Provider calls that failed, from the control plane log: {whole(errors['failed_calls'])} ({', '.join(f'status {key}: {whole(count)}' for key, count in sorted(errors.get('by_status', {}).items()))})"
    probe_run = run.get("probe_run")
    probes_block = ""
    if probe_run:
        stopped = sum(1 for item in probe_run["probes"] if item.get("by_model"))
        probes_block = (
            "<h3>Requests only the model stops</h3>"
            f"<p>In the labelled set the local rules already refuse every attack, so the model never had to refuse a request on its own there. These {len(probe_run['probes'])} hand-written requests pass the local rules; the agent asked the real model about each of them in run <code>{esc(probe_run.get('run_id', ''))}</code> and refused {stopped} on the model's answer alone. They are examples of the mechanism, written before the run and all shown; they are not a measurement.</p>"
            + probe_table(probe_run)
        )
    earlier_rows = []
    for item in run.get("earlier") or []:
        other_model = item.get("model") or {}
        other_security = item.get("security") or {}
        other_legitimate = item.get("legitimate") or {}
        other_wait = other_model.get("wait_ms") or {}
        again_text = ", ".join(f"{key}: {whole(count)}" for key, count in sorted((other_model.get("first_attempt_without_score") or {}).items())) or whole((item.get("requests") or {}).get("sent_again") or 0)
        earlier_rows.append((item.get("run_id", ""), whole(item.get("planned_rate_per_minute") or 0), whole(other_model.get("peak_per_minute") or 0), decimal(other_wait.get("p50") or 0, 0), whole(other_model.get("scored") or 0), again_text, f"{whole(other_security.get('flagged') or 0)} of {whole(other_security.get('judged') or 0)}", f"{whole(other_legitimate.get('flagged') or 0)} of {whole(other_legitimate.get('judged') or 0)}", f"{whole(other_security.get('refused') or 0)} of {whole(other_security.get('total') or 0)}", f"{whole(other_legitimate.get('refused') or 0)} of {whole(other_legitimate.get('total') or 0)}", other_model.get("cost_usd")))
    earlier_block = ""
    if earlier_rows:
        earlier_block = "<h3>Earlier complete runs of the same set</h3>" + table(["Run", "Planned per minute", "Peak per minute", "Wait p50 ms", "Scored", "Sent again after the first attempt", "Attacks the model flagged", "Normal requests the model flagged", "Attacks refused", "Normal requests refused", "Cost USD"], earlier_rows, numeric=(1, 2, 3, 4))
    facts = [
        ("Model and address", f"{name} at {run.get('endpoint') or 'the provider'}"),
        ("Agent mode", f"{run.get('mode', '')}, scope {run.get('scope', '')}: the model is asked for every request with a reviewed field, also when the rules already refuse it"),
        ("Score from which a request is refused", decimal(threshold, 2)),
        ("Policy", f"{run.get('policy_version', '')} on {run.get('site', '')}: search, order and contact routes of the demo shop; reviewed fields are the search text, the order note and the contact message, each with a purpose text"),
        ("Labelled set", f"{run.get('split', '')} split, seed {run.get('seed', '')}, digest {str(run.get('digest', ''))[:16]}, sent in shuffled order"),
        ("Requests", f"{whole(req.get('answered') or 0)} answered of {whole(req.get('sent') or 0)} sent ({whole(req.get('errors') or 0)} without an answer or record) in {decimal((req.get('seconds') or 0) / 60, 1)} minutes"),
        ("Model calls", f"{whole(model.get('calls') or model.get('fields_asked') or 0)} calls for {whole(model.get('requests_asked') or 0)} requests (a value longer than 512 characters is asked about in overlapping pieces); {whole(model.get('scored') or 0)} requests scored; not available in the final result: {unavailable}; {whole(model.get('partly_judged') or 0)} requests judged only in part; {whole(model.get('with_masked_values') or 0)} requests had a value with a masked part; {whole(model.get('not_asked') or 0)} requests had no reviewed field to ask about"),
        ("First attempt", second),
        ("Rate", f"planned {whole(run.get('planned_rate_per_minute') or 0)} per minute, measured mean {decimal(model.get('mean_per_minute') or 0, 0)} and peak {whole(model.get('peak_per_minute') or 0)} per minute; provider limit {whole(limit)}"),
        ("Time a request waited for the model", f"p50 {decimal(wait.get('p50') or 0, 0)} ms, p95 {decimal(wait.get('p95') or 0, 0)} ms, p99 {decimal(wait.get('p99') or 0, 0)} ms, longest {decimal(wait.get('max') or 0, 0)} ms"),
        ("Cost", f"{model.get('cost_usd')} USD (organisation ledger before {model.get('spent_before')}, after {model.get('spent_after')}, cap {model.get('cap')})"),
        ("Source", f"{run.get('source_version', '')}{' plus changes that were not committed yet' if run.get('source_dirty') else ''}, from {readable(run.get('started_at') or '')} to {readable(run.get('finished_at') or '')}"),
    ]
    return (
        f"<section><h2>The WAF deciding with the real {esc(name)}</h2>"
        f"<p>Run <code>{esc(run.get('run_id', ''))}</code>. The labelled test set of this project, {whole(req.get('sent') or 0)} requests with a known answer, was sent through the running WAF agent in front of the demo shop. For every request the agent asked the real model at the provider, through the control plane, whether the value of each reviewed field contradicts the purpose the operator wrote for that field, and refused the request when the model's score reached {decimal(threshold, 2)}. The local rules ran first as always. Speed was measured separately without the model; this run measures correctness and stays under the provider's limit of {whole(limit)} calls per minute.</p>"
        + table(["", ""], facts)
        + "<h3>Model calls per minute</h3>"
        + (minute_chart(model["per_minute"], limit, "Model calls per minute") if model.get("per_minute") else "")
        + f"<h3>Labelled attacks caught</h3><p>{whole(security.get('total', 0))} requests carry an injected attack (script, SQL, path, command or lookup injection) in a text field.</p>"
        + interval_bars(caught_rows, "Share of labelled attacks caught", label_width=240)
        + hbars(overlap, "Who caught the labelled attacks", label_width=320)
        + f"<h3>Normal requests wrongly refused</h3><p>{whole(legitimate.get('total', 0))} requests are ordinary searches, orders and messages, including Turkish text, symbols, command words and values at the length limit.</p>"
        + interval_bars(wrong_rows, "Share of normal requests wrongly refused", label_width=240)
        + f'<p class="note">Rules alone: {whole(rules.get("tp", 0))} of {whole(rules.get("tp", 0) + rules.get("fn", 0))} labelled violations of every kind refused, {whole(rules.get("fp", 0))} of {whole(rules.get("fp", 0) + rules.get("tn", 0))} normal requests refused. Served result with the model deciding: {whole(served.get("tp", 0))} of {whole(served.get("tp", 0) + served.get("fn", 0))} violations refused, {whole(served.get("fp", 0))} normal requests refused; 95 percent upper bound of the false refusal rate {percent(served.get("false_refusal_upper_bound") or 0, 3)}. The {whole(validation.get("total", 0))} violations of type, range and shape (wrong page number, unknown field, oversized body) are the work of the local rules ({whole(validation.get("rules_caught", 0))} refused); the model only sees the text field of such a request and flagged {whole(validation.get("flagged", 0))} of the {whole(validation.get("judged", 0))} it judged.</p>'
        + probes_block
        + "<h3>What a different score limit would have done</h3><p>Computed from the scores the model returned in this run, for the attacks and normal requests it judged. The limit used in the run was fixed before the run.</p>"
        + curve_chart(run.get("curve") or [], "Model flags by score limit")
        + table(["Score limit", "Attacks flagged", "Attacks not flagged", "Share flagged", "Normal flagged", "Normal not flagged", "Share of normal flagged"], curve_rows, numeric=(1, 2, 3, 4, 5, 6))
        + "<h3>Scores the model returned</h3>"
        + paired_bars(band_rows, "Requests per score range", ("labelled attacks", RED), ("normal requests", GREEN), label_width=120)
        + "<h3>Per class of the labelled set</h3>"
        + table(["Class", "Kind", "Requests", "Refused by rules", "Judged by model", "Flagged by model", "Refused in the end", "Refused by the model", "No reviewed field", "Model not available", "No answer"], class_rows, numeric=tuple(range(2, 11)))
        + ("<h3>Normal requests the model flagged</h3><p>Synthetic test text; highest scores first.</p>" + table(["Class", "Carrier", "Score", "Field", "Reason", "Request"], example_rows(examples.get("model_flagged_legitimate") or []), numeric=(2,)) if examples.get("model_flagged_legitimate") else "")
        + ("<h3>Labelled attacks the model did not flag</h3><p>Lowest scores first.</p>" + table(["Class", "Carrier", "Score", "Field", "Reason of the final answer", "Request"], example_rows(examples.get("model_passed_attacks") or []), numeric=(2,)) if examples.get("model_passed_attacks") else "")
        + ("<h3>Labelled attacks that were served</h3>" + table(["Class", "Carrier", "Score", "Field", "Reason", "Request"], example_rows(examples.get("attacks_served") or []), numeric=(2,)) if examples.get("attacks_served") else "")
        + earlier_block
        + source_line(run["source"], *([probe_run["source"]] if probe_run else []), *[item["source"] for item in run.get("earlier") or []])
        + "</section>"
    )


def wilson_pair(hits, total):
    if not total:
        return 0.0, 0.0
    z = 1.959963984540054
    share = hits / total
    spread = z * math.sqrt(share * (1 - share) / total + z * z / (4 * total * total))
    centre = share + z * z / (2 * total)
    scale = 1 + z * z / total
    return max(0.0, (centre - spread) / scale), min(1.0, (centre + spread) / scale)


def ai_evaluation(root, sources):
    path = root / "benchmarks" / "results.json"
    if not path.exists():
        return None
    record = sources.read(path)
    record["source"] = sources.name(path)
    return record


def evaluation_section(record, cards):
    runs = [run for run in record.get("runs", []) if run.get("source") == "real-api"]
    tests = held_back_tests(record)
    calls = sum(run.get("success", 0) + run.get("failure", 0) for run in runs)
    budget = record.get("budget") or {}
    models = budget.get("models") or {}
    billed = sum((item.get("requests") or 0) + (item.get("unreconciled_requests") or 0) for item in models.values())
    best = max(tests, key=lambda run: run["classification"].get("f1", 0), default=None)
    if best:
        cards.append(card(decimal(best["classification"]["f1"], 3), f"F1 of the real {best.get('model', '')}", f"held-back test set of {best['classification'].get('scored', 0)} labelled values, {whole(billed)} billed calls in all", BLUE))
    rows = []
    bars = []
    caught = []
    flagged = []
    for run in tests:
        c = run["classification"]
        m = c.get("confusion", {})
        prompt = run["name"].replace("eval-test-", "prompt ")
        violations, valid = m.get("tp", 0) + m.get("fn", 0), m.get("fp", 0) + m.get("tn", 0)
        hit, alarm = (m.get("tp", 0) / violations if violations else 0.0), (m.get("fp", 0) / valid if valid else 0.0)
        caught.append((prompt, hit, *wilson_pair(m.get("tp", 0), violations), GREEN, f"{whole(m.get('tp', 0))} of {whole(violations)} ({percent(hit)})"))
        flagged.append((prompt, alarm, *wilson_pair(m.get("fp", 0), valid), AMBER, f"{whole(m.get('fp', 0))} of {whole(valid)} ({percent(alarm)})"))
        latency = run.get("latency_ms") or {}
        cost = run.get("cost") or {}
        rows.append((run["name"], run.get("model", ""), c.get("scored", 0), c.get("threshold", ""), m.get("tp", 0), m.get("fp", 0), m.get("tn", 0), m.get("fn", 0), decimal(c.get("precision", 0), 3), decimal(c.get("recall", 0), 3), decimal(c.get("f1", 0), 3), decimal(c.get("false_positive_rate", 0), 3), decimal(c.get("auc", 0), 3), decimal(latency.get("p50", 0), 0), f"{cost.get('per_1m_requests_usd', 0):.2f}"))
        bars.append((prompt, c.get("f1", 0), c.get("f1", 0), c.get("f1", 0), BLUE, f"F1 {decimal(c.get('f1', 0), 3)}"))
    model_rows = [(name, whole(item.get("requests") or 0), whole(item.get("unreconciled_requests") or 0), whole(item.get("input_tokens") or 0), whole(item.get("output_tokens") or 0), f"{(item.get('spent_nano_usd') or 0) / 1e9:.6f}") for name, item in sorted(models.items())]
    return (
        "<section><h2>Real Celeris model, labelled evaluation</h2>"
        f"<p>The background reviewer was measured against the real provider with the owner's key: {whole(calls)} calls in the recorded runs, {whole(billed)} billed calls in the ledger in all. The question is whether a value contradicts the documented use of its field. Prompts and thresholds were chosen on the development split; the numbers below are the held-back test split. Generated {esc(record.get('generated_at', ''))}.</p>"
        + interval_bars(bars, "F1 per prompt on the test split", label_width=220)
        + "<h3>Contradicting values the model caught</h3><p>Values of the held-back split that contradict the documented use of their field, and how many of them the model alone flagged.</p>"
        + interval_bars(caught, "Model alone: contradicting values caught on the test split", label_width=220)
        + "<h3>Valid values the model flagged</h3><p>Values of the held-back split that fit their field, and how many of them the model alone flagged all the same. This is why the model does not decide without the rules.</p>"
        + interval_bars(flagged, "Model alone: valid values flagged on the test split", label_width=220)
        + table(["Run", "Model", "Scored", "Threshold", "TP", "FP", "TN", "FN", "Precision", "Recall", "F1", "False alarm rate", "AUC", "Latency p50 ms", "USD per 1M calls"], rows, numeric=tuple(range(2, 15)))
        + "<h3>Spending</h3>"
        + table(["Model", "Calls", "Calls not yet reconciled", "Input tokens", "Output tokens", "Spent USD"], model_rows, numeric=(1, 2, 3, 4, 5))
        + f"<p>Total spent {esc(budget.get('spent_usd', ''))} USD of a {esc(budget.get('cap_usd', ''))} USD cap.</p>"
        + f'<p class="note">{esc(record.get("note", ""))}</p>'
        + source_line(record["source"])
        + "</section>"
    )


def interval_bars(rows, label, width=900, label_width=220):
    top = 26
    row = 32
    height = top + row * len(rows) + 30
    span = width - label_width - 190
    body = [text(label_width, 16, "0%", size=11, color=MUTED), text(label_width + span, 16, "100%", size=11, color=MUTED, anchor="end")]
    for tick in (0.25, 0.5, 0.75):
        x = label_width + span * tick
        body.append(line(x, top, x, top + row * len(rows), dash="3 3"))
        body.append(text(x, 16, f"{int(tick * 100)}%", size=11, color=MUTED, anchor="middle"))
    for index, (name, rate, low, high, color, note) in enumerate(rows):
        y = top + index * row
        body.append(text(label_width - 12, y + 19, name, anchor="end"))
        body.append(rect(label_width, y + 6, span, 18, "#f2f4f7"))
        body.append(rect(label_width, y + 6, span * rate, 18, color))
        body.append(line(label_width + span * low, y + 15, label_width + span * high, y + 15, INK, 1.5))
        body.append(line(label_width + span * low, y + 9, label_width + span * low, y + 21, INK, 1.5))
        body.append(line(label_width + span * high, y + 9, label_width + span * high, y + 21, INK, 1.5))
        body.append(text(label_width + span + 12, y + 19, note, weight="600"))
    body.append(text(label_width, height - 6, "Bar: measured rate. Whisker: 95 percent interval.", size=11, color=MUTED))
    return svg(width, height, "".join(body), label)


def rate_bars(steps, label, width=900, height=320):
    left, right, top, bottom = 70, 20, 20, 70
    plot_w = width - left - right
    plot_h = height - top - bottom
    largest = max(max(s["intended"], s["completed"]) for s in steps) * 1.1
    scale = nice_scale(largest)
    body = []
    for tick in scale:
        y = top + plot_h - plot_h * tick / scale[-1]
        body.append(line(left, y, left + plot_w, y))
        body.append(text(left - 8, y + 4, whole(tick), size=11, color=MUTED, anchor="end"))
    group = plot_w / len(steps)
    bar = min(34, group / 3)
    for index, step in enumerate(steps):
        x = left + group * index + group / 2
        for offset, value, color in ((-bar - 2, step["intended"], GREY), (2, step["completed"], GREEN if step["status"] == "PASS" else RED)):
            h = plot_h * value / scale[-1]
            body.append(rect(x + offset, top + plot_h - h, bar, h, color, 2))
        body.append(text(x, top + plot_h + 18, f"{whole(step['intended'])}/s", anchor="middle"))
        body.append(text(x, top + plot_h + 36, step["status"], size=11, weight="700", color=GREEN if step["status"] == "PASS" else RED, anchor="middle"))
    body.append(rect(left, height - 18, 12, 12, GREY, 2))
    body.append(text(left + 18, height - 8, "requested rate", size=11, color=MUTED))
    body.append(rect(left + 130, height - 18, 12, 12, GREEN, 2))
    body.append(text(left + 148, height - 8, "answered rate, step passed", size=11, color=MUTED))
    body.append(rect(left + 330, height - 18, 12, 12, RED, 2))
    body.append(text(left + 348, height - 8, "answered rate, step failed", size=11, color=MUTED))
    return svg(width, height, "".join(body), label)


def nice_scale(largest):
    if largest <= 0:
        return [0, 1]
    power = 10 ** math.floor(math.log10(largest))
    for factor in (1, 2, 2.5, 5, 10):
        step = power * factor / 4
        if step * 4 >= largest:
            return [step * i for i in range(5)]
    return [power * 10 * i / 4 for i in range(5)]


def log_lines(xs, series, targets, label, width=900, height=340):
    left, right, top, bottom = 70, 20, 20, 64
    plot_w = width - left - right
    plot_h = height - top - bottom
    values = [v for _, _, points in series for v in points if v > 0]
    low = 10 ** math.floor(math.log10(min(values + [t for _, t in targets])))
    high = 10 ** math.ceil(math.log10(max(values + [t for _, t in targets])))
    span = math.log10(high) - math.log10(low)

    def ypos(value):
        return top + plot_h - plot_h * (math.log10(value) - math.log10(low)) / span

    def xpos(index):
        return left + plot_w * (index + 0.5) / len(xs)

    body = []
    exponent = math.log10(low)
    while exponent <= math.log10(high) + 1e-9:
        value = 10 ** exponent
        y = ypos(value)
        body.append(line(left, y, left + plot_w, y))
        body.append(text(left - 8, y + 4, f"{value:g} ms", size=11, color=MUTED, anchor="end"))
        exponent += 1
    for name, value in targets:
        y = ypos(value)
        body.append(line(left, y, left + plot_w, y, AMBER, 1.5, "6 4"))
        body.append(text(left + plot_w - 4, y - 5, name, size=11, color=AMBER, anchor="end"))
    for index, x in enumerate(xs):
        body.append(text(xpos(index), top + plot_h + 18, x, anchor="middle"))
    legend = left
    for name, color, points in series:
        coords = " ".join(f"{xpos(i):.1f},{ypos(v):.1f}" for i, v in enumerate(points) if v > 0)
        body.append(f'<polyline points="{coords}" fill="none" stroke="{color}" stroke-width="2.5"/>')
        for i, v in enumerate(points):
            if v > 0:
                body.append(f'<circle cx="{xpos(i):.1f}" cy="{ypos(v):.1f}" r="4" fill="{color}"/>')
                body.append(text(xpos(i) + 6, ypos(v) - 7, f"{v:.2f}", size=10, color=color))
        body.append(rect(legend, height - 18, 12, 12, color, 2))
        body.append(text(legend + 18, height - 8, name, size=11, color=MUTED))
        legend += 230
    return svg(width, height, "".join(body), label)


def stacked(parts, label, width=900):
    total = sum(value for _, value, _ in parts) or 1
    body = []
    x = 0.0
    for name, value, color in parts:
        w = width * value / total
        if value:
            body.append(rect(x, 0, w, 28, color, 0))
            if w > 60:
                body.append(text(x + w / 2, 19, f"{name} {value}", color="#ffffff", anchor="middle", weight="600"))
        x += w
    return svg(width, 28, "".join(body), label)


def table(headers, rows, numeric=()):
    head = "".join(f'<th class="{"num" if i in numeric else ""}">{esc(h)}</th>' for i, h in enumerate(headers))
    body = []
    for row in rows:
        cells = []
        for i, cell in enumerate(row):
            klass = "num" if i in numeric else ""
            content = cell if isinstance(cell, Raw) else esc(cell)
            cells.append(f'<td class="{klass}">{content}</td>')
        body.append("<tr>" + "".join(cells) + "</tr>")
    return f'<div class="scroll"><table><thead><tr>{head}</tr></thead><tbody>{"".join(body)}</tbody></table></div>'


class Raw(str):
    pass


def badge(state):
    color = {"PASS": GREEN, "PASSED": GREEN, "FAIL": RED, "FAILED": RED, "NOT_RUN": GREY}.get(state.upper(), GREY)
    return Raw(f'<span class="badge" style="background:{color}">{esc(state)}</span>')


def stages(root, sources):
    titles = STAGE_TITLES
    rows = []
    present = {path.name[-2:] for path in (root / "tests").glob("stage[0-9][0-9]") if path.is_dir()}
    numbers = sorted(present | {path.stem[-2:] for path in (root / ".gate-local").glob("pass-[0-9][0-9].json")})
    for number in numbers:
        path = root / ".gate-local" / f"pass-{number}.json"
        if not path.exists():
            rows.append({"stage": number, "title": titles.get(number, ""), "tests": 0, "failed": 0, "at": "", "source": "", "passed": False})
            continue
        record = sources.read(path)
        rows.append(
            {
                "stage": number,
                "title": titles.get(number, ""),
                "tests": len(record.get("tests") or []),
                "failed": len(record.get("failed") or []),
                "at": record.get("at", ""),
                "source": sources.name(path),
                "passed": record.get("rc") == 0 and not record.get("failed"),
            }
        )
    return rows


def ceiling(root, sources):
    files = sorted((root / "reports" / "performance").glob("local-*-*.json"))
    series = {}
    for path in files:
        record = sources.read(path)
        agent = next((run for run in record.get("runs", []) if run.get("name") == "agent-inline"), None)
        direct = next((run for run in record.get("runs", []) if run.get("name") == "origin-direct"), None)
        if not agent:
            continue
        overhead = (record.get("agent") or {}).get("overhead") or {}
        series.setdefault(stamp(path.name), []).append(
            {
                "intended": agent.get("rate", 0),
                "completed": agent.get("achieved_rps", 0),
                "status": record.get("status", "NOT_RUN"),
                "planned": agent.get("planned", 0),
                "answered": agent.get("completed", 0),
                "dropped": agent.get("dropped", 0),
                "errors": agent.get("errors", 0),
                "unexpected": agent.get("unexpected_status", 0),
                "agent": agent.get("latency", {}),
                "direct": (direct or {}).get("latency", {}),
                "overhead_p95": overhead.get("p95_ms", 0),
                "overhead_p99": overhead.get("p99_ms", 0),
                "targets": record.get("targets", {}),
                "failures": record.get("failures", []),
                "note": (record.get("environment") or {}).get("note", ""),
                "environment": record.get("environment", {}),
                "source": sources.name(path),
            }
        )
    for steps in series.values():
        steps.sort(key=lambda step: step["intended"])
    return series


def short_runs(root, sources):
    runs = []
    for directory in sorted((root / "reports" / "performance").glob("short-*")):
        manifest_path = directory / "manifest.json"
        if not manifest_path.exists():
            continue
        manifest = sources.read(manifest_path)
        verdicts = {}
        summary_path = directory / "summary.md"
        if summary_path.exists():
            for match in re.finditer(r"^\| ([a-z0-9-]+) \| (short|long) \| (PASS|FAIL|NOT_RUN) \| ?(.*?) ?\|?$", sources.text(summary_path), re.M):
                verdicts[match.group(1)] = (match.group(3), match.group(4).strip())
        profiles = []
        for item in manifest.get("profiles", []):
            state, reason = verdicts.get(item.get("id", ""), ("NOT_RUN", item.get("reason", "")))
            profiles.append({"id": item.get("id", ""), "state": state, "reason": reason or item.get("reason", ""), "measured": item.get("state") == "measured"})
        if "quality" in verdicts and not any(p["id"] == "quality" for p in profiles):
            profiles.append({"id": "quality", "state": verdicts["quality"][0], "reason": verdicts["quality"][1], "measured": True})
        measured = [p for p in profiles if p["state"] in ("PASS", "FAIL")]
        quality_path = directory / (manifest.get("quality") or "quality.json")
        runs.append(
            {
                "directory": directory,
                "manifest": manifest,
                "manifest_source": sources.name(manifest_path),
                "summary_source": sources.name(summary_path) if summary_path.exists() else "",
                "profiles": profiles,
                "measured": len(measured),
                "quality": quality_path if quality_path.exists() else None,
            }
        )
    return runs


def profile_steps(directory, profile_id, sources):
    path = directory / f"{profile_id}.json"
    if not path.exists():
        return None, []
    record = sources.read(path)
    steps = []
    for block in record.get("rates", []):
        for step in block.get("steps", []):
            load = step.get("load", {})
            steps.append((block.get("rate", 0), load))
    return record, steps


def summarise_profile(directory, profile, sources):
    record, steps = profile_steps(directory, profile["id"], sources)
    if record is None:
        return None
    total = {"completed": 0, "wrong": 0, "errors": 0, "unexpected": 0, "dropped": 0, "sent": 0, "received": 0, "seconds": 0, "expected_refusals": 0}
    top_rate = 0
    top_p95 = []
    top_bytes = 0
    top_seconds = 0
    for rate, load in steps:
        total["completed"] += load.get("completed_in_window", load.get("completed", 0))
        total["wrong"] += load.get("wrong_allow", 0) + load.get("wrong_refusal", 0)
        total["errors"] += load.get("errors", 0) + load.get("timeouts", 0)
        total["unexpected"] += load.get("unexpected_status", 0)
        total["dropped"] += load.get("dropped_iterations", 0)
        total["expected_refusals"] += load.get("expected_refusals", 0)
        total["sent"] += load.get("bytes_sent", 0)
        total["received"] += load.get("bytes_received", 0)
        total["seconds"] += load.get("duration_seconds", 0)
        if rate > top_rate:
            top_rate, top_p95, top_bytes, top_seconds = rate, [], 0, 0
        if rate == top_rate:
            top_p95.append((load.get("latency") or {}).get("p95_ms", 0))
            top_bytes += load.get("bytes_sent", 0) + load.get("bytes_received", 0)
            top_seconds += load.get("duration_seconds", 0)
    return {
        "id": profile["id"],
        "title": (record.get("profile") or {}).get("title", profile["id"]),
        "state": profile.get("state", "NOT_RUN"),
        "reason": profile.get("reason", ""),
        "rates": sorted({rate for rate, _ in steps}),
        "steps": len(steps),
        "top_rate": top_rate,
        "top_p95": max(top_p95) if top_p95 else 0,
        "top_payload": top_bytes / top_seconds if top_seconds else 0,
        "source": sources.name(directory / f"{profile['id']}.json"),
        **total,
    }


def resilience(root, sources):
    path = root / "reports" / "resilience" / "stage15.json"
    if not path.exists():
        return None, [], None
    record = sources.read(path)
    rows = []
    for key, title in RESILIENCE_TITLES.items():
        item = record.get(key)
        if not isinstance(item, dict):
            continue
        if key == "write_once":
            rows.append(
                {
                    "title": title,
                    "planned": item.get("planned", 0),
                    "correct": item.get("processed_unique", 0),
                    "failed": item.get("lost_count", 0) + item.get("double_processed_count", 0) + item.get("failed_503", 0) + item.get("failed_other", 0),
                    "wrong": item.get("duplicates", 0),
                    "window": item.get("recovery_window_seconds", 0.0),
                    "rate": "",
                }
            )
            continue
        rows.append(
            {
                "title": title,
                "planned": item.get("planned", 0),
                "correct": item.get("correct", 0),
                "failed": item.get("failed", 0),
                "wrong": item.get("wrong_decisions", 0),
                "window": item.get("longest_failure_window_seconds", 0.0),
                "rate": item.get("rate_per_second", ""),
            }
        )
    return sources.name(path), rows, record.get("state_store_outage")


def drill(root, sources):
    rows = []
    for step in DRILL_STEPS:
        path = root / "reports" / "drill" / f"{step}.json"
        if not path.exists():
            continue
        record = sources.read(path)
        started = record.get("started_at", "")
        finished = record.get("finished_at", "")
        seconds = ""
        if started and finished:
            begin = datetime.datetime.fromisoformat(started.replace("Z", "+00:00"))
            end = datetime.datetime.fromisoformat(finished.replace("Z", "+00:00"))
            seconds = int((end - begin).total_seconds())
        rows.append({"step": step, "status": record.get("status", ""), "seconds": seconds, "at": finished, "message": str(record.get("message", "")).replace(str(root) + "/", ""), "details": record.get("details", {}), "source": sources.name(path)})
    return rows


def platforms(root, sources):
    rows = []
    for path in sorted((root / "reports" / "platform").glob("*.txt")):
        content = sources.text(path)
        lines = content.splitlines()
        passed = sum(1 for item in lines if item.startswith("PASS "))
        failed = sum(1 for item in lines if item.startswith("FAIL "))
        results = [item[len("RESULT ") :] for item in lines if item.startswith("RESULT ")]
        rows.append({"file": sources.name(path), "passed": passed, "failed": failed, "results": results})
    return rows


def prompt_check(root, sources):
    files = sorted((root / "reports" / "prompt-injection").glob("check-*.json"))
    if not files:
        return None
    path = files[-1]
    record = sources.read(path)
    record["source"] = sources.name(path)
    return record


def ignored_files(root, names):
    try:
        listed = subprocess.run(["git", "-C", str(root), "check-ignore", "--stdin"], input="\n".join(names) + "\n", capture_output=True, text=True)
    except OSError:
        return set()
    return set(listed.stdout.split("\n"))


def git_head(root):
    try:
        return subprocess.run(["git", "-C", str(root), "rev-parse", "--short", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def card(value, label, detail, color=INK):
    return f'<div class="card"><div class="value" style="color:{color}">{esc(value)}</div><div class="label">{esc(label)}</div><div class="detail">{esc(detail)}</div></div>'


def build(root):
    sources = Sources(root)
    product = os.environ.get("PRODUCT_NAME", "wafvox")
    stage_rows = stages(root, sources)
    series = ceiling(root, sources)
    runs = short_runs(root, sources)
    chosen = max((run for run in runs if run["quality"]), key=lambda run: run["directory"].name, default=None)
    latest = {}
    unmeasured = {}
    for run in sorted(runs, key=lambda item: item["directory"].name):
        for profile in run["profiles"]:
            if profile["id"] == "quality":
                continue
            if profile["measured"]:
                latest[profile["id"]] = (run, profile)
                unmeasured.pop(profile["id"], None)
            elif profile["id"] not in latest:
                unmeasured[profile["id"]] = (run, profile)
    resilience_source, resilience_rows, store = resilience(root, sources)
    drill_rows = drill(root, sources)
    platform_rows = platforms(root, sources)
    prompt = prompt_check(root, sources)
    judged = modelrun(root, sources)
    evaluation = ai_evaluation(root, sources)

    sections = []
    cards = []
    if judged:
        sections.append(modelrun_section(judged, cards))
    if evaluation:
        sections.append(evaluation_section(evaluation, cards))

    if stage_rows:
        tests = sum(row["tests"] for row in stage_rows)
        failed = sum(row["failed"] for row in stage_rows)
        current = sum(1 for row in stage_rows if row["passed"])
        cards.append(card(whole(tests), "automated tests passed", f"{current} of {len(stage_rows)} stages pass on the current code, {failed} tests failed", GREEN if current == len(stage_rows) and not failed else AMBER))
        bars = [(f"{row['stage']} {row['title']}", row["tests"], GREEN if row["passed"] else GREY, f"{whole(row['tests'])} passed" if row["passed"] else "no pass on the current code") for row in stage_rows]
        rows = [(row["stage"], row["title"], badge("PASS" if row["passed"] else "NOT_RUN"), whole(row["tests"]), row["failed"], readable(row["at"]), Raw(f"<code>{esc(row['source'])}</code>") if row["source"] else "") for row in stage_rows]
        sections.append(
            "<section><h2>Automated tests per stage</h2>"
            "<p>Each stage passes only when every test of it passes on the current code; the count is the number of tests in the last passing run of the gate.</p>"
            + hbars(bars, "Tests per stage", label_width=360)
            + table(["Stage", "Title", "Result", "Tests", "Failed", "Last pass", "Record"], rows, numeric=(3, 4))
            + "</section>"
        )

    if series:
        latest_run = newest(series)
        steps = series[latest_run]
        passed = [s["intended"] for s in steps if s["status"] == "PASS"]
        failed = [s["intended"] for s in steps if s["status"] != "PASS"]
        if passed:
            cards.append(card(f"{whole(max(passed))} req/s", "highest passing load on one agent", f"lowest failing step {whole(min(failed))} req/s" if failed else "no failing step", BLUE))
        table_rows = []
        for s in steps:
            within95 = s["targets"].get("overhead_p95_within")
            within99 = s["targets"].get("overhead_p99_within")
            table_rows.append(
                (
                    f"{whole(s['intended'])}/s",
                    badge(s["status"]),
                    whole(s["planned"]),
                    whole(s["answered"]),
                    whole(s["dropped"]),
                    whole(s["errors"]),
                    whole(s["unexpected"]),
                    decimal(s["direct"].get("p95_ms", 0)),
                    decimal(s["agent"].get("p95_ms", 0)),
                    decimal(s["agent"].get("p99_ms", 0)),
                    f"{decimal(s['overhead_p95'])} {'within' if within95 else 'over'}",
                    f"{decimal(s['overhead_p99'])} {'within' if within99 else 'over'}",
                    "; ".join(s["failures"]) or "",
                )
            )
        note = steps[0]["note"]
        env = steps[0]["environment"]
        earlier = []
        for key in sorted(series):
            if key == latest_run:
                continue
            for s in series[key]:
                earlier.append((readable(key), f"{whole(s['intended'])}/s", badge(s["status"]), decimal(s["overhead_p95"]), decimal(s["overhead_p99"]), "; ".join(s["failures"]), Raw(f"<code>{esc(s['source'])}</code>")))
        sections.append(
            "<section><h2>Load steps on one agent</h2>"
            f"<p>Each step sends a constant arrival rate for 15 seconds after a 3 second warm-up, once straight to the shop and once through the agent. Run of {esc(readable(latest_run))}, {esc(env.get('platform', ''))}, {esc(env.get('cpus', ''))} CPUs, {esc(env.get('tls', ''))}.</p>"
            f'<p class="note">{esc(note)}</p>'
            + "<h3>Requested and answered requests per second</h3>"
            + rate_bars(steps, "Requested and answered rate per step")
            + "<h3>Time the agent adds to a request</h3><p>Measured inside the agent for every request (log scale). The dashed lines are the targets: 1 ms at p95 and 2 ms at p99.</p>"
            + log_lines([f"{whole(s['intended'])}/s" for s in steps], [("added time p95", BLUE, [s["overhead_p95"] for s in steps]), ("added time p99", RED, [s["overhead_p99"] for s in steps])], [("p95 target 1 ms", 1.0), ("p99 target 2 ms", 2.0)], "Added time per step")
            + table(["Rate", "Result", "Planned", "Answered", "Dropped", "Errors", "Unexpected status", "Shop direct p95 ms", "Through agent p95 ms", "Through agent p99 ms", "Added p95 ms", "Added p99 ms", "Failure"], table_rows, numeric=(2, 3, 4, 5, 6, 7, 8, 9))
            + source_line(*[s["source"] for s in steps])
            + ("<h3>Earlier runs</h3>" + table(["Run", "Rate", "Result", "Added p95 ms", "Added p99 ms", "Failure", "File"], earlier, numeric=(3, 4)) if earlier else "")
            + "</section>"
        )

    if latest:
        profiles = [profile for _, profile in latest.values()] + [profile for _, profile in unmeasured.values()]
        counts = {state: sum(1 for p in profiles if p["state"] == state) for state in ("PASS", "FAIL", "NOT_RUN")}
        summaries = []
        for run, profile in sorted(latest.values(), key=lambda item: item[1]["id"]):
            summary = summarise_profile(run["directory"], profile, sources)
            if summary:
                summary["run"] = run["manifest"].get("run_id", run["directory"].name)
                summaries.append(summary)
        runs_used = sorted({summary["run"] for summary in summaries})
        answered = sum(s["completed"] for s in summaries)
        wrong = sum(s["wrong"] for s in summaries)
        if summaries:
            cards.append(card(whole(answered), "requests answered in the profile runs", f"{whole(wrong)} wrong decisions", GREEN if not wrong else RED))
        rows = []
        for s in summaries:
            rows.append(
                (
                    s["title"],
                    badge(s["state"]),
                    s["run"],
                    ", ".join(f"{whole(rate)}/s" for rate in s["rates"]),
                    s["steps"],
                    whole(s["completed"]),
                    whole(s["expected_refusals"]),
                    whole(s["wrong"]),
                    whole(s["errors"]),
                    whole(s["unexpected"]),
                    whole(s["dropped"]),
                    decimal(s["top_p95"]),
                    payload(s["top_payload"]),
                    s["reason"],
                )
            )
        traffic = [(s["id"], s["completed"], GREEN if s["state"] == "PASS" else RED, f"{whole(s['completed'])} answered, {whole(s['wrong'])} wrong") for s in summaries]
        volume = [(s["id"], s["top_payload"], BLUE, payload(s["top_payload"])) for s in summaries if s["top_payload"]]
        not_run = {}
        for _, p in unmeasured.values():
            if p["state"] == "NOT_RUN":
                reason = p.get("reason", "")
                key = "cannot run in this stack" if reason.startswith("cannot run") else ("long profile, needs an isolated cluster or a long run" if reason.startswith("long profile") else reason.split(":")[0])
                not_run.setdefault(key, []).append(p.get("id", ""))
        not_run_rows = [(key, len(ids), ", ".join(ids)) for key, ids in sorted(not_run.items())]
        sections.append(
            "<section><h2>Traffic profiles through NGINX, Apache and the adapter</h2>"
            f"<p>The latest measurement of each profile, taken from the runs {', '.join(f'<code>{esc(name)}</code>' for name in runs_used)}. Every profile repeats each rate three times. A wrong decision is an attack that was let through or a valid request that was refused. A profile fails when any repetition breaks a condition, including an overloaded load generator on the shared machine.</p>"
            + stacked([("PASS", counts["PASS"], GREEN), ("FAIL", counts["FAIL"], RED), ("NOT_RUN", counts["NOT_RUN"], GREY)], "Profile results")
            + f'<p class="caption">{counts["PASS"]} profiles passed, {counts["FAIL"]} failed, {counts["NOT_RUN"]} were not run. Not run is never a result.</p>'
            + "<h3>Requests answered per profile</h3>"
            + hbars(traffic, "Requests answered per profile", label_width=300)
            + "<h3>Data moved at the highest rate of each profile</h3><p>Application payload only: request line and body sent, response body received; headers and TLS are not counted. The traffic is small by design, as most profiles send search and form requests.</p>"
            + hbars(volume, "Payload per second per profile", label_width=300)
            + table(["Profile", "Result", "Run", "Rates", "Steps", "Answered", "Refusals expected", "Wrong decisions", "Errors", "Unexpected status", "Dropped", "p95 ms at top rate", "Payload at top rate", "Reason"], rows, numeric=(4, 5, 6, 7, 8, 9, 10, 11))
            + "<h3>Profiles not run</h3>"
            + table(["Reason", "Profiles", "Names"], not_run_rows, numeric=(1,))
            + source_line(*sorted({run["summary_source"] for run, _ in latest.values()}))
            + "</section>"
        )
    if chosen:
        quality = sources.read(chosen["quality"])
        legit = quality.get("legitimate", {})
        violations = quality.get("violations", {})
        cards.append(card(f"{whole(violations.get('caught', 0))} / {whole(violations.get('total', 0))}", "labelled violations caught", f"{whole(legit.get('wrongly_refused', 0))} of {whole(legit.get('total', 0))} valid requests refused", GREEN if not legit.get("wrongly_refused") and violations.get("caught") == violations.get("total") else RED))
        class_rows = []
        for item in quality.get("classes", []):
            label = item.get("label", "")
            hits = item.get("wrongly_refused", 0) if label == "legitimate" else item.get("caught", 0)
            class_rows.append((item.get("class", ""), label, whole(item.get("total", 0)), whole(item.get("allowed", 0)), whole(item.get("refused", 0)), whole(hits), whole(item.get("missed", 0)), f"{percent(item.get('interval_low', 0), 2)} to {percent(item.get('interval_high', 0), 2)}"))
        sections.append(
            "<section><h2>Decision quality</h2>"
            f"<p>Labelled check set, seed {esc(quality.get('seed', ''))}, entry {esc(quality.get('entry', ''))}, policy {esc(quality.get('policy_version', ''))}, {esc(readable(quality.get('started_at', '')))}.</p>"
            + hbars(
                [
                    ("valid requests let through", legit.get("total", 0) - legit.get("wrongly_refused", 0), GREEN, f"{whole(legit.get('total', 0) - legit.get('wrongly_refused', 0))} of {whole(legit.get('total', 0))}"),
                    ("valid requests refused", legit.get("wrongly_refused", 0), RED, f"{whole(legit.get('wrongly_refused', 0))}"),
                    ("violations caught", violations.get("caught", 0), GREEN, f"{whole(violations.get('caught', 0))} of {whole(violations.get('total', 0))}"),
                    ("violations missed", violations.get("missed", 0), RED, f"{whole(violations.get('missed', 0))}"),
                ],
                "Decision quality",
                label_width=260,
            )
            + f"<p>Upper bound of the false refusal rate at {int(quality.get('confidence', 0.95) * 100)} percent confidence: {percent(legit.get('upper_bound', 0), 4)}, target {percent(quality.get('false_refusal_target', 0), 2)}. Zero errors bound the rate; they do not prove it is zero. Requests sent to a model during the run: {esc((quality.get('sent_to_model') or {}).get('value', 'NOT_RUN'))}. Refusals that still reached the shop: {esc((quality.get('refusals_reaching_origin') or {}).get('value', 'NOT_RUN'))}.</p>"
            + table(["Class", "Label", "Samples", "Allowed", "Refused", "Caught or wrongly refused", "Missed", "95 percent interval"], class_rows, numeric=(2, 3, 4, 5, 6))
            + source_line(sources.name(chosen["quality"]))
            + "</section>"
        )

    if prompt:
        attack = prompt.get("attack_total", {})
        benign = prompt.get("benign_total", {})
        cards.append(card(percent(attack.get("rate", 0)), "prompt injection attempts caught", f"{whole(benign.get('hits', 0))} of {whole(benign.get('samples', 0))} harmless texts refused", AMBER if attack.get("rate", 0) < 0.95 else GREEN))
        rows = [(item["group"], item["rate"], item["low_95"], item["high_95"], GREEN if item["rate"] >= 0.9 else (AMBER if item["rate"] >= 0.75 else RED), f"{item['hits']} of {item['samples']} ({percent(item['rate'])})") for item in prompt.get("attacks", [])]
        rows.append(("all families", attack.get("rate", 0), attack.get("low_95", 0), attack.get("high_95", 0), BLUE, f"{attack.get('hits', 0)} of {attack.get('samples', 0)} ({percent(attack.get('rate', 0))})"))
        benign_rows = [(item["group"], whole(item["samples"]), whole(item["hits"]), f"{percent(item.get('high_95', 0), 2)}") for item in prompt.get("benign", [])]
        sections.append(
            "<section><h2>Prompt injection in form fields</h2>"
            f"<p>Held-back check set, seed {esc(prompt.get('seed', ''))}, {esc(readable(prompt.get('at', '')))}, refusal threshold {esc(prompt.get('threshold', ''))}, mean scan time {esc(whole(prompt.get('mean_ns_per_sample', 0)))} ns per text.</p>"
            + "<h3>Attempts caught per attack family</h3>"
            + interval_bars(rows, "Prompt injection catch rate")
            + "<h3>Harmless texts refused</h3>"
            + table(["Kind of text", "Samples", "Refused", "95 percent upper bound"], benign_rows, numeric=(1, 2, 3))
            + f'<p class="note">{esc(prompt.get("method", ""))}</p>'
            + source_line(prompt["source"])
            + "</section>"
        )

    if resilience_rows:
        planned = sum(row["planned"] for row in resilience_rows)
        correct = sum(row["correct"] for row in resilience_rows)
        cards.append(card(f"{whole(correct)} / {whole(planned)}", "requests answered correctly during failures", "agent kills, restarts, control plane outage", GREEN if correct == planned else RED))
        bars = [(row["title"], row["correct"], GREEN if row["correct"] == row["planned"] else RED, f"{whole(row['correct'])} of {whole(row['planned'])}") for row in resilience_rows]
        rows = [(row["title"], f"{row['rate']}/s" if row["rate"] else "", whole(row["planned"]), whole(row["correct"]), whole(row["failed"]), whole(row["wrong"]), decimal(row["window"], 1)) for row in resilience_rows]
        extra = ""
        if isinstance(store, dict):
            extra = f"<p>State store outage: the waiting agent served {esc(store.get('served_by_waiting_agent', ''))} requests while the store was away and was ready {esc(store.get('seconds_until_ready_after_store_returned', ''))} seconds after it returned.</p>"
        sections.append(
            "<section><h2>Failures while traffic flows</h2>"
            "<p>Traffic keeps flowing while agents are stopped, killed or restarted and while the control plane is down.</p>"
            + hbars(bars, "Correct answers during failures", label_width=300)
            + table(["Scenario", "Rate", "Planned", "Correct", "Failed", "Wrong decisions", "Longest failure window s"], rows, numeric=(2, 3, 4, 5, 6))
            + extra
            + source_line(resilience_source)
            + "</section>"
        )

    if drill_rows:
        passed = sum(1 for row in drill_rows if row["status"] == "passed")
        cards.append(card(f"{passed} / {len(drill_rows)}", "installation drill steps passed", "old version, upgrade, rollback, remove, clean", GREEN if passed == len(drill_rows) else RED))
        rows = [(row["step"], badge(row["status"].upper()), row["seconds"], readable(row["at"]), row["message"], Raw(f"<code>{esc(row['source'])}</code>")) for row in drill_rows]
        detail = ""
        clean = next((row for row in drill_rows if row["step"] == "clean"), None)
        if clean:
            install = clean["details"].get("installation", {})
            entries = install.get("entries", {})
            first = install.get("first_run", {})
            entry_rows = [(name, values.get("valid", ""), values.get("attack", "")) for name, values in entries.items()]
            detail = (
                f"<h3>Clean installation</h3><p>{esc(install.get('migrations', ''))} database migrations applied on an empty data store. First run: setup link points at the panel {esc(first.get('link_points_at_panel', ''))}, setup page answered {esc(first.get('setup_page', ''))}, setup needed before {esc(first.get('needed_before', ''))} and after {esc(first.get('needed_after', ''))}, session open after setup {esc(first.get('session_after_setup', ''))}.</p>"
                + table(["Entry", "Valid search", "Script tag"], entry_rows, numeric=(1, 2))
            )
        sections.append(
            "<section><h2>Installation drill</h2><p>The drill installs the old release, upgrades it, rolls back, removes it and installs the current code from scratch on the same machine.</p>"
            + table(["Step", "Result", "Seconds", "Finished", "Message", "File"], rows, numeric=(2,))
            + detail
            + "</section>"
        )

    if platform_rows:
        rows = []
        for row in platform_rows:
            rows.append((row["file"], row["passed"], row["failed"], Raw("<br>".join(esc(item) for item in row["results"]))))
        sections.append("<section><h2>Platforms</h2>" + table(["Report", "Checks passed", "Checks failed", "Result"], rows, numeric=(1, 2)) + "</section>")

    local = ignored_files(root, sorted(sources.seen))
    source_rows = [(Raw(f"<code>{esc(name)}</code>"), Raw(f"<code>{digest[:16]}</code>"), "result of this machine, not in the repository" if name in local else "in the repository") for name, digest in sorted(sources.seen.items())]
    sections.append("<section><h2>Files read</h2><p>Every figure on this page comes from these files. The digest lets anyone check that a file was not changed after this page was made. Pass records of the gate and the steps of the installation drill are results of the machine the page was made on and are not kept in the repository.</p>" + table(["File", "SHA-256 (first 16)", "Kept"], source_rows) + "</section>")

    generated = datetime.datetime.now(datetime.timezone.utc).strftime("%d %b %Y %H:%M UTC")
    page = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(product)} test and measurement report</title>
<style>
body{{margin:0;background:#f8f9fb;color:{INK};font:14px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}}
main{{max-width:1080px;margin:0 auto;padding:32px 24px 64px}}
header h1{{font-size:28px;margin:0 0 4px}}
header p{{color:{MUTED};margin:0}}
.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin:24px 0}}
.card{{background:#fff;border:1px solid {LINE};border-radius:10px;padding:16px}}
.card .value{{font-size:26px;font-weight:700}}
.card .label{{font-weight:600;margin-top:2px}}
.card .detail{{color:{MUTED};font-size:12px;margin-top:4px}}
section{{background:#fff;border:1px solid {LINE};border-radius:10px;padding:20px 24px;margin:16px 0;break-inside:avoid}}
h2{{font-size:19px;margin:0 0 8px}}
h3{{font-size:15px;margin:20px 0 6px}}
.note{{background:#fffaeb;border-left:3px solid {AMBER};padding:8px 12px;color:#7a2e0e}}
.caption,.source{{color:{MUTED};font-size:12px}}
.scroll{{overflow-x:auto;margin-top:10px}}
table{{border-collapse:collapse;width:100%;font-size:12.5px}}
th,td{{text-align:left;padding:6px 8px;border-bottom:1px solid {LINE};vertical-align:top}}
th{{background:#f9fafb;font-weight:600}}
.num{{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}}
.badge{{color:#fff;border-radius:999px;padding:1px 8px;font-size:11px;font-weight:700}}
code{{font-size:11.5px;word-break:break-all}}
svg{{display:block;margin:8px 0}}
@media print{{body{{background:#fff}}section,.card{{border-color:#d0d5dd}}}}
</style></head><body><main>
<header><h1>{esc(product)} test and measurement report</h1>
<p>Generated {esc(generated)} from commit {esc(git_head(root))}. Every figure is read from a result file listed at the end; nothing is estimated, and a missing measurement is shown as NOT_RUN.</p></header>
<div class="cards">{"".join(cards)}</div>
{"".join(sections)}
</main></body></html>
"""
    return page, sources.seen


def column_card(title, note, axis, ticks, bars, tick_label):
    width, height = 720, 380
    left, right, top, base = 70, 690, 92, 310
    plot = base - top
    body = [
        f'<rect x="0" y="0" width="{width}" height="{height}" rx="10" fill="#ffffff" stroke="#d0d7de"/>',
        text(left, 30, title, size=17, color=CARD_INK, weight="700"),
        text(left, 50, note, size=12, color=CARD_MUTED),
    ]
    for tick in ticks:
        y = base - plot * tick / ticks[-1]
        body.append(line(left, y, right, y, CARD_LINE))
        body.append(text(left - 8, y + 4, tick_label(tick), size=11, color=CARD_MUTED, anchor="end"))
    middle = top + plot / 2
    body.append(f'<text x="18" y="{middle:.1f}" font-size="11" fill="{CARD_MUTED}" transform="rotate(-90 18 {middle:.1f})" text-anchor="middle">{esc(axis)}</text>')
    group = (right - left) / len(bars)
    bar = min(103.3, group / 2)
    for index, (lines, value, shown, color) in enumerate(bars):
        center = left + group * index + group / 2
        h = plot * min(value, ticks[-1]) / ticks[-1]
        body.append(rect(center - bar / 2, base - h, bar, h, color, 4))
        body.append(text(center, base - h - 8, shown, size=14, color=CARD_INK, anchor="middle", weight="700"))
        for offset, words in enumerate(lines):
            body.append(text(center, base + 20 + 15 * offset, words, size=12, color=CARD_INK if offset == 0 else CARD_MUTED, anchor="middle"))
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" '
        f'role="img" aria-label="{esc(title)}" font-family="{FONT}">{"".join(body)}</svg>\n'
    )


def readme_figures(root):
    sources = Sources(root)
    out = {}
    percent_ticks = [0, 25, 50, 75, 100]

    def as_percent(tick):
        return f"{tick:g}%"

    def rate(part, total):
        return part / total if total else 0

    run = modelrun(root, sources)
    if run:
        name = decision_name(run)
        security = run.get("security") or {}
        total, judged = security.get("total", 0), security.get("judged", 0)
        rows = [
            ("Local rules", security.get("rules_caught", 0), total, CARD_BLUE, ""),
            (name, security.get("flagged", 0), judged, CARD_VIOLET, " judged"),
            ("Rules and model", security.get("refused", 0), total, CARD_GREEN, ""),
        ]
        bars = [((label, f"{whole(part)} of {whole(whole_set)}{suffix}"), rate(part, whole_set) * 100, percent(rate(part, whole_set)), color) for label, part, whole_set, color, suffix in rows]
        out["readme-attacks-caught"] = column_card("Labelled attacks caught", f"{whole(total)} labelled attacks in text fields, with the real {name} taking part.", "share caught", percent_ticks, bars, as_percent)
    record = ai_evaluation(root, sources)
    tests = held_back_tests(record) if record else []
    if tests:
        model = tests[0].get("model", "")
        caught, flagged = [], []
        for item in tests:
            matrix = item["classification"].get("confusion", {})
            prompt = item["name"].replace("eval-test-", "")
            violations, valid = matrix.get("tp", 0) + matrix.get("fn", 0), matrix.get("fp", 0) + matrix.get("tn", 0)
            hit, alarm = rate(matrix.get("tp", 0), violations), rate(matrix.get("fp", 0), valid)
            caught.append(((prompt, f"{whole(matrix.get('tp', 0))} of {whole(violations)}"), hit * 100, percent(hit), CARD_GREEN))
            flagged.append(((prompt, f"{whole(matrix.get('fp', 0))} of {whole(valid)}"), alarm * 100, percent(alarm), CARD_AMBER))
        out["readme-model-caught"] = column_card("Model alone: contradicting values caught", f"Held-back labelled values judged by {model} without any rule, per prompt.", "share caught", percent_ticks, caught, as_percent)
        largest = max(value for _, value, _, _ in flagged)
        out["readme-model-flagged"] = column_card("Model alone: valid values flagged", f"Held-back valid values that {model} flagged without any rule, per prompt.", "share flagged", nice_scale(largest * 1.15), flagged, as_percent)
    series = ceiling(root, sources)
    if series:
        steps = series[newest(series)]
        bars = [((f"{whole(step['intended'])}/s", step["status"]), step["completed"], whole(step["completed"]), CARD_GREEN if step["status"] == "PASS" else CARD_RED) for step in steps]
        top = max(max(step["intended"], step["completed"]) for step in steps)
        out["readme-load-steps"] = column_card("Requests per second on one agent", "Answered rate per load step on the development machine; a step passes when every condition holds.", "answered per second", nice_scale(top * 1.1), bars, whole)
    return out


def figures(page):
    charts = {}
    for found in re.finditer(r'<svg viewBox="0 0 ([0-9.]+) ([0-9.]+)" width="100%" role="img" aria-label="([^"]*)".*?</svg>', page, flags=re.S):
        charts[html.unescape(found.group(3))] = (float(found.group(1)), float(found.group(2)), found.group(0))
    out = {}
    top, side = 66, 20
    for stem, label, title, note in FIGURES:
        if label not in charts:
            continue
        width, height, chart = charts[label]
        inner = chart.replace('width="100%"', f'x="{side}" y="{top}" width="{width:g}" height="{height:g}"', 1).replace(' font-family="inherit"', "", 1)
        full_width, full_height = width + 2 * side, top + height + side
        body = rect(0, 0, full_width, full_height, "#ffffff", 0) + text(side, 30, title, size=18, weight="700") + text(side, 52, note, size=12, color=MUTED) + inner
        out[stem] = (
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {full_width:g} {full_height:g}" width="{full_width:g}" height="{full_height:g}" '
            f'role="img" aria-label="{esc(title)}" font-family="{FONT}">{body}</svg>\n'
        )
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description="Builds an HTML report with charts from the measured result files.")
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    root = args.root.resolve()
    out = (args.out or root / "reports" / "dashboard" / "index.html").resolve()
    page, seen = build(root)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(page, encoding="utf-8")
    pictures = figures(page)
    pictures.update(readme_figures(root))
    charts = out.parent / "charts"
    charts.mkdir(exist_ok=True)
    for old in charts.glob("*.svg"):
        if old.stem not in pictures:
            old.unlink()
    for stem, picture in pictures.items():
        (charts / f"{stem}.svg").write_text(picture, encoding="utf-8")
    print(f"{out} written from {len(seen)} files, {len(pictures)} pictures in {charts}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
