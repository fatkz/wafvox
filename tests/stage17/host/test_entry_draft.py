import json
import unittest

import lib

ROOT = lib.ROOT
COMPOSE = ["sh", str(ROOT / "scripts" / "compose.sh")]
FOLDER = "/tmp/entry-draft"


def generated():
    proc = lib.tool(
        "tester",
        "go",
        "test",
        "-count=1",
        "-v",
        "-timeout",
        "5m",
        "-run",
        "^TestEntryDraftForTheLabSiteThroughTheStack$",
        "./tests/stage17",
        timeout=600,
        env={"ENTRY_DRAFT_EMIT": "1"},
    )
    if proc.returncode != 0:
        raise RuntimeError("drafts could not be generated through the control plane " + (proc.stdout + proc.stderr)[-1500:])
    out = {}
    for line in proc.stdout.splitlines():
        if line.startswith("ENTRY_DRAFT "):
            item = json.loads(line[len("ENTRY_DRAFT ") :])
            out[item["kind"]] = item["content"]
    if set(out) != {"nginx", "apache"}:
        raise RuntimeError("the control plane did not return both drafts: " + ", ".join(sorted(out)))
    for kind, lines in (("nginx", ("location /ws/ {", "location = /events {")), ("apache", ("upgrade=websocket", 'ProxyPass "/events" '))):
        for line in lines:
            if line not in out[kind]:
                raise RuntimeError("the " + kind + " draft carries no stream path, so the syntax check would not cover one: " + line)
    return out


def nginx_main():
    text = (ROOT / "deploy" / "nginx" / "nginx.conf").read_text(encoding="utf-8")
    if "include /etc/nginx/conf.d/*.conf;" not in text:
        raise RuntimeError("the pinned nginx configuration no longer includes conf.d")
    return text.replace("include /etc/nginx/conf.d/*.conf;", "include " + FOLDER + "/draft.conf;")


def apache_main():
    kept = ("ServerRoot ", "ServerName ", "Listen 8443", "PidFile ", "DefaultRuntimeDir ", "LoadModule ", "SSLSessionCache ", "ErrorLog ")
    lines = [line for line in (ROOT / "deploy" / "apache" / "httpd.conf").read_text(encoding="utf-8").splitlines() if line.startswith(kept)]
    return "\n".join(lines + ["Include " + FOLDER + "/draft.conf", ""])


def place(service, name, text):
    proc = lib.sh(COMPOSE + ["exec", "-T", service, "sh", "-c", "mkdir -p " + FOLDER + " && cat > " + FOLDER + "/" + name], stdin=text, timeout=120)
    if proc.returncode != 0:
        raise RuntimeError(service + " did not accept the file " + name + ": " + proc.stderr[-300:])


def run(service, *argv):
    proc = lib.compose("exec", "-T", service, *argv, timeout=120)
    return proc.returncode, proc.stdout + proc.stderr


def clear(service):
    lib.compose("exec", "-T", service, "rm", "-rf", FOLDER, timeout=120)


class EntryDrafts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.drafts = generated()

    def test_pinned_nginx_accepts_the_generated_draft(self):
        self.addCleanup(clear, "nginx")
        place("nginx", "nginx.conf", nginx_main())
        place("nginx", "draft.conf", self.drafts["nginx"])
        code, text = run("nginx", "nginx", "-t", "-c", FOLDER + "/nginx.conf")
        self.assertEqual(code, 0, text[-800:])
        self.assertIn("syntax is ok", text)
        self.assertIn("test is successful", text)
        place("nginx", "draft.conf", self.drafts["nginx"] + "unknown_directive on;\n")
        code, text = run("nginx", "nginx", "-t", "-c", FOLDER + "/nginx.conf")
        self.assertNotEqual(code, 0, "the syntax check accepted a broken file, so it proves nothing")

    def test_pinned_apache_accepts_the_generated_draft(self):
        self.addCleanup(clear, "apache")
        place("apache", "httpd.conf", apache_main())
        place("apache", "draft.conf", self.drafts["apache"])
        code, text = run("apache", "httpd", "-t", "-f", FOLDER + "/httpd.conf")
        self.assertEqual(code, 0, text[-800:])
        self.assertIn("Syntax OK", text)
        place("apache", "draft.conf", self.drafts["apache"] + "UnknownDirective On\n")
        code, text = run("apache", "httpd", "-t", "-f", FOLDER + "/httpd.conf")
        self.assertNotEqual(code, 0, "the syntax check accepted a broken file, so it proves nothing")

    def test_running_entries_were_not_changed(self):
        for service, command in (("nginx", ("nginx", "-t")), ("apache", ("httpd", "-t"))):
            code, text = run(service, *command)
            self.assertEqual(code, 0, text[-400:])
        proc = lib.compose("exec", "-T", "nginx", "cat", "/etc/nginx/conf.d/waf.conf")
        self.assertEqual(proc.stdout, (ROOT / "deploy" / "nginx" / "conf.d" / "waf.conf").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
