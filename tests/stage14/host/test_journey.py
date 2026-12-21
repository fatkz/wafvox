import json
import re
import unittest

import lib

ROOT = lib.ROOT
WEB = ROOT / "web"
SPEC = WEB / "e2e" / "stage14" / "journey.spec.ts"
SUPPORT = WEB / "e2e" / "stage14" / "support.ts"
PANEL = ROOT / "tests" / "stage14" / "panel.sh"
LITERAL = re.compile(r"""(?:data-testid|\b[a-z][A-Za-z]*TestId|\btestId)=(?:"([^"]+)"|\{"([^"]+)"\})""")
TEMPLATE = re.compile(r"""(?:data-testid|\b[a-z][A-Za-z]*TestId|\btestId)=\{`([^`$]*)\$\{""")
USED = re.compile(r"""getByTestId\("([^"]+)"\)""")
SWEPT = re.compile(r"""path: "(/app/[a-z-]+)""")
JOURNEY = ("@signup", "@connect", "@policy", "@operate", "@analyst", "@staff")
NAMED = re.compile(r"pricing|billing|quota|limits|plans", re.I)
OFFERED = re.compile(r"\b(usage limits?|quotas?|limit reached|plan limits?)\b", re.I)
PROVIDER_IDS = ("ai-limits-", "ai-link-billing", "report-limits", "report-quota", "connector-quota")
PROVIDER_KEYS = ("connector.", "report.", "wizard.")
FORBIDDEN = re.compile(r"\b(billing|invoice|subscription|pricing plan|payment method|checkout)\b", re.I)


def sources():
    for folder in ("components", "app"):
        for path in sorted((WEB / folder).rglob("*.tsx")):
            yield path


def identifiers():
    literal, prefixes = set(), set()
    for path in sources():
        text = path.read_text(encoding="utf-8")
        for first, second in LITERAL.findall(text):
            literal.add(first or second)
        prefixes.update(prefix for prefix in TEMPLATE.findall(text) if prefix)
    return literal, prefixes


class Journey(unittest.TestCase):
    def test_every_test_id_the_journey_uses_exists_in_the_workspace(self):
        literal, prefixes = identifiers()
        text = SPEC.read_text(encoding="utf-8") + SUPPORT.read_text(encoding="utf-8")
        unknown = sorted(
            name for name in set(USED.findall(text)) if name not in literal and not any(name.startswith(prefix) for prefix in prefixes)
        )
        self.assertEqual(unknown, [])

    def test_the_runner_drives_every_phase_in_the_required_order(self):
        spec = SPEC.read_text(encoding="utf-8")
        panel = PANEL.read_text(encoding="utf-8")
        positions = []
        for tag in JOURNEY:
            self.assertEqual(spec.count('tag: "' + tag + '"'), 1, tag)
            found = panel.find("phase " + tag[1:])
            self.assertGreaterEqual(found, 0, tag)
            positions.append(found)
        self.assertEqual(positions, sorted(positions))
        for needle in ("hop mail", "hop enroll", "hop refuse", "hop staff", "--project stage14"):
            self.assertIn(needle, panel)

    def test_the_journey_follows_the_refusal_to_its_session_and_the_publish_to_its_marker(self):
        spec = SPEC.read_text(encoding="utf-8")
        for needle in ('"event-open-session"', '"session-timeline"', '"marker-list"', '"grant-missing"', '"grant-active"'):
            self.assertIn(needle, spec)
        self.assertNotIn("limits-table\")).toBeVisible", spec)

    def test_the_sweep_covers_four_widths_two_themes_and_both_locales(self):
        sample = (WEB / "e2e" / "mocked" / "sample.ts").read_text(encoding="utf-8")
        self.assertIn("WIDTHS = [390, 768, 1024, 1440]", sample)
        self.assertIn('THEMES = ["light", "dark"]', sample)
        support = SUPPORT.read_text(encoding="utf-8")
        for needle in ("for (const theme of THEMES)", "for (const width of WIDTHS)", 'lang: "tr"', "expectAccessible", "overflow(page)", "page.screenshot"):
            self.assertIn(needle, support)
        swept = set(SWEPT.findall(SPEC.read_text(encoding="utf-8")))
        for screen in ("/app/overview", "/app/events", "/app/endpoints", "/app/waf-actions", "/app/alerts", "/app/usage", "/app/settings"):
            self.assertIn(screen, swept)

    def test_stage_nine_keeps_its_own_project(self):
        config = (WEB / "playwright.config.ts").read_text(encoding="utf-8")
        self.assertIn('{ name: "real", testMatch: "real/*.spec.ts" }', config)
        self.assertIn('{ name: "stage14", testMatch: "stage14/*.spec.ts" }', config)
        self.assertIn("--project real", (ROOT / "tests" / "stage09" / "panel.sh").read_text(encoding="utf-8"))


class OpenSource(unittest.TestCase):
    def test_no_locale_string_offers_a_plan_a_price_or_a_payment(self):
        for name in ("en.json", "tr.json"):
            words = json.loads((WEB / "locales" / name).read_text(encoding="utf-8"))
            self.assertNotIn("role.billing", words)
        english = json.loads((WEB / "locales" / "en.json").read_text(encoding="utf-8"))
        allowed = {"ai.link.billing", "open.noPlansLead"}
        offenders = sorted(key for key, value in english.items() if key not in allowed and FORBIDDEN.search(value))
        self.assertEqual(offenders, [])

    def test_no_page_module_or_test_id_is_named_after_prices_plans_or_limits(self):
        named = sorted(
            str(path.relative_to(WEB))
            for folder in ("app", "components", "lib")
            for path in (WEB / folder).rglob("*")
            if NAMED.search(path.name)
        )
        self.assertEqual(named, [])
        literal, prefixes = identifiers()
        self.assertEqual(sorted(name for name in literal | prefixes if NAMED.search(name) and not name.startswith(PROVIDER_IDS)), [])

    def test_usage_limits_are_stated_once_as_absent_and_offered_nowhere(self):
        english = json.loads((WEB / "locales" / "en.json").read_text(encoding="utf-8"))
        offered = sorted(key for key, value in english.items() if OFFERED.search(value) and not key.startswith(PROVIDER_KEYS))
        self.assertEqual(offered, ["open.noPlansLead"])
        self.assertEqual(sorted(key for key in english if key.startswith(("limits.", "quota.", "pricing.", "planned.", "noSource."))), [])
        endpoints = (WEB / "lib" / "api" / "endpoints.ts").read_text(encoding="utf-8")
        self.assertNotIn("limits:", endpoints)
        self.assertNotIn("/limits", endpoints + (WEB / "lib" / "api" / "usage.ts").read_text(encoding="utf-8") + (WEB / "lib" / "api" / "platform.ts").read_text(encoding="utf-8"))

    def test_no_billing_route_or_role_is_left_in_the_workspace(self):
        self.assertFalse((WEB / "app" / "app" / "billing").exists())
        permissions = (WEB / "lib" / "permissions.ts").read_text(encoding="utf-8")
        self.assertNotIn('"billing"', permissions)


if __name__ == "__main__":
    unittest.main()
