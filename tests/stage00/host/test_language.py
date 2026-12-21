import unittest

import lib
import scan

ROOT = lib.ROOT

LETTERS = "\u00e7\u011f\u0131\u00f6\u015f\u00fc\u00c7\u011e\u0130\u00d6\u015e\u00dc"


class Language(unittest.TestCase):
    def test_scanner_flags_every_turkish_letter(self):
        for letter in LETTERS:
            text = 'package a\n\nconst label = "value ' + letter + ' text"\n'
            self.assertEqual(scan.language_lines("a.go", text), [3], repr(letter))

    def test_scanner_flags_ascii_only_turkish_words(self):
        words = scan.turkish_words()
        self.assertGreaterEqual(len(words), 40)
        for word in words:
            for rel, text in {
                "a.go": 'package a\n\nconst label = "' + word + ' value"\n',
                "docs/a.md": "Heading\n\nSome " + word.upper() + " text\n",
                "tests/a.py": "name = '" + word.capitalize() + "'\n",
            }.items():
                self.assertEqual(len(scan.language_lines(rel, text)), 1, word + " " + rel)

    def test_scanner_accepts_english_text_and_other_accents(self):
        clean = {
            "a.go": 'package a\n\nconst label = "caf\u00e9 na\u00efve r\u00e9sum\u00e9 status error usage"\n',
            "b.py": "marker = 'INFRA-ERROR'\nsure = variable = 1\n",
            "docs/a.md": "See `api/decision-v1.yaml` and `tests/fixtures/threshold-scenarios.json`.\n",
            "c.ts": "export const yoke = 1;\nexport const eskimo = 2;\n",
        }
        for rel, text in clean.items():
            self.assertEqual(scan.language_lines(rel, text), [], rel)

    def test_scanner_exempts_specification_locale_and_sample_data(self):
        text = "label: \u015f " + scan.turkish_words()[0] + "\n"
        for rel in [
            "web/locales/tr.json",
            "internal/nldraft/lexicon/tr.json",
            "internal/engine/testdata/unicode_samples.json",
            "tests/ai/dataset/turkish_inputs.jsonl",
            "tools/qa/data/turkish_words.txt",
        ]:
            self.assertEqual(scan.language_findings_for(rel, text), [], rel)
        for rel in [
            "web/locales/en.json",
            "internal/nldraft/lexicon/en.json",
            "docs/policy.md",
            "cmd/agent/main.go",
            "tests/kit/kit.go",
            "web/app/page.tsx",
            "quality/README.md",
            "api/decision-v1.yaml",
            "tests/fixtures/threshold-scenarios.json",
            "connectors/providers.json",
            "examples/custom-waf.json",
        ]:
            self.assertEqual(scan.language_findings_for(rel, text), [(rel, 1)], rel)

    def test_repository_is_english_only(self):
        findings = scan.language_findings(ROOT, scan.repository_files(ROOT))
        self.assertEqual(findings[:40], [])
