import unittest

import lib


class Build(unittest.TestCase):
    def check(self, service, *cmd):
        proc = lib.tool(service, *cmd)
        self.assertEqual(proc.returncode, 0, (proc.stdout[-3000:] + "\n" + proc.stderr[-3000:]).strip())
        return proc

    def test_go_sources_compile(self):
        self.check("gotools", "go", "build", "./...")

    def test_go_vet_is_clean(self):
        self.check("gotools", "go", "vet", "./...")

    def test_go_sources_are_formatted(self):
        proc = self.check("gotools", "gofmt", "-l", "cmd", "internal", "tools", "tests")
        self.assertEqual(proc.stdout.strip(), "")

    def test_web_types_compile(self):
        self.check("webtools", "npm", "run", "-s", "typecheck")

    def test_web_lint_is_clean(self):
        self.check("webtools", "npm", "run", "-s", "lint")

    def test_web_sources_are_formatted(self):
        self.check("webtools", "npm", "run", "-s", "format:check")
