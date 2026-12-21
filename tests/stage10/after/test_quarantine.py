import sys
import unittest

import lib

sys.path.insert(0, str(lib.ROOT / "tests" / "stage10" / "host"))

import test_upload


class Leftovers(unittest.TestCase):
    def test_no_uploaded_file_stays_in_any_quarantine_after_the_tests(self):
        for service in test_upload.AGENTS:
            self.assertEqual(test_upload.held(service, "ls -A /held/quarantine | wc -l"), "0", service)

    def test_agent_logs_never_contain_the_private_values_used_by_the_tests(self):
        for service in test_upload.AGENTS:
            proc = lib.compose("logs", "--no-color", "--tail", "4000", service, timeout=120)
            if proc.returncode != 0:
                raise RuntimeError("INFRA-ERROR logs of " + service + " could not be read")
            self.assertNotIn("PRIVATE-NOTE-90317", proc.stdout, service)
            self.assertNotIn("HIDDEN-COMMENT-4471", proc.stdout, service)


if __name__ == "__main__":
    unittest.main()
