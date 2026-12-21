# WAF development gate

This tool calls the Make targets of the product under development. The package contains the requirements, contracts, acceptance data, offline examples and the gate. The coding agent writes the real product tests at the start of each stage. The quality of the tests deserves as much review as their number.

## First use

Use Linux, Python 3.10+ and GNU Make for the development environment. Do not make the end-user installation depend on Python. If you prefer, run the CI gate in a separate developer container. Add .gate-local/ in the root directory to the .gitignore file. Do not serve this directory over the web. Run a single gate per working copy. Every CI job uses its own clean working directory.

1. Test the gate on its own temporary sample project with python3 quality/selftest.py.
2. See the local history with python3 quality/gate.py status. In a fresh copy every step must be pending.
3. For 00, write the real prerequisite tests and the make qa-00 target. Run python3 quality/gate.py check 00.
4. In stage 01, first write the new acceptance test and the make qa-01 target. Run python3 quality/gate.py red 01. Read in the report that the expectation fails because the new function is missing. The command exits with 0 when it records this expected failure.
5. Build the function. python3 quality/gate.py check 01 runs both 00 and 01 again. You cannot pass by deleting the earlier acceptance test. Follow the same order for 02–17.
6. Apply the same test-first approach to sub-features. Within a stage, run the directly related test on every small change, and the earlier fast regressions on every completed feature. Look for the red test from the start of the stage again when it passes. If you reopen a stage, the local approvals after it must be verified again.
7. For clean CI, python3 quality/gate.py ci 17 runs all fast tests in order. On earlier branches give the number of the last implemented stage. CI provides fresh regression evidence. It does not produce the red and green test history of development. Do not use ci instead of check locally.

## Test runner contract

- Every qa-NN target runs only the real and repeatable short test suite of that stage. It prepares its own dependencies. Do not call gate.py, make demo or a target that starts all tests from inside it. Stage 17 performs the clean installation test with a separate Compose project name and without creating a loop.
- The gate passes QA_STAGE and the absolute JUNIT_XML path to every command. The real test tool or a converter must write a new JUnit XML to this path. If you write from inside a container, share only the report directory or copy the output file to the host. Do not report secrets, raw customer data or access tokens.
- Use a standard testsuite or testsuites root and unique classname + name pairs. Totals must match the real testcase counts. On a passing test the target exits with 0; on a red step there is at least one failure and the target exits non-zero. An exception, error, missing package, connection drop, skipped mandatory test or timeout cannot be valid red-test evidence. The default time for every stage target is 900 seconds. Adjust it with --timeout in moderation when needed.
- Printing the expected XML directly, writing fake tests, keeping a test name while loosening its expectation, changing behaviour by command, bypassing the gate or copying earlier reports is forbidden. The gate is not a signed root of trust. Report and functional correctness require separate code review and clean CI. In the CI comparison also check the previous approved test inventory.
- If observed behaviour changes, first add a new test. For a legitimate behaviour change requested by the team, document a justified version transition. Do not delete old records. Keep test identities stable.
- Under .gate-local/ there is, per run, a new report, test names, a SHA-256 report digest and local state. A pass record applies only to the version that was run. Verify the same stage again after a file change. Keep the run output in the CI artefacts together with the commit or source digest. The stage number controls the order. Do not assume that an earlier record verifies new source code.
- Local fast tests contain no real provider writes and no heavy load generation. Long capacity tests run in a separate, network-isolated test environment. If no result could be produced on a machine with insufficient resources, the capacity report stays “not measured”. The fast suite does not replace this test.

## Connector preview

Run the offline checks with python3 quality/test_preview.py from the root directory. See the Cloudflare and custom REST operation sequences with python3 quality/preview.py. Running python3 quality/preview.py --at 2026-12-17T18:05:00Z prints the remaining 300 seconds for the custom service. The script opens no network connection. It works only on reserved sample addresses. Do not enter secrets or values that belong to real customers.

For 09A–09F, develop the independent acceptance tests of the main specification. These examples passing is not evidence that the connectors work.
