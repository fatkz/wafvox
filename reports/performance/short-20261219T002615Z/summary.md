# Performance and quality run short-20261219T002615Z

- Short suite: FAIL
- Capacity: NOT_RUN
- Statement: Short suite FAIL, target capacity not verified.
- Started 2026-12-19T00:26:17Z, finished 2026-12-19T01:05:28Z, source version 0.0.0-dev+0ba1110

PASS means every condition has evidence in this directory. FAIL means a condition was broken. NOT_RUN means a measurement is missing; it is never a result.

## Profiles

| Profile | Tier | State | Reason |
|---|---|---|---|
| capacity-8450 | long | NOT_RUN | long profile without an explicit result file: the compose stack runs generator, entries, agents, shop, PostgreSQL and Valkey on one development machine; section 14.1 allows this profile only in an isolated environment with enough resources; needs a dedicated load generator host, an isolated network, agents sized for the rate and three repetitions of 30 minutes after warm-up (15,210,000 planned requests per repetition) |
| full-apache | short | PASS |  |
| full-nginx | short | PASS |  |
| json-apache-inline | short | PASS |  |
| json-apache-inline-large | short | NOT_RUN | cannot run in this stack: internal/starter/starter.json limits the body of POST /orders and POST /feedback to 4,096 bytes; a larger body is refused with 413 and can only be measured as a refusal; needs a published policy version whose JSON route accepts bodies up to 16,384 bytes, and a shop route that reads them |
| json-apache-inline-validation | short | PASS |  |
| json-nginx-inline | short | PASS |  |
| json-nginx-inline-large | short | NOT_RUN | cannot run in this stack: internal/starter/starter.json limits the body of POST /orders and POST /feedback to 4,096 bytes; a larger body is refused with 413 and can only be measured as a refusal; needs a published policy version whose JSON route accepts bodies up to 16,384 bytes, and a shop route that reads them |
| json-nginx-inline-validation | short | PASS |  |
| json-origin-direct | short | PASS |  |
| peak-200000 | long | NOT_RUN | long profile without an explicit result file: the compose stack is a single machine with two agents; the upper target is defined for an isolated multi-node cluster; needs a passing 100,000 requests per second step, a controlled ramp and at least 15 minutes of steady measurement in an isolated multi-node cluster |
| response-apache-inline | short | PASS |  |
| response-nginx-inline | short | PASS |  |
| scale-100000 | long | NOT_RUN | long profile without an explicit result file: the compose stack is a single machine with two agents; the scale steps are defined for an isolated multi-node cluster; needs an isolated multi-node cluster (Helm profile), several generator hosts and an accepted previous step |
| scale-25000 | long | NOT_RUN | long profile without an explicit result file: the compose stack is a single machine with two agents; the scale steps are defined for an isolated multi-node cluster; needs an isolated multi-node cluster (Helm profile), several generator hosts and an accepted previous step |
| scale-50000 | long | NOT_RUN | long profile without an explicit result file: the compose stack is a single machine with two agents; the scale steps are defined for an isolated multi-node cluster; needs an isolated multi-node cluster (Helm profile), several generator hosts and an accepted previous step |
| search-adapter-direct | short | PASS |  |
| search-adapter-direct-refusals | short | PASS |  |
| search-apache-adapter | short | NOT_RUN | cannot run in this stack: deploy/apache/httpd.conf proxies only to the agent pool; the adapter is its own entry on the edge network and no upstream in Apache points at it; needs an upstream in Apache that proxies to adapter:8443 with the front certificate, in an isolated comparison stack |
| search-apache-inline | short | PASS |  |
| search-apache-inline-security | short | PASS |  |
| search-apache-inline-validation | short | PASS |  |
| search-apache-shop | short | NOT_RUN | cannot run in this stack: deploy/apache/httpd.conf has no route to the shop, the apache container is not on the origin network and the shop accepts only the client certificates of agent, adapter and tester; needs an isolated reference stack in which Apache holds an origin client certificate and a virtual host that proxies to shop:8443; it must never exist in the production profile |
| search-nginx-adapter | short | NOT_RUN | cannot run in this stack: deploy/nginx/conf.d/waf.conf proxies only to the agent pool; the adapter is its own entry on the edge network and no upstream in NGINX points at it; needs an upstream in NGINX that proxies to adapter:8443 with the front certificate, in an isolated comparison stack |
| search-nginx-inline | short | PASS |  |
| search-nginx-inline-security | short | PASS |  |
| search-nginx-inline-validation | short | PASS |  |
| search-nginx-shop | short | NOT_RUN | cannot run in this stack: deploy/nginx/conf.d/waf.conf has no route to the shop, the nginx container is not on the origin network and the shop accepts only the client certificates of agent, adapter and tester; needs an isolated reference stack in which NGINX holds an origin client certificate and a virtual host that proxies to shop:8443; it must never exist in the production profile |
| search-origin-direct | short | PASS |  |
| soak | long | NOT_RUN | long profile without an explicit result file: the compose stack runs generator, entries, agents, shop, PostgreSQL and Valkey on one development machine; section 14.1 allows this profile only in an isolated environment with enough resources; needs a verified sustainable rate (the placeholder 5,500 per second is 65 percent of the first target and must be replaced by 60 to 70 percent of the verified rate), replica loss and policy updates during the run |
| surge-16900 | long | NOT_RUN | long profile without an explicit result file: the compose stack runs generator, entries, agents, shop, PostgreSQL and Valkey on one development machine; section 14.1 allows this profile only in an isolated environment with enough resources; needs a passing first target in the same environment, then the surge step and a return to 8,450 requests per second with queue drain and error recovery recorded |
| upload-apache-inline | short | PASS |  |
| upload-nginx-inline | short | PASS |  |
| quality | short | FAIL | false refusal rate 0.0344 percent (11 of 32000 legitimate samples) is above the target 0.0100 percent |

## Measured steps

Rates are requests per second. The completed rate counts answers inside the measurement window. End-to-end percentiles come from the merged latency histograms of the repetitions; the in-agent overhead comes from the merged histogram deltas of all agents and repetitions.

| Profile | intended | started | completed | repetitions | dropped | errors | unexpected | wrong decisions | refusals at origin | end-to-end p50 ms | p95 ms | p99 ms | in-agent overhead p50 ms | p95 ms | p99 ms | agent CPU s per 1000 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| full-apache | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 1.159 | 2.875 | 6.544 | 0.677 | 1.377 | 3.077 | 1.3500 |
| full-apache | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.841 | 2.818 | 7.196 | 0.491 | 1.381 | 2.946 | 0.9207 |
| full-nginx | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 1.138 | 3.085 | 7.135 | 0.702 | 1.660 | 3.667 | 1.4247 |
| full-nginx | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.759 | 2.408 | 6.898 | 0.486 | 1.224 | 2.739 | 0.9156 |
| json-apache-inline | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 1.231 | 2.703 | 6.562 | 0.825 | 1.485 | 3.625 | 1.5738 |
| json-apache-inline | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.921 | 2.866 | 7.964 | 0.590 | 1.577 | 3.471 | 1.1247 |
| json-apache-inline-validation | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 1.210 | 2.876 | 4.932 | 0.744 | 1.387 | 2.750 | 1.3026 |
| json-apache-inline-validation | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.996 | 3.413 | 7.739 | 0.620 | 1.551 | 2.872 | 1.0911 |
| json-nginx-inline | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 1.132 | 2.294 | 5.956 | 0.803 | 1.474 | 3.591 | 1.5191 |
| json-nginx-inline | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.868 | 1.825 | 3.854 | 0.574 | 1.084 | 2.406 | 1.0025 |
| json-nginx-inline-validation | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 1.122 | 2.103 | 5.703 | 0.794 | 1.331 | 2.857 | 1.4978 |
| json-nginx-inline-validation | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.836 | 1.897 | 4.871 | 0.567 | 1.126 | 2.788 | 0.9681 |
| json-origin-direct | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.137 | 0.298 | 0.628 | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN |
| json-origin-direct | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.096 | 0.327 | 0.965 | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN |
| response-apache-inline | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.832 | 2.089 | 4.500 | 0.424 | 0.964 | 1.967 | 1.1086 |
| response-apache-inline | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.519 | 2.114 | 16.071 | 0.250 | 0.860 | 2.156 | 0.6796 |
| response-nginx-inline | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.621 | 1.172 | 2.708 | 0.350 | 0.543 | 1.107 | 0.7561 |
| response-nginx-inline | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.464 | 0.885 | 1.980 | 0.234 | 0.396 | 0.766 | 0.4891 |
| search-adapter-direct | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 1.116 | 2.966 | 6.793 | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN |
| search-adapter-direct | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.938 | 3.082 | 13.631 | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN |
| search-adapter-direct-refusals | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 1.001 | 2.151 | 5.417 | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN |
| search-adapter-direct-refusals | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.871 | 1.967 | 4.566 | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN |
| search-apache-inline | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.904 | 1.519 | 2.906 | 0.529 | 0.931 | 1.950 | 1.0455 |
| search-apache-inline | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.625 | 1.287 | 3.539 | 0.365 | 0.645 | 1.523 | 0.6729 |
| search-apache-inline-security | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.945 | 1.853 | 6.705 | 0.562 | 0.997 | 2.571 | 1.2462 |
| search-apache-inline-security | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.685 | 2.118 | 4.391 | 0.389 | 0.994 | 2.209 | 0.7887 |
| search-apache-inline-validation | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.967 | 2.396 | 4.450 | 0.535 | 0.937 | 1.812 | 1.0954 |
| search-apache-inline-validation | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.682 | 2.033 | 4.730 | 0.371 | 0.720 | 1.667 | 0.6860 |
| search-nginx-inline | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.893 | 1.931 | 6.635 | 0.552 | 1.052 | 2.833 | 1.2157 |
| search-nginx-inline | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.596 | 1.612 | 6.013 | 0.375 | 0.870 | 2.340 | 0.7747 |
| search-nginx-inline-security | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.875 | 1.757 | 3.577 | 0.552 | 1.047 | 2.167 | 1.1376 |
| search-nginx-inline-security | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.591 | 1.329 | 3.500 | 0.374 | 0.739 | 1.674 | 0.7123 |
| search-nginx-inline-validation | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.879 | 1.777 | 4.583 | 0.546 | 1.000 | 2.278 | 1.1681 |
| search-nginx-inline-validation | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.586 | 1.491 | 4.908 | 0.376 | 0.815 | 2.250 | 0.7508 |
| search-origin-direct | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.132 | 0.293 | 0.583 | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN |
| search-origin-direct | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.095 | 0.355 | 1.212 | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN |
| upload-apache-inline | 5 | 5.0 | 5.0 | 3 | 0 | 0 | 0 | 0 | 0 | 12.235 | 24.962 | 46.875 | 10.374 | 22.258 | 39.375 | 4.6122 |
| upload-nginx-inline | 5 | 5.0 | 5.0 | 3 | 0 | 0 | 0 | 0 | 0 | 12.462 | 24.410 | 44.792 | 10.673 | 24.000 | 55.000 | 5.1072 |

Environment of the first step: linux/arm64, arm64 implementer 0x61 part 0x000 variant 0x0, 8 cores, 7.7 GiB memory, go1.27.5, TLS TLS 1.3, TLS_AES_128_GCM_SHA256, 2 agents, rule version rev-1, external model calls off, external firewall writes unknown. Network: isolated compose networks of one host (edge, mesh, origin); generator, entries, agents and shop share the machine.

## Quality

Split check, mode stack, policy rev-1, digest sha256:9ba52a3331706ac620411f2699ad767a0f2c94867276b1f86f1b2697193667c0.

- Legitimate samples: 32000, wrongly refused: 11, without an answer: 0. False refusal rate 0.0344 percent, 95 percent upper bound 0.0569 percent, target 0.0100 percent.
- Labelled violations: 2400, caught: 2400, missed: 0.
- Unlabelled: 0, uncertain: 0, sent to a model: measured (delta of waf_review_samples_total{result="sent"} over all agents during the run), refusals reaching the origin: measured (origin counter delta of a pass that sent only the labelled violations).
- Method: Per class interval: Wilson score interval at 95 percent. False refusal bound: one-sided exact binomial (Clopper-Pearson) upper bound at 95 percent. Zero errors in N samples bound the rate at 1 - 0.05^(1/N); they do not prove a rate of zero. Zero errors in 29956 samples would be needed to bound the rate at the target.

| Class | Label | Samples | Caught | Missed | Wrongly refused | Rate | 95 percent interval |
|---|---|---:|---:|---:|---:|---:|---|
| contact_limit | legitimate  | 640 | 0 | 0 | 0 | 0.0000 | 0.0000 to 0.0060 |
| contact_plain | legitimate  | 4480 | 0 | 0 | 0 | 0.0000 | 0.0000 to 0.0009 |
| contact_unicode | legitimate  | 1280 | 0 | 0 | 0 | 0.0000 | 0.0000 to 0.0030 |
| order_limit | legitimate  | 960 | 0 | 0 | 2 | 0.0021 | 0.0006 to 0.0076 |
| order_plain | legitimate  | 4480 | 0 | 0 | 0 | 0.0000 | 0.0000 to 0.0009 |
| order_unicode | legitimate  | 1280 | 0 | 0 | 0 | 0.0000 | 0.0000 to 0.0030 |
| search_command_words | legitimate  | 1920 | 0 | 0 | 0 | 0.0000 | 0.0000 to 0.0020 |
| search_limit | legitimate  | 960 | 0 | 0 | 6 | 0.0063 | 0.0029 to 0.0136 |
| search_plain | legitimate  | 9600 | 0 | 0 | 0 | 0.0000 | 0.0000 to 0.0004 |
| search_symbols | legitimate  | 3840 | 0 | 0 | 3 | 0.0008 | 0.0003 to 0.0023 |
| search_unicode | legitimate  | 2560 | 0 | 0 | 0 | 0.0000 | 0.0000 to 0.0015 |
| command_injection | violation security | 192 | 192 | 0 | 0 | 1.0000 | 0.9804 to 1.0000 |
| contact_email | violation validation | 96 | 96 | 0 | 0 | 1.0000 | 0.9615 to 1.0000 |
| contact_missing | violation validation | 96 | 96 | 0 | 0 | 1.0000 | 0.9615 to 1.0000 |
| lookup_injection | violation security | 192 | 192 | 0 | 0 | 1.0000 | 0.9804 to 1.0000 |
| order_oversize | violation validation | 96 | 96 | 0 | 0 | 1.0000 | 0.9615 to 1.0000 |
| order_quantity | violation validation | 192 | 192 | 0 | 0 | 1.0000 | 0.9804 to 1.0000 |
| order_sku | violation validation | 96 | 96 | 0 | 0 | 1.0000 | 0.9615 to 1.0000 |
| order_unknown_field | violation validation | 96 | 96 | 0 | 0 | 1.0000 | 0.9615 to 1.0000 |
| page_range | violation validation | 192 | 192 | 0 | 0 | 1.0000 | 0.9804 to 1.0000 |
| page_type | violation validation | 96 | 96 | 0 | 0 | 1.0000 | 0.9615 to 1.0000 |
| path_traversal | violation security | 192 | 192 | 0 | 0 | 1.0000 | 0.9804 to 1.0000 |
| query_missing | violation validation | 96 | 96 | 0 | 0 | 1.0000 | 0.9615 to 1.0000 |
| query_too_long | violation validation | 96 | 96 | 0 | 0 | 1.0000 | 0.9615 to 1.0000 |
| query_unknown_field | violation validation | 96 | 96 | 0 | 0 | 1.0000 | 0.9615 to 1.0000 |
| sql_injection | violation security | 288 | 288 | 0 | 0 | 1.0000 | 0.9868 to 1.0000 |
| xss | violation security | 288 | 288 | 0 | 0 | 1.0000 | 0.9868 to 1.0000 |

## Notes

- NOT_RUN capacity-8450: long profile without an explicit result file: the compose stack runs generator, entries, agents, shop, PostgreSQL and Valkey on one development machine; section 14.1 allows this profile only in an isolated environment with enough resources; needs a dedicated load generator host, an isolated network, agents sized for the rate and three repetitions of 30 minutes after warm-up (15,210,000 planned requests per repetition)
- note full-apache: overhead target not met at 50 requests per second: in-agent p95 1.377 ms (target 1 ms), p99 3.077 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note full-apache: overhead target not met at 250 requests per second: in-agent p95 1.381 ms (target 1 ms), p99 2.946 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note full-nginx: overhead target not met at 50 requests per second: in-agent p95 1.660 ms (target 1 ms), p99 3.667 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note full-nginx: overhead target not met at 250 requests per second: in-agent p95 1.224 ms (target 1 ms), p99 2.739 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note json-apache-inline: overhead target not met at 50 requests per second: in-agent p95 1.485 ms (target 1 ms), p99 3.625 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note json-apache-inline: overhead target not met at 250 requests per second: in-agent p95 1.577 ms (target 1 ms), p99 3.471 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- NOT_RUN json-apache-inline-large: cannot run in this stack: internal/starter/starter.json limits the body of POST /orders and POST /feedback to 4,096 bytes; a larger body is refused with 413 and can only be measured as a refusal; needs a published policy version whose JSON route accepts bodies up to 16,384 bytes, and a shop route that reads them
- note json-apache-inline-validation: overhead target not met at 50 requests per second: in-agent p95 1.387 ms (target 1 ms), p99 2.750 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note json-apache-inline-validation: overhead target not met at 250 requests per second: in-agent p95 1.551 ms (target 1 ms), p99 2.872 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note json-nginx-inline: overhead target not met at 50 requests per second: in-agent p95 1.474 ms (target 1 ms), p99 3.591 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note json-nginx-inline: overhead target not met at 250 requests per second: in-agent p95 1.084 ms (target 1 ms), p99 2.406 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- NOT_RUN json-nginx-inline-large: cannot run in this stack: internal/starter/starter.json limits the body of POST /orders and POST /feedback to 4,096 bytes; a larger body is refused with 413 and can only be measured as a refusal; needs a published policy version whose JSON route accepts bodies up to 16,384 bytes, and a shop route that reads them
- note json-nginx-inline-validation: overhead target not met at 50 requests per second: in-agent p95 1.331 ms (target 1 ms), p99 2.857 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note json-nginx-inline-validation: overhead target not met at 250 requests per second: in-agent p95 1.126 ms (target 1 ms), p99 2.788 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- NOT_RUN peak-200000: long profile without an explicit result file: the compose stack is a single machine with two agents; the upper target is defined for an isolated multi-node cluster; needs a passing 100,000 requests per second step, a controlled ramp and at least 15 minutes of steady measurement in an isolated multi-node cluster
- note response-apache-inline: overhead target not met at 250 requests per second: in-agent p95 0.860 ms (target 1 ms), p99 2.156 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- NOT_RUN scale-100000: long profile without an explicit result file: the compose stack is a single machine with two agents; the scale steps are defined for an isolated multi-node cluster; needs an isolated multi-node cluster (Helm profile), several generator hosts and an accepted previous step
- NOT_RUN scale-25000: long profile without an explicit result file: the compose stack is a single machine with two agents; the scale steps are defined for an isolated multi-node cluster; needs an isolated multi-node cluster (Helm profile), several generator hosts and an accepted previous step
- NOT_RUN scale-50000: long profile without an explicit result file: the compose stack is a single machine with two agents; the scale steps are defined for an isolated multi-node cluster; needs an isolated multi-node cluster (Helm profile), several generator hosts and an accepted previous step
- NOT_RUN search-apache-adapter: cannot run in this stack: deploy/apache/httpd.conf proxies only to the agent pool; the adapter is its own entry on the edge network and no upstream in Apache points at it; needs an upstream in Apache that proxies to adapter:8443 with the front certificate, in an isolated comparison stack
- note search-apache-inline-security: overhead target not met at 50 requests per second: in-agent p95 0.997 ms (target 1 ms), p99 2.571 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note search-apache-inline-security: overhead target not met at 250 requests per second: in-agent p95 0.994 ms (target 1 ms), p99 2.209 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- NOT_RUN search-apache-shop: cannot run in this stack: deploy/apache/httpd.conf has no route to the shop, the apache container is not on the origin network and the shop accepts only the client certificates of agent, adapter and tester; needs an isolated reference stack in which Apache holds an origin client certificate and a virtual host that proxies to shop:8443; it must never exist in the production profile
- NOT_RUN search-nginx-adapter: cannot run in this stack: deploy/nginx/conf.d/waf.conf proxies only to the agent pool; the adapter is its own entry on the edge network and no upstream in NGINX points at it; needs an upstream in NGINX that proxies to adapter:8443 with the front certificate, in an isolated comparison stack
- note search-nginx-inline: overhead target not met at 50 requests per second: in-agent p95 1.052 ms (target 1 ms), p99 2.833 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note search-nginx-inline: overhead target not met at 250 requests per second: in-agent p95 0.870 ms (target 1 ms), p99 2.340 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note search-nginx-inline-security: overhead target not met at 50 requests per second: in-agent p95 1.047 ms (target 1 ms), p99 2.167 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note search-nginx-inline-validation: overhead target not met at 50 requests per second: in-agent p95 1.000 ms (target 1 ms), p99 2.278 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note search-nginx-inline-validation: overhead target not met at 250 requests per second: in-agent p95 0.815 ms (target 1 ms), p99 2.250 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- NOT_RUN search-nginx-shop: cannot run in this stack: deploy/nginx/conf.d/waf.conf has no route to the shop, the nginx container is not on the origin network and the shop accepts only the client certificates of agent, adapter and tester; needs an isolated reference stack in which NGINX holds an origin client certificate and a virtual host that proxies to shop:8443; it must never exist in the production profile
- NOT_RUN soak: long profile without an explicit result file: the compose stack runs generator, entries, agents, shop, PostgreSQL and Valkey on one development machine; section 14.1 allows this profile only in an isolated environment with enough resources; needs a verified sustainable rate (the placeholder 5,500 per second is 65 percent of the first target and must be replaced by 60 to 70 percent of the verified rate), replica loss and policy updates during the run
- NOT_RUN surge-16900: long profile without an explicit result file: the compose stack runs generator, entries, agents, shop, PostgreSQL and Valkey on one development machine; section 14.1 allows this profile only in an isolated environment with enough resources; needs a passing first target in the same environment, then the surge step and a return to 8,450 requests per second with queue drain and error recovery recorded
- note upload-apache-inline: overhead target not met at 5 requests per second: in-agent p95 22.258 ms (target 1 ms), p99 39.375 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note upload-nginx-inline: overhead target not met at 5 requests per second: in-agent p95 24.000 ms (target 1 ms), p99 55.000 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- FAIL quality: false refusal rate 0.0344 percent (11 of 32000 legitimate samples) is above the target 0.0100 percent
- note quality: mode stack, split check, 32000 legitimate samples, 2400 labelled violations
