# Performance and quality run short-20261219T091506Z

- Short suite: FAIL
- Capacity: NOT_RUN
- Statement: Short suite FAIL, target capacity not verified.
- Started 2026-12-19T09:15:28Z, finished 2026-12-19T09:50:29Z, source version 0.0.0-dev+f394bbf

PASS means every condition has evidence in this directory. FAIL means a condition was broken. NOT_RUN means a measurement is missing; it is never a result.

## Profiles

| Profile | Tier | State | Reason |
|---|---|---|---|
| capacity-8450 | long | NOT_RUN | long profile without an explicit result file: the compose stack runs generator, entries, agents, shop, PostgreSQL and Valkey on one development machine; section 14.1 allows this profile only in an isolated environment with enough resources; needs a dedicated load generator host, an isolated network, agents sized for the rate and three repetitions of 30 minutes after warm-up (15,210,000 planned requests per repetition) |
| full-apache | short | FAIL | 50 requests per second, repetition 3: generator saturated: start lag above 5.000 ms for 12 of 750 iterations (p99 11.532 ms, maximum 51.878 ms) (and 1 more) |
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
| search-adapter-direct | short | FAIL | 50 requests per second, repetition 1: planned rate not reached: intended 50, started 50.0, completed 49.2 requests per second (and 3 more) |
| search-adapter-direct-refusals | short | FAIL | 50 requests per second, repetition 1: unexpected error rate 7.067 percent (0 errors and 53 unexpected answers in 750 requests), the limit is below 0.1 percent (and 5 more) |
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
| quality | short | PASS | 0 false refusals in 32000 legitimate samples: the 95 percent upper bound 0.0094 percent is within the target 0.0100 percent (a bound, not a proof of zero); 2400 of 2400 labelled violations caught |

## Measured steps

Rates are requests per second. The completed rate counts answers inside the measurement window. End-to-end percentiles come from the merged latency histograms of the repetitions; the in-agent overhead comes from the merged histogram deltas of all agents and repetitions.

| Profile | intended | started | completed | repetitions | dropped | errors | unexpected | wrong decisions | refusals at origin | end-to-end p50 ms | p95 ms | p99 ms | in-agent overhead p50 ms | p95 ms | p99 ms | agent CPU s per 1000 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| full-apache | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 1.325 | 4.917 | 40.625 | 0.770 | 2.378 | 8.250 | 2.0592 |
| full-nginx | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 1.199 | 3.433 | 9.338 | 0.772 | 1.978 | 5.658 | 1.7265 |
| full-nginx | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.679 | 1.271 | 2.835 | 0.426 | 0.860 | 1.469 | 0.7338 |
| json-apache-inline | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 1.219 | 2.228 | 5.446 | 0.825 | 1.242 | 2.625 | 1.4369 |
| json-apache-inline | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.975 | 3.428 | 11.532 | 0.639 | 1.700 | 4.229 | 1.2000 |
| json-apache-inline-validation | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 1.456 | 3.118 | 5.724 | 0.901 | 1.543 | 3.389 | 1.7756 |
| json-apache-inline-validation | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 1.188 | 3.398 | 6.495 | 0.708 | 1.580 | 3.959 | 1.2592 |
| json-nginx-inline | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 1.434 | 2.977 | 7.344 | 0.944 | 1.886 | 4.467 | 1.8949 |
| json-nginx-inline | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.921 | 2.095 | 7.060 | 0.602 | 1.160 | 3.255 | 1.0751 |
| json-nginx-inline-validation | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 1.394 | 2.787 | 6.312 | 0.951 | 1.825 | 4.000 | 1.9716 |
| json-nginx-inline-validation | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.899 | 1.770 | 3.453 | 0.599 | 1.044 | 2.169 | 0.9900 |
| json-origin-direct | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.252 | 0.869 | 3.437 | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN |
| json-origin-direct | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.114 | 0.601 | 3.734 | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN |
| response-apache-inline | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.822 | 1.611 | 3.763 | 0.433 | 0.887 | 2.625 | 1.1015 |
| response-apache-inline | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.555 | 1.169 | 2.820 | 0.263 | 0.487 | 1.045 | 0.5694 |
| response-nginx-inline | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.822 | 1.499 | 4.083 | 0.448 | 0.750 | 1.750 | 1.0645 |
| response-nginx-inline | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.494 | 1.094 | 2.211 | 0.267 | 0.565 | 1.479 | 0.6161 |
| search-adapter-direct | 50 | 50.0 | 49.2 | 1 | 0 | 0 | 0 | 0 | 0 | 1.700 | 162.500 | 355.769 | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN |
| search-adapter-direct-refusals | 50 | 50.0 | 50.0 | 1 | 0 | 0 | 53 | 39 | 53 | 961.538 | 8086.735 | 9617.347 | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN |
| search-apache-inline | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 1.045 | 1.808 | 3.056 | 0.613 | 0.961 | 1.750 | 1.1558 |
| search-apache-inline | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.670 | 1.505 | 3.685 | 0.380 | 0.726 | 1.380 | 0.7122 |
| search-apache-inline-security | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.974 | 1.742 | 4.062 | 0.584 | 0.968 | 1.778 | 1.1524 |
| search-apache-inline-security | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.681 | 1.523 | 3.500 | 0.388 | 0.742 | 1.380 | 0.7084 |
| search-apache-inline-validation | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 1.168 | 2.784 | 6.467 | 0.651 | 1.109 | 2.375 | 1.3754 |
| search-apache-inline-validation | 250 | 250.0 | 249.9 | 3 | 0 | 0 | 0 | 0 | 0 | 0.703 | 1.972 | 3.769 | 0.386 | 0.689 | 1.382 | 0.6930 |
| search-nginx-inline | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.940 | 1.588 | 3.417 | 0.597 | 0.962 | 2.000 | 1.2102 |
| search-nginx-inline | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.597 | 1.157 | 2.453 | 0.371 | 0.645 | 1.301 | 0.6683 |
| search-nginx-inline-security | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.940 | 1.641 | 3.500 | 0.594 | 0.985 | 1.929 | 1.2505 |
| search-nginx-inline-security | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.627 | 1.336 | 2.977 | 0.383 | 0.733 | 1.370 | 0.6929 |
| search-nginx-inline-validation | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.932 | 1.696 | 2.950 | 0.594 | 0.989 | 1.967 | 1.2804 |
| search-nginx-inline-validation | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.608 | 1.165 | 2.496 | 0.381 | 0.722 | 2.100 | 0.7175 |
| search-origin-direct | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.140 | 0.318 | 0.644 | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN |
| search-origin-direct | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.093 | 0.253 | 0.724 | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN |
| upload-apache-inline | 5 | 5.0 | 5.0 | 3 | 0 | 0 | 0 | 0 | 0 | 12.269 | 23.767 | 24.967 | 9.840 | 22.807 | 24.702 | 5.1588 |
| upload-nginx-inline | 5 | 5.0 | 5.0 | 3 | 0 | 0 | 0 | 0 | 0 | 11.506 | 23.348 | 24.955 | 10.506 | 22.685 | 24.685 | 4.6257 |

Environment of the first step: linux/arm64, arm64 implementer 0x61 part 0x000 variant 0x0, 8 cores, 7.7 GiB memory, go1.27.5, TLS TLS 1.3, TLS_AES_128_GCM_SHA256, 2 agents, rule version rev-1, external model calls off, external firewall writes unknown. Network: isolated compose networks of one host (edge, mesh, origin); generator, entries, agents and shop share the machine.

## Quality

Split check, mode stack, policy rev-1, digest sha256:f614f07358038177a0acdfdc87894341e3e9d8aa67f36d228f6e600b1a252b1b.

- Legitimate samples: 32000, wrongly refused: 0, without an answer: 0. False refusal rate 0.0000 percent, 95 percent upper bound 0.0094 percent, target 0.0100 percent.
- Labelled violations: 2400, caught: 2400, missed: 0.
- Unlabelled: 0, uncertain: 0, sent to a model: measured (delta of waf_review_samples_total{result="sent"} over all agents during the run), refusals reaching the origin: measured (origin counter delta of a pass that sent only the labelled violations).
- Method: Per class interval: Wilson score interval at 95 percent. False refusal bound: one-sided exact binomial (Clopper-Pearson) upper bound at 95 percent. Zero errors in N samples bound the rate at 1 - 0.05^(1/N); they do not prove a rate of zero. Zero errors in 29956 samples would be needed to bound the rate at the target.

| Class | Label | Samples | Caught | Missed | Wrongly refused | Rate | 95 percent interval |
|---|---|---:|---:|---:|---:|---:|---|
| contact_limit | legitimate  | 640 | 0 | 0 | 0 | 0.0000 | 0.0000 to 0.0060 |
| contact_plain | legitimate  | 4480 | 0 | 0 | 0 | 0.0000 | 0.0000 to 0.0009 |
| contact_unicode | legitimate  | 1280 | 0 | 0 | 0 | 0.0000 | 0.0000 to 0.0030 |
| order_limit | legitimate  | 960 | 0 | 0 | 0 | 0.0000 | 0.0000 to 0.0040 |
| order_plain | legitimate  | 4480 | 0 | 0 | 0 | 0.0000 | 0.0000 to 0.0009 |
| order_unicode | legitimate  | 1280 | 0 | 0 | 0 | 0.0000 | 0.0000 to 0.0030 |
| search_command_words | legitimate  | 1920 | 0 | 0 | 0 | 0.0000 | 0.0000 to 0.0020 |
| search_limit | legitimate  | 960 | 0 | 0 | 0 | 0.0000 | 0.0000 to 0.0040 |
| search_plain | legitimate  | 9600 | 0 | 0 | 0 | 0.0000 | 0.0000 to 0.0004 |
| search_symbols | legitimate  | 3840 | 0 | 0 | 0 | 0.0000 | 0.0000 to 0.0010 |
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
- FAIL full-apache: 50 requests per second, repetition 3: generator saturated: start lag above 5.000 ms for 12 of 750 iterations (p99 11.532 ms, maximum 51.878 ms)
- FAIL full-apache: required measurement missing: no steps at 250 requests per second
- note full-apache: overhead target not met at 50 requests per second: in-agent p95 2.378 ms (target 1 ms), p99 8.250 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note full-nginx: overhead target not met at 50 requests per second: in-agent p95 1.978 ms (target 1 ms), p99 5.658 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note json-apache-inline: overhead target not met at 50 requests per second: in-agent p95 1.242 ms (target 1 ms), p99 2.625 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note json-apache-inline: overhead target not met at 250 requests per second: in-agent p95 1.700 ms (target 1 ms), p99 4.229 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- NOT_RUN json-apache-inline-large: cannot run in this stack: internal/starter/starter.json limits the body of POST /orders and POST /feedback to 4,096 bytes; a larger body is refused with 413 and can only be measured as a refusal; needs a published policy version whose JSON route accepts bodies up to 16,384 bytes, and a shop route that reads them
- note json-apache-inline-validation: overhead target not met at 50 requests per second: in-agent p95 1.543 ms (target 1 ms), p99 3.389 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note json-apache-inline-validation: overhead target not met at 250 requests per second: in-agent p95 1.580 ms (target 1 ms), p99 3.959 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note json-nginx-inline: overhead target not met at 50 requests per second: in-agent p95 1.886 ms (target 1 ms), p99 4.467 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note json-nginx-inline: overhead target not met at 250 requests per second: in-agent p95 1.160 ms (target 1 ms), p99 3.255 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- NOT_RUN json-nginx-inline-large: cannot run in this stack: internal/starter/starter.json limits the body of POST /orders and POST /feedback to 4,096 bytes; a larger body is refused with 413 and can only be measured as a refusal; needs a published policy version whose JSON route accepts bodies up to 16,384 bytes, and a shop route that reads them
- note json-nginx-inline-validation: overhead target not met at 50 requests per second: in-agent p95 1.825 ms (target 1 ms), p99 4.000 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note json-nginx-inline-validation: overhead target not met at 250 requests per second: in-agent p95 1.044 ms (target 1 ms), p99 2.169 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- NOT_RUN peak-200000: long profile without an explicit result file: the compose stack is a single machine with two agents; the upper target is defined for an isolated multi-node cluster; needs a passing 100,000 requests per second step, a controlled ramp and at least 15 minutes of steady measurement in an isolated multi-node cluster
- note response-apache-inline: overhead target not met at 50 requests per second: in-agent p95 0.887 ms (target 1 ms), p99 2.625 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- NOT_RUN scale-100000: long profile without an explicit result file: the compose stack is a single machine with two agents; the scale steps are defined for an isolated multi-node cluster; needs an isolated multi-node cluster (Helm profile), several generator hosts and an accepted previous step
- NOT_RUN scale-25000: long profile without an explicit result file: the compose stack is a single machine with two agents; the scale steps are defined for an isolated multi-node cluster; needs an isolated multi-node cluster (Helm profile), several generator hosts and an accepted previous step
- NOT_RUN scale-50000: long profile without an explicit result file: the compose stack is a single machine with two agents; the scale steps are defined for an isolated multi-node cluster; needs an isolated multi-node cluster (Helm profile), several generator hosts and an accepted previous step
- FAIL search-adapter-direct: 50 requests per second, repetition 1: planned rate not reached: intended 50, started 50.0, completed 49.2 requests per second
- FAIL search-adapter-direct: 50 requests per second, repetition 1: generator saturated: start lag above 5.000 ms for 41 of 750 iterations (p99 75.280 ms, maximum 136.586 ms)
- FAIL search-adapter-direct: 1 repetition at 50 requests per second, 3 required (stopped at 50 requests per second after repetition 1: generator saturated: start lag above 5.000 ms for 41 of 750 iterations (p99 75.280 ms, maximum 136.586 ms); last rate without this problem: none)
- FAIL search-adapter-direct: required measurement missing: no steps at 250 requests per second
- FAIL search-adapter-direct-refusals: 50 requests per second, repetition 1: unexpected error rate 7.067 percent (0 errors and 53 unexpected answers in 750 requests), the limit is below 0.1 percent
- FAIL search-adapter-direct-refusals: 50 requests per second, repetition 1: wrong decision: 39 expected refusals were allowed
- FAIL search-adapter-direct-refusals: 50 requests per second, repetition 1: 53 refusals reached the origin (origin counter +761, 708 requests were expected to pass)
- FAIL search-adapter-direct-refusals: 50 requests per second, repetition 1: generator saturated: start lag above 5.000 ms for 366 of 750 iterations (p99 540.264 ms, maximum 635.511 ms)
- FAIL search-adapter-direct-refusals: 1 repetition at 50 requests per second, 3 required (stopped at 50 requests per second after repetition 1: generator saturated: start lag above 5.000 ms for 366 of 750 iterations (p99 540.264 ms, maximum 635.511 ms); last rate without this problem: none)
- FAIL search-adapter-direct-refusals: required measurement missing: no steps at 250 requests per second
- note search-adapter-direct-refusals: 50 requests per second, repetition 1: 373 answers arrived after the deadline of 1000 ms
- NOT_RUN search-apache-adapter: cannot run in this stack: deploy/apache/httpd.conf proxies only to the agent pool; the adapter is its own entry on the edge network and no upstream in Apache points at it; needs an upstream in Apache that proxies to adapter:8443 with the front certificate, in an isolated comparison stack
- note search-apache-inline-validation: overhead target not met at 50 requests per second: in-agent p95 1.109 ms (target 1 ms), p99 2.375 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- NOT_RUN search-apache-shop: cannot run in this stack: deploy/apache/httpd.conf has no route to the shop, the apache container is not on the origin network and the shop accepts only the client certificates of agent, adapter and tester; needs an isolated reference stack in which Apache holds an origin client certificate and a virtual host that proxies to shop:8443; it must never exist in the production profile
- NOT_RUN search-nginx-adapter: cannot run in this stack: deploy/nginx/conf.d/waf.conf proxies only to the agent pool; the adapter is its own entry on the edge network and no upstream in NGINX points at it; needs an upstream in NGINX that proxies to adapter:8443 with the front certificate, in an isolated comparison stack
- note search-nginx-inline-validation: overhead target not met at 250 requests per second: in-agent p95 0.722 ms (target 1 ms), p99 2.100 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- NOT_RUN search-nginx-shop: cannot run in this stack: deploy/nginx/conf.d/waf.conf has no route to the shop, the nginx container is not on the origin network and the shop accepts only the client certificates of agent, adapter and tester; needs an isolated reference stack in which NGINX holds an origin client certificate and a virtual host that proxies to shop:8443; it must never exist in the production profile
- NOT_RUN soak: long profile without an explicit result file: the compose stack runs generator, entries, agents, shop, PostgreSQL and Valkey on one development machine; section 14.1 allows this profile only in an isolated environment with enough resources; needs a verified sustainable rate (the placeholder 5,500 per second is 65 percent of the first target and must be replaced by 60 to 70 percent of the verified rate), replica loss and policy updates during the run
- NOT_RUN surge-16900: long profile without an explicit result file: the compose stack runs generator, entries, agents, shop, PostgreSQL and Valkey on one development machine; section 14.1 allows this profile only in an isolated environment with enough resources; needs a passing first target in the same environment, then the surge step and a return to 8,450 requests per second with queue drain and error recovery recorded
- note upload-apache-inline: overhead target not met at 5 requests per second: in-agent p95 22.807 ms (target 1 ms), p99 24.702 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note upload-nginx-inline: overhead target not met at 5 requests per second: in-agent p95 22.685 ms (target 1 ms), p99 24.685 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- PASS quality: 0 false refusals in 32000 legitimate samples: the 95 percent upper bound 0.0094 percent is within the target 0.0100 percent (a bound, not a proof of zero); 2400 of 2400 labelled violations caught
- note quality: mode stack, split check, 32000 legitimate samples, 2400 labelled violations
