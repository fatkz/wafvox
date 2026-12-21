# Performance and quality run short-20261221T094641Z

- Short suite: FAIL
- Capacity: NOT_RUN
- Statement: Short suite FAIL, target capacity not verified.
- Started 2026-12-21T09:47:16Z, finished 2026-12-21T10:25:48Z, source version 0.0.0-dev+027d9f7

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
| upload-apache-inline | short | FAIL | 5 requests per second, repetition 1: generator saturated: start lag above 5.000 ms for 1 of 75 iterations (p99 5.865 ms, maximum 5.865 ms) (and 1 more) |
| upload-nginx-inline | short | PASS |  |
| quality | short | PASS | 0 false refusals in 32000 legitimate samples: the 95 percent upper bound 0.0094 percent is within the target 0.0100 percent (a bound, not a proof of zero); 2400 of 2400 labelled violations caught |

## Measured steps

Rates are requests per second. The completed rate counts answers inside the measurement window. End-to-end percentiles come from the merged latency histograms of the repetitions; the in-agent overhead comes from the merged histogram deltas of all agents and repetitions.

| Profile | intended | started | completed | repetitions | dropped | errors | unexpected | wrong decisions | refusals at origin | end-to-end p50 ms | p95 ms | p99 ms | in-agent overhead p50 ms | p95 ms | p99 ms | agent CPU s per 1000 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| full-apache | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.871 | 3.009 | 7.656 | 0.148 | 1.526 | 3.733 | 1.1195 |
| full-apache | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.480 | 1.882 | 4.224 | 0.074 | 0.898 | 1.508 | 0.4821 |
| full-nginx | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.530 | 1.803 | 2.925 | 0.118 | 1.192 | 2.038 | 0.8627 |
| full-nginx | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.508 | 2.083 | 7.484 | 0.093 | 0.928 | 2.286 | 0.5681 |
| json-apache-inline | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.922 | 2.272 | 4.833 | 0.171 | 1.213 | 2.500 | 1.0626 |
| json-apache-inline | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.510 | 2.243 | 6.391 | 0.083 | 1.002 | 2.725 | 0.6480 |
| json-apache-inline-validation | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 1.014 | 3.531 | 9.659 | 0.143 | 1.431 | 3.778 | 1.1642 |
| json-apache-inline-validation | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.761 | 3.172 | 23.265 | 0.089 | 1.200 | 4.762 | 0.7314 |
| json-nginx-inline | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.827 | 2.408 | 8.125 | 0.171 | 1.298 | 3.714 | 1.3696 |
| json-nginx-inline | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.398 | 1.641 | 4.167 | 0.071 | 0.962 | 1.696 | 0.5678 |
| json-nginx-inline-validation | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.603 | 1.803 | 3.591 | 0.126 | 1.118 | 1.979 | 0.9592 |
| json-nginx-inline-validation | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.395 | 1.487 | 3.862 | 0.072 | 0.910 | 1.733 | 0.5607 |
| json-origin-direct | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.169 | 0.441 | 2.464 | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN |
| json-origin-direct | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.095 | 0.241 | 0.569 | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN |
| response-apache-inline | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.436 | 0.922 | 1.478 | 0.066 | 0.138 | 0.197 | 0.4041 |
| response-apache-inline | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.296 | 0.833 | 2.250 | 0.041 | 0.104 | 0.200 | 0.2688 |
| response-nginx-inline | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.382 | 0.773 | 1.344 | 0.066 | 0.142 | 0.247 | 0.4253 |
| response-nginx-inline | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.277 | 0.728 | 2.368 | 0.042 | 0.118 | 0.241 | 0.2965 |
| search-adapter-direct | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.987 | 2.241 | 4.958 | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN |
| search-adapter-direct | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.783 | 2.338 | 6.431 | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN |
| search-adapter-direct-refusals | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 1.027 | 2.496 | 5.855 | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN |
| search-adapter-direct-refusals | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.789 | 2.352 | 5.350 | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN |
| search-apache-inline | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.663 | 1.909 | 2.985 | 0.125 | 1.099 | 2.625 | 0.9100 |
| search-apache-inline | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.435 | 1.370 | 3.555 | 0.072 | 0.636 | 1.142 | 0.4922 |
| search-apache-inline-security | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.592 | 1.491 | 2.687 | 0.111 | 0.946 | 1.679 | 0.7626 |
| search-apache-inline-security | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.388 | 1.063 | 2.092 | 0.055 | 0.659 | 0.997 | 0.4005 |
| search-apache-inline-validation | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.904 | 2.482 | 6.058 | 0.135 | 0.973 | 2.222 | 0.9719 |
| search-apache-inline-validation | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.744 | 2.896 | 7.396 | 0.135 | 0.976 | 2.227 | 0.7340 |
| search-nginx-inline | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.694 | 1.809 | 3.433 | 0.141 | 0.985 | 2.286 | 1.0249 |
| search-nginx-inline | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.448 | 1.635 | 4.931 | 0.077 | 0.713 | 1.472 | 0.5451 |
| search-nginx-inline-security | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.665 | 1.789 | 3.974 | 0.142 | 1.159 | 2.462 | 0.9654 |
| search-nginx-inline-security | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.435 | 1.395 | 3.302 | 0.077 | 0.840 | 1.485 | 0.5282 |
| search-nginx-inline-validation | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.605 | 1.495 | 3.773 | 0.122 | 0.904 | 2.071 | 0.8453 |
| search-nginx-inline-validation | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.442 | 1.584 | 3.801 | 0.077 | 0.736 | 1.726 | 0.5966 |
| search-origin-direct | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.167 | 0.511 | 1.977 | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN |
| search-origin-direct | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.096 | 0.482 | 2.430 | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN |
| upload-apache-inline | 5 | 5.0 | 5.0 | 1 | 0 | 0 | 0 | 0 | 0 | 15.227 | 72.500 | 137.500 | 12.581 | 48.214 | 115.000 | 8.7398 |
| upload-nginx-inline | 5 | 5.0 | 5.0 | 3 | 0 | 0 | 0 | 0 | 0 | 11.267 | 23.348 | 24.955 | 10.181 | 22.685 | 24.685 | 3.2678 |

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
- note full-apache: overhead target not met at 50 requests per second: in-agent p95 1.526 ms (target 1 ms), p99 3.733 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note full-nginx: overhead target not met at 50 requests per second: in-agent p95 1.192 ms (target 1 ms), p99 2.038 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note full-nginx: overhead target not met at 250 requests per second: in-agent p95 0.928 ms (target 1 ms), p99 2.286 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note json-apache-inline: overhead target not met at 50 requests per second: in-agent p95 1.213 ms (target 1 ms), p99 2.500 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note json-apache-inline: overhead target not met at 250 requests per second: in-agent p95 1.002 ms (target 1 ms), p99 2.725 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- NOT_RUN json-apache-inline-large: cannot run in this stack: internal/starter/starter.json limits the body of POST /orders and POST /feedback to 4,096 bytes; a larger body is refused with 413 and can only be measured as a refusal; needs a published policy version whose JSON route accepts bodies up to 16,384 bytes, and a shop route that reads them
- note json-apache-inline-validation: overhead target not met at 50 requests per second: in-agent p95 1.431 ms (target 1 ms), p99 3.778 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note json-apache-inline-validation: overhead target not met at 250 requests per second: in-agent p95 1.200 ms (target 1 ms), p99 4.762 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note json-nginx-inline: overhead target not met at 50 requests per second: in-agent p95 1.298 ms (target 1 ms), p99 3.714 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- NOT_RUN json-nginx-inline-large: cannot run in this stack: internal/starter/starter.json limits the body of POST /orders and POST /feedback to 4,096 bytes; a larger body is refused with 413 and can only be measured as a refusal; needs a published policy version whose JSON route accepts bodies up to 16,384 bytes, and a shop route that reads them
- note json-nginx-inline-validation: overhead target not met at 50 requests per second: in-agent p95 1.118 ms (target 1 ms), p99 1.979 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- NOT_RUN peak-200000: long profile without an explicit result file: the compose stack is a single machine with two agents; the upper target is defined for an isolated multi-node cluster; needs a passing 100,000 requests per second step, a controlled ramp and at least 15 minutes of steady measurement in an isolated multi-node cluster
- NOT_RUN scale-100000: long profile without an explicit result file: the compose stack is a single machine with two agents; the scale steps are defined for an isolated multi-node cluster; needs an isolated multi-node cluster (Helm profile), several generator hosts and an accepted previous step
- NOT_RUN scale-25000: long profile without an explicit result file: the compose stack is a single machine with two agents; the scale steps are defined for an isolated multi-node cluster; needs an isolated multi-node cluster (Helm profile), several generator hosts and an accepted previous step
- NOT_RUN scale-50000: long profile without an explicit result file: the compose stack is a single machine with two agents; the scale steps are defined for an isolated multi-node cluster; needs an isolated multi-node cluster (Helm profile), several generator hosts and an accepted previous step
- NOT_RUN search-apache-adapter: cannot run in this stack: deploy/apache/httpd.conf proxies only to the agent pool; the adapter is its own entry on the edge network and no upstream in Apache points at it; needs an upstream in Apache that proxies to adapter:8443 with the front certificate, in an isolated comparison stack
- note search-apache-inline: overhead target not met at 50 requests per second: in-agent p95 1.099 ms (target 1 ms), p99 2.625 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note search-apache-inline-validation: overhead target not met at 50 requests per second: in-agent p95 0.973 ms (target 1 ms), p99 2.222 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note search-apache-inline-validation: overhead target not met at 250 requests per second: in-agent p95 0.976 ms (target 1 ms), p99 2.227 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- NOT_RUN search-apache-shop: cannot run in this stack: deploy/apache/httpd.conf has no route to the shop, the apache container is not on the origin network and the shop accepts only the client certificates of agent, adapter and tester; needs an isolated reference stack in which Apache holds an origin client certificate and a virtual host that proxies to shop:8443; it must never exist in the production profile
- NOT_RUN search-nginx-adapter: cannot run in this stack: deploy/nginx/conf.d/waf.conf proxies only to the agent pool; the adapter is its own entry on the edge network and no upstream in NGINX points at it; needs an upstream in NGINX that proxies to adapter:8443 with the front certificate, in an isolated comparison stack
- note search-nginx-inline: overhead target not met at 50 requests per second: in-agent p95 0.985 ms (target 1 ms), p99 2.286 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note search-nginx-inline-security: overhead target not met at 50 requests per second: in-agent p95 1.159 ms (target 1 ms), p99 2.462 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note search-nginx-inline-validation: overhead target not met at 50 requests per second: in-agent p95 0.904 ms (target 1 ms), p99 2.071 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- NOT_RUN search-nginx-shop: cannot run in this stack: deploy/nginx/conf.d/waf.conf has no route to the shop, the nginx container is not on the origin network and the shop accepts only the client certificates of agent, adapter and tester; needs an isolated reference stack in which NGINX holds an origin client certificate and a virtual host that proxies to shop:8443; it must never exist in the production profile
- NOT_RUN soak: long profile without an explicit result file: the compose stack runs generator, entries, agents, shop, PostgreSQL and Valkey on one development machine; section 14.1 allows this profile only in an isolated environment with enough resources; needs a verified sustainable rate (the placeholder 5,500 per second is 65 percent of the first target and must be replaced by 60 to 70 percent of the verified rate), replica loss and policy updates during the run
- NOT_RUN surge-16900: long profile without an explicit result file: the compose stack runs generator, entries, agents, shop, PostgreSQL and Valkey on one development machine; section 14.1 allows this profile only in an isolated environment with enough resources; needs a passing first target in the same environment, then the surge step and a return to 8,450 requests per second with queue drain and error recovery recorded
- FAIL upload-apache-inline: 5 requests per second, repetition 1: generator saturated: start lag above 5.000 ms for 1 of 75 iterations (p99 5.865 ms, maximum 5.865 ms)
- FAIL upload-apache-inline: 1 repetition at 5 requests per second, 3 required (stopped at 5 requests per second after repetition 1: generator saturated: start lag above 5.000 ms for 1 of 75 iterations (p99 5.865 ms, maximum 5.865 ms); last rate without this problem: none)
- note upload-apache-inline: overhead target not met at 5 requests per second: in-agent p95 48.214 ms (target 1 ms), p99 115.000 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note upload-nginx-inline: overhead target not met at 5 requests per second: in-agent p95 22.685 ms (target 1 ms), p99 24.685 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- PASS quality: 0 false refusals in 32000 legitimate samples: the 95 percent upper bound 0.0094 percent is within the target 0.0100 percent (a bound, not a proof of zero); 2400 of 2400 labelled violations caught
- note quality: mode stack, split check, 32000 legitimate samples, 2400 labelled violations
