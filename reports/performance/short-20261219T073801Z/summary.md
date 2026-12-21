# Performance and quality run short-20261219T073801Z

- Short suite: FAIL
- Capacity: NOT_RUN
- Statement: Short suite FAIL, target capacity not verified.
- Started 2026-12-19T07:38:07Z, finished 2026-12-19T08:13:07Z, source version 0.0.0-dev+a9cadff

PASS means every condition has evidence in this directory. FAIL means a condition was broken. NOT_RUN means a measurement is missing; it is never a result.

## Profiles

| Profile | Tier | State | Reason |
|---|---|---|---|
| capacity-8450 | long | NOT_RUN | long profile without an explicit result file: the compose stack runs generator, entries, agents, shop, PostgreSQL and Valkey on one development machine; section 14.1 allows this profile only in an isolated environment with enough resources; needs a dedicated load generator host, an isolated network, agents sized for the rate and three repetitions of 30 minutes after warm-up (15,210,000 planned requests per repetition) |
| full-apache | short | PASS |  |
| full-nginx | short | PASS |  |
| json-apache-inline | short | FAIL | 50 requests per second, repetition 3: generator saturated: start lag above 5.000 ms for 8 of 750 iterations (p99 5.146 ms, maximum 36.615 ms) (and 1 more) |
| json-apache-inline-large | short | NOT_RUN | cannot run in this stack: internal/starter/starter.json limits the body of POST /orders and POST /feedback to 4,096 bytes; a larger body is refused with 413 and can only be measured as a refusal; needs a published policy version whose JSON route accepts bodies up to 16,384 bytes, and a shop route that reads them |
| json-apache-inline-validation | short | FAIL | 250 requests per second, repetition 2: unexpected error rate 2.827 percent (106 errors and 0 unexpected answers in 3750 requests), the limit is below 0.1 percent (and 3 more) |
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
| search-nginx-inline-validation | short | FAIL | 50 requests per second, repetition 1: generator saturated: start lag above 5.000 ms for 11 of 750 iterations (p99 6.471 ms, maximum 61.488 ms) (and 2 more) |
| search-nginx-shop | short | NOT_RUN | cannot run in this stack: deploy/nginx/conf.d/waf.conf has no route to the shop, the nginx container is not on the origin network and the shop accepts only the client certificates of agent, adapter and tester; needs an isolated reference stack in which NGINX holds an origin client certificate and a virtual host that proxies to shop:8443; it must never exist in the production profile |
| search-origin-direct | short | FAIL | 50 requests per second, repetition 2: generator saturated: start lag above 5.000 ms for 8 of 750 iterations (p99 5.793 ms, maximum 47.497 ms) (and 2 more) |
| soak | long | NOT_RUN | long profile without an explicit result file: the compose stack runs generator, entries, agents, shop, PostgreSQL and Valkey on one development machine; section 14.1 allows this profile only in an isolated environment with enough resources; needs a verified sustainable rate (the placeholder 5,500 per second is 65 percent of the first target and must be replaced by 60 to 70 percent of the verified rate), replica loss and policy updates during the run |
| surge-16900 | long | NOT_RUN | long profile without an explicit result file: the compose stack runs generator, entries, agents, shop, PostgreSQL and Valkey on one development machine; section 14.1 allows this profile only in an isolated environment with enough resources; needs a passing first target in the same environment, then the surge step and a return to 8,450 requests per second with queue drain and error recovery recorded |
| upload-apache-inline | short | PASS |  |
| upload-nginx-inline | short | PASS |  |
| quality | short | PASS | 0 false refusals in 32000 legitimate samples: the 95 percent upper bound 0.0094 percent is within the target 0.0100 percent (a bound, not a proof of zero); 2400 of 2400 labelled violations caught |

## Measured steps

Rates are requests per second. The completed rate counts answers inside the measurement window. End-to-end percentiles come from the merged latency histograms of the repetitions; the in-agent overhead comes from the merged histogram deltas of all agents and repetitions.

| Profile | intended | started | completed | repetitions | dropped | errors | unexpected | wrong decisions | refusals at origin | end-to-end p50 ms | p95 ms | p99 ms | in-agent overhead p50 ms | p95 ms | p99 ms | agent CPU s per 1000 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| full-apache | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 1.637 | 6.117 | 19.474 | 0.845 | 2.450 | 6.364 | 1.6942 |
| full-apache | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 1.287 | 5.770 | 14.629 | 0.682 | 1.898 | 4.623 | 1.1884 |
| full-nginx | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 1.356 | 3.170 | 7.375 | 0.803 | 1.893 | 4.538 | 1.5730 |
| full-nginx | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 1.046 | 3.862 | 13.186 | 0.615 | 1.705 | 4.049 | 1.1030 |
| json-apache-inline | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 1.683 | 4.650 | 23.214 | 0.954 | 2.300 | 8.333 | 1.9805 |
| json-apache-inline-validation | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 1.829 | 4.922 | 9.750 | 0.959 | 2.117 | 4.286 | 1.8911 |
| json-apache-inline-validation | 250 | 250.0 | 246.2 | 2 | 0 | 106 | 0 | 0 | 0 | 2.503 | 292.647 | 971.435 | 1.052 | 13.956 | 83.656 | 2.3200 |
| json-nginx-inline | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 1.880 | 5.918 | 17.083 | 1.158 | 3.616 | 8.125 | 2.5865 |
| json-nginx-inline | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 1.264 | 4.328 | 18.173 | 0.782 | 1.914 | 4.950 | 1.3613 |
| json-nginx-inline-validation | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 1.653 | 3.480 | 8.393 | 0.975 | 2.125 | 4.111 | 1.9339 |
| json-nginx-inline-validation | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 1.128 | 3.562 | 7.397 | 0.720 | 1.747 | 3.277 | 1.2086 |
| json-origin-direct | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.213 | 0.439 | 1.125 | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN |
| json-origin-direct | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.128 | 0.459 | 2.805 | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN |
| response-apache-inline | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.895 | 1.511 | 3.679 | 0.430 | 0.728 | 1.625 | 0.9305 |
| response-apache-inline | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.629 | 2.214 | 4.205 | 0.288 | 0.636 | 1.072 | 0.5926 |
| response-nginx-inline | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.817 | 1.467 | 3.500 | 0.410 | 0.669 | 1.450 | 0.8771 |
| response-nginx-inline | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.593 | 2.376 | 5.826 | 0.294 | 0.688 | 1.556 | 0.6362 |
| search-adapter-direct | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 1.639 | 3.567 | 7.311 | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN |
| search-adapter-direct | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 1.064 | 3.709 | 7.969 | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN |
| search-adapter-direct-refusals | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 1.297 | 2.445 | 5.583 | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN |
| search-adapter-direct-refusals | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.972 | 3.176 | 6.025 | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN |
| search-apache-inline | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 1.194 | 2.229 | 4.864 | 0.649 | 1.182 | 3.273 | 1.3452 |
| search-apache-inline | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.792 | 2.684 | 5.983 | 0.432 | 0.915 | 1.714 | 0.7814 |
| search-apache-inline-security | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 1.107 | 1.916 | 3.719 | 0.609 | 0.988 | 1.870 | 1.1409 |
| search-apache-inline-security | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.812 | 2.543 | 5.539 | 0.453 | 0.968 | 2.054 | 0.7949 |
| search-apache-inline-validation | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 1.216 | 2.997 | 5.481 | 0.603 | 0.998 | 2.222 | 1.1716 |
| search-apache-inline-validation | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.952 | 4.746 | 11.679 | 0.446 | 1.221 | 3.078 | 0.8599 |
| search-nginx-inline | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.967 | 1.790 | 3.650 | 0.559 | 0.963 | 1.625 | 1.0885 |
| search-nginx-inline | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.676 | 2.569 | 5.116 | 0.395 | 0.931 | 1.844 | 0.7545 |
| search-nginx-inline-security | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.975 | 1.767 | 3.409 | 0.567 | 0.977 | 1.682 | 1.0939 |
| search-nginx-inline-security | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.693 | 2.522 | 8.220 | 0.406 | 0.958 | 2.447 | 0.7682 |
| search-nginx-inline-validation | 50 | 50.0 | 50.0 | 1 | 0 | 0 | 0 | 0 | 0 | 1.084 | 9.219 | 71.875 | 0.606 | 3.687 | 17.500 | 1.9981 |
| search-origin-direct | 50 | 50.0 | 50.0 | 2 | 0 | 0 | 0 | 0 | 0 | 0.182 | 0.525 | 6.500 | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN |
| upload-apache-inline | 5 | 5.0 | 5.0 | 3 | 0 | 0 | 0 | 0 | 0 | 12.139 | 24.110 | 43.750 | 9.781 | 23.143 | 57.500 | 5.3001 |
| upload-nginx-inline | 5 | 5.0 | 5.0 | 3 | 0 | 0 | 0 | 0 | 0 | 9.788 | 21.300 | 24.900 | 8.932 | 19.250 | 24.650 | 3.9714 |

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
- note full-apache: overhead target not met at 50 requests per second: in-agent p95 2.450 ms (target 1 ms), p99 6.364 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note full-apache: overhead target not met at 250 requests per second: in-agent p95 1.898 ms (target 1 ms), p99 4.623 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note full-nginx: overhead target not met at 50 requests per second: in-agent p95 1.893 ms (target 1 ms), p99 4.538 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note full-nginx: overhead target not met at 250 requests per second: in-agent p95 1.705 ms (target 1 ms), p99 4.049 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- FAIL json-apache-inline: 50 requests per second, repetition 3: generator saturated: start lag above 5.000 ms for 8 of 750 iterations (p99 5.146 ms, maximum 36.615 ms)
- FAIL json-apache-inline: required measurement missing: no steps at 250 requests per second
- note json-apache-inline: overhead target not met at 50 requests per second: in-agent p95 2.300 ms (target 1 ms), p99 8.333 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- NOT_RUN json-apache-inline-large: cannot run in this stack: internal/starter/starter.json limits the body of POST /orders and POST /feedback to 4,096 bytes; a larger body is refused with 413 and can only be measured as a refusal; needs a published policy version whose JSON route accepts bodies up to 16,384 bytes, and a shop route that reads them
- FAIL json-apache-inline-validation: 250 requests per second, repetition 2: unexpected error rate 2.827 percent (106 errors and 0 unexpected answers in 3750 requests), the limit is below 0.1 percent
- FAIL json-apache-inline-validation: 250 requests per second, repetition 2: planned rate not reached: intended 250, started 250.0, completed 242.9 requests per second
- FAIL json-apache-inline-validation: 250 requests per second, repetition 2: generator saturated: start lag above 5.000 ms for 457 of 3750 iterations (p99 91.229 ms, maximum 189.360 ms)
- FAIL json-apache-inline-validation: 2 repetitions at 250 requests per second, 3 required (stopped at 250 requests per second after repetition 2: generator saturated: start lag above 5.000 ms for 457 of 3750 iterations (p99 91.229 ms, maximum 189.360 ms); last rate without this problem: 50 requests per second)
- note json-apache-inline-validation: overhead target not met at 50 requests per second: in-agent p95 2.117 ms (target 1 ms), p99 4.286 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note json-apache-inline-validation: 250 requests per second, repetition 2: 62 answers arrived after the deadline of 1000 ms
- note json-apache-inline-validation: overhead target not met at 250 requests per second: in-agent p95 13.956 ms (target 1 ms), p99 83.656 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note json-nginx-inline: overhead target not met at 50 requests per second: in-agent p95 3.616 ms (target 1 ms), p99 8.125 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note json-nginx-inline: overhead target not met at 250 requests per second: in-agent p95 1.914 ms (target 1 ms), p99 4.950 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- NOT_RUN json-nginx-inline-large: cannot run in this stack: internal/starter/starter.json limits the body of POST /orders and POST /feedback to 4,096 bytes; a larger body is refused with 413 and can only be measured as a refusal; needs a published policy version whose JSON route accepts bodies up to 16,384 bytes, and a shop route that reads them
- note json-nginx-inline-validation: overhead target not met at 50 requests per second: in-agent p95 2.125 ms (target 1 ms), p99 4.111 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note json-nginx-inline-validation: overhead target not met at 250 requests per second: in-agent p95 1.747 ms (target 1 ms), p99 3.277 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- NOT_RUN peak-200000: long profile without an explicit result file: the compose stack is a single machine with two agents; the upper target is defined for an isolated multi-node cluster; needs a passing 100,000 requests per second step, a controlled ramp and at least 15 minutes of steady measurement in an isolated multi-node cluster
- NOT_RUN scale-100000: long profile without an explicit result file: the compose stack is a single machine with two agents; the scale steps are defined for an isolated multi-node cluster; needs an isolated multi-node cluster (Helm profile), several generator hosts and an accepted previous step
- NOT_RUN scale-25000: long profile without an explicit result file: the compose stack is a single machine with two agents; the scale steps are defined for an isolated multi-node cluster; needs an isolated multi-node cluster (Helm profile), several generator hosts and an accepted previous step
- NOT_RUN scale-50000: long profile without an explicit result file: the compose stack is a single machine with two agents; the scale steps are defined for an isolated multi-node cluster; needs an isolated multi-node cluster (Helm profile), several generator hosts and an accepted previous step
- NOT_RUN search-apache-adapter: cannot run in this stack: deploy/apache/httpd.conf proxies only to the agent pool; the adapter is its own entry on the edge network and no upstream in Apache points at it; needs an upstream in Apache that proxies to adapter:8443 with the front certificate, in an isolated comparison stack
- note search-apache-inline: overhead target not met at 50 requests per second: in-agent p95 1.182 ms (target 1 ms), p99 3.273 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note search-apache-inline-security: overhead target not met at 250 requests per second: in-agent p95 0.968 ms (target 1 ms), p99 2.054 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note search-apache-inline-validation: overhead target not met at 50 requests per second: in-agent p95 0.998 ms (target 1 ms), p99 2.222 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note search-apache-inline-validation: overhead target not met at 250 requests per second: in-agent p95 1.221 ms (target 1 ms), p99 3.078 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- NOT_RUN search-apache-shop: cannot run in this stack: deploy/apache/httpd.conf has no route to the shop, the apache container is not on the origin network and the shop accepts only the client certificates of agent, adapter and tester; needs an isolated reference stack in which Apache holds an origin client certificate and a virtual host that proxies to shop:8443; it must never exist in the production profile
- NOT_RUN search-nginx-adapter: cannot run in this stack: deploy/nginx/conf.d/waf.conf proxies only to the agent pool; the adapter is its own entry on the edge network and no upstream in NGINX points at it; needs an upstream in NGINX that proxies to adapter:8443 with the front certificate, in an isolated comparison stack
- note search-nginx-inline-security: overhead target not met at 250 requests per second: in-agent p95 0.958 ms (target 1 ms), p99 2.447 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- FAIL search-nginx-inline-validation: 50 requests per second, repetition 1: generator saturated: start lag above 5.000 ms for 11 of 750 iterations (p99 6.471 ms, maximum 61.488 ms)
- FAIL search-nginx-inline-validation: 1 repetition at 50 requests per second, 3 required (stopped at 50 requests per second after repetition 1: generator saturated: start lag above 5.000 ms for 11 of 750 iterations (p99 6.471 ms, maximum 61.488 ms); last rate without this problem: none)
- FAIL search-nginx-inline-validation: required measurement missing: no steps at 250 requests per second
- note search-nginx-inline-validation: overhead target not met at 50 requests per second: in-agent p95 3.687 ms (target 1 ms), p99 17.500 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- NOT_RUN search-nginx-shop: cannot run in this stack: deploy/nginx/conf.d/waf.conf has no route to the shop, the nginx container is not on the origin network and the shop accepts only the client certificates of agent, adapter and tester; needs an isolated reference stack in which NGINX holds an origin client certificate and a virtual host that proxies to shop:8443; it must never exist in the production profile
- FAIL search-origin-direct: 50 requests per second, repetition 2: generator saturated: start lag above 5.000 ms for 8 of 750 iterations (p99 5.793 ms, maximum 47.497 ms)
- FAIL search-origin-direct: 2 repetitions at 50 requests per second, 3 required (stopped at 50 requests per second after repetition 2: generator saturated: start lag above 5.000 ms for 8 of 750 iterations (p99 5.793 ms, maximum 47.497 ms); last rate without this problem: none)
- FAIL search-origin-direct: required measurement missing: no steps at 250 requests per second
- NOT_RUN soak: long profile without an explicit result file: the compose stack runs generator, entries, agents, shop, PostgreSQL and Valkey on one development machine; section 14.1 allows this profile only in an isolated environment with enough resources; needs a verified sustainable rate (the placeholder 5,500 per second is 65 percent of the first target and must be replaced by 60 to 70 percent of the verified rate), replica loss and policy updates during the run
- NOT_RUN surge-16900: long profile without an explicit result file: the compose stack runs generator, entries, agents, shop, PostgreSQL and Valkey on one development machine; section 14.1 allows this profile only in an isolated environment with enough resources; needs a passing first target in the same environment, then the surge step and a return to 8,450 requests per second with queue drain and error recovery recorded
- note upload-apache-inline: overhead target not met at 5 requests per second: in-agent p95 23.143 ms (target 1 ms), p99 57.500 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note upload-nginx-inline: overhead target not met at 5 requests per second: in-agent p95 19.250 ms (target 1 ms), p99 24.650 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- PASS quality: 0 false refusals in 32000 legitimate samples: the 95 percent upper bound 0.0094 percent is within the target 0.0100 percent (a bound, not a proof of zero); 2400 of 2400 labelled violations caught
- note quality: mode stack, split check, 32000 legitimate samples, 2400 labelled violations
