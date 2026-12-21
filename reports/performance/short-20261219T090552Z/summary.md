# Performance and quality run short-20261219T090552Z

- Short suite: FAIL
- Capacity: NOT_RUN
- Statement: Short suite FAIL, target capacity not verified.
- Started 2026-12-19T09:05:54Z, finished 2026-12-19T09:12:12Z, source version 0.0.0-dev+f394bbf

PASS means every condition has evidence in this directory. FAIL means a condition was broken. NOT_RUN means a measurement is missing; it is never a result.

## Profiles

| Profile | Tier | State | Reason |
|---|---|---|---|
| capacity-8450 | long | NOT_RUN | long profile without an explicit result file: the compose stack runs generator, entries, agents, shop, PostgreSQL and Valkey on one development machine; section 14.1 allows this profile only in an isolated environment with enough resources; needs a dedicated load generator host, an isolated network, agents sized for the rate and three repetitions of 30 minutes after warm-up (15,210,000 planned requests per repetition) |
| full-apache | short | NOT_RUN | required measurement missing: no result file full-apache.json |
| full-nginx | short | NOT_RUN | required measurement missing: no result file full-nginx.json |
| json-apache-inline | short | PASS |  |
| json-apache-inline-large | short | NOT_RUN | cannot run in this stack: internal/starter/starter.json limits the body of POST /orders and POST /feedback to 4,096 bytes; a larger body is refused with 413 and can only be measured as a refusal; needs a published policy version whose JSON route accepts bodies up to 16,384 bytes, and a shop route that reads them |
| json-apache-inline-validation | short | NOT_RUN | required measurement missing: no result file json-apache-inline-validation.json |
| json-nginx-inline | short | FAIL | 250 requests per second, repetition 1: generator saturated: start lag above 5.000 ms for 310 of 3750 iterations (p99 178.136 ms, maximum 238.431 ms) (and 1 more) |
| json-nginx-inline-large | short | NOT_RUN | cannot run in this stack: internal/starter/starter.json limits the body of POST /orders and POST /feedback to 4,096 bytes; a larger body is refused with 413 and can only be measured as a refusal; needs a published policy version whose JSON route accepts bodies up to 16,384 bytes, and a shop route that reads them |
| json-nginx-inline-validation | short | NOT_RUN | required measurement missing: no result file json-nginx-inline-validation.json |
| json-origin-direct | short | NOT_RUN | required measurement missing: no result file json-origin-direct.json |
| peak-200000 | long | NOT_RUN | long profile without an explicit result file: the compose stack is a single machine with two agents; the upper target is defined for an isolated multi-node cluster; needs a passing 100,000 requests per second step, a controlled ramp and at least 15 minutes of steady measurement in an isolated multi-node cluster |
| response-apache-inline | short | NOT_RUN | required measurement missing: no result file response-apache-inline.json |
| response-nginx-inline | short | NOT_RUN | required measurement missing: no result file response-nginx-inline.json |
| scale-100000 | long | NOT_RUN | long profile without an explicit result file: the compose stack is a single machine with two agents; the scale steps are defined for an isolated multi-node cluster; needs an isolated multi-node cluster (Helm profile), several generator hosts and an accepted previous step |
| scale-25000 | long | NOT_RUN | long profile without an explicit result file: the compose stack is a single machine with two agents; the scale steps are defined for an isolated multi-node cluster; needs an isolated multi-node cluster (Helm profile), several generator hosts and an accepted previous step |
| scale-50000 | long | NOT_RUN | long profile without an explicit result file: the compose stack is a single machine with two agents; the scale steps are defined for an isolated multi-node cluster; needs an isolated multi-node cluster (Helm profile), several generator hosts and an accepted previous step |
| search-adapter-direct | short | NOT_RUN | required measurement missing: no result file search-adapter-direct.json |
| search-adapter-direct-refusals | short | NOT_RUN | required measurement missing: no result file search-adapter-direct-refusals.json |
| search-apache-adapter | short | NOT_RUN | cannot run in this stack: deploy/apache/httpd.conf proxies only to the agent pool; the adapter is its own entry on the edge network and no upstream in Apache points at it; needs an upstream in Apache that proxies to adapter:8443 with the front certificate, in an isolated comparison stack |
| search-apache-inline | short | FAIL | 250 requests per second, repetition 1: generator saturated: start lag above 5.000 ms for 377 of 3750 iterations (p99 174.574 ms, maximum 272.028 ms) (and 1 more) |
| search-apache-inline-security | short | NOT_RUN | required measurement missing: no result file search-apache-inline-security.json |
| search-apache-inline-validation | short | NOT_RUN | required measurement missing: no result file search-apache-inline-validation.json |
| search-apache-shop | short | NOT_RUN | cannot run in this stack: deploy/apache/httpd.conf has no route to the shop, the apache container is not on the origin network and the shop accepts only the client certificates of agent, adapter and tester; needs an isolated reference stack in which Apache holds an origin client certificate and a virtual host that proxies to shop:8443; it must never exist in the production profile |
| search-nginx-adapter | short | NOT_RUN | cannot run in this stack: deploy/nginx/conf.d/waf.conf proxies only to the agent pool; the adapter is its own entry on the edge network and no upstream in NGINX points at it; needs an upstream in NGINX that proxies to adapter:8443 with the front certificate, in an isolated comparison stack |
| search-nginx-inline | short | PASS |  |
| search-nginx-inline-security | short | NOT_RUN | required measurement missing: no result file search-nginx-inline-security.json |
| search-nginx-inline-validation | short | NOT_RUN | required measurement missing: no result file search-nginx-inline-validation.json |
| search-nginx-shop | short | NOT_RUN | cannot run in this stack: deploy/nginx/conf.d/waf.conf has no route to the shop, the nginx container is not on the origin network and the shop accepts only the client certificates of agent, adapter and tester; needs an isolated reference stack in which NGINX holds an origin client certificate and a virtual host that proxies to shop:8443; it must never exist in the production profile |
| search-origin-direct | short | NOT_RUN | required measurement missing: no result file search-origin-direct.json |
| soak | long | NOT_RUN | long profile without an explicit result file: the compose stack runs generator, entries, agents, shop, PostgreSQL and Valkey on one development machine; section 14.1 allows this profile only in an isolated environment with enough resources; needs a verified sustainable rate (the placeholder 5,500 per second is 65 percent of the first target and must be replaced by 60 to 70 percent of the verified rate), replica loss and policy updates during the run |
| surge-16900 | long | NOT_RUN | long profile without an explicit result file: the compose stack runs generator, entries, agents, shop, PostgreSQL and Valkey on one development machine; section 14.1 allows this profile only in an isolated environment with enough resources; needs a passing first target in the same environment, then the surge step and a return to 8,450 requests per second with queue drain and error recovery recorded |
| upload-apache-inline | short | NOT_RUN | required measurement missing: no result file upload-apache-inline.json |
| upload-nginx-inline | short | NOT_RUN | required measurement missing: no result file upload-nginx-inline.json |
| quality | short | NOT_RUN | required measurement missing: no result file quality.json |

## Measured steps

Rates are requests per second. The completed rate counts answers inside the measurement window. End-to-end percentiles come from the merged latency histograms of the repetitions; the in-agent overhead comes from the merged histogram deltas of all agents and repetitions.

| Profile | intended | started | completed | repetitions | dropped | errors | unexpected | wrong decisions | refusals at origin | end-to-end p50 ms | p95 ms | p99 ms | in-agent overhead p50 ms | p95 ms | p99 ms | agent CPU s per 1000 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| json-apache-inline | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 1.842 | 7.533 | 24.833 | 1.123 | 3.893 | 11.429 | 2.8514 |
| json-apache-inline | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 1.181 | 3.792 | 9.588 | 0.725 | 1.936 | 4.667 | 1.3884 |
| json-nginx-inline | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 1.659 | 3.882 | 8.917 | 1.036 | 2.284 | 5.441 | 2.3289 |
| json-nginx-inline | 250 | 250.0 | 250.0 | 1 | 0 | 0 | 0 | 0 | 0 | 1.901 | 839.096 | 2057.087 | 1.111 | 47.115 | 410.156 | 2.8670 |
| search-apache-inline | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 1.465 | 4.500 | 12.292 | 0.839 | 2.360 | 6.000 | 2.1941 |
| search-apache-inline | 250 | 250.0 | 250.0 | 1 | 0 | 0 | 0 | 0 | 0 | 1.257 | 845.238 | 2063.953 | 0.648 | 14.091 | 132.927 | 2.1466 |
| search-nginx-inline | 50 | 50.0 | 50.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.982 | 1.670 | 4.071 | 0.598 | 0.951 | 1.682 | 1.1779 |
| search-nginx-inline | 250 | 250.0 | 250.0 | 3 | 0 | 0 | 0 | 0 | 0 | 0.650 | 1.676 | 4.985 | 0.385 | 0.747 | 1.889 | 0.7473 |

Environment of the first step: linux/arm64, arm64 implementer 0x61 part 0x000 variant 0x0, 8 cores, 7.7 GiB memory, go1.27.5, TLS TLS 1.3, TLS_AES_128_GCM_SHA256, 2 agents, rule version rev-1, external model calls off, external firewall writes unknown. Network: isolated compose networks of one host (edge, mesh, origin); generator, entries, agents and shop share the machine.

## Quality

NOT_RUN: no quality result in this directory.

## Notes

- NOT_RUN capacity-8450: long profile without an explicit result file: the compose stack runs generator, entries, agents, shop, PostgreSQL and Valkey on one development machine; section 14.1 allows this profile only in an isolated environment with enough resources; needs a dedicated load generator host, an isolated network, agents sized for the rate and three repetitions of 30 minutes after warm-up (15,210,000 planned requests per repetition)
- NOT_RUN full-apache: required measurement missing: no result file full-apache.json
- NOT_RUN full-nginx: required measurement missing: no result file full-nginx.json
- note json-apache-inline: overhead target not met at 50 requests per second: in-agent p95 3.893 ms (target 1 ms), p99 11.429 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note json-apache-inline: overhead target not met at 250 requests per second: in-agent p95 1.936 ms (target 1 ms), p99 4.667 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- NOT_RUN json-apache-inline-large: cannot run in this stack: internal/starter/starter.json limits the body of POST /orders and POST /feedback to 4,096 bytes; a larger body is refused with 413 and can only be measured as a refusal; needs a published policy version whose JSON route accepts bodies up to 16,384 bytes, and a shop route that reads them
- NOT_RUN json-apache-inline-validation: required measurement missing: no result file json-apache-inline-validation.json
- FAIL json-nginx-inline: 250 requests per second, repetition 1: generator saturated: start lag above 5.000 ms for 310 of 3750 iterations (p99 178.136 ms, maximum 238.431 ms)
- FAIL json-nginx-inline: 1 repetition at 250 requests per second, 3 required (stopped at 250 requests per second after repetition 1: generator saturated: start lag above 5.000 ms for 310 of 3750 iterations (p99 178.136 ms, maximum 238.431 ms); last rate without this problem: 50 requests per second)
- note json-nginx-inline: overhead target not met at 50 requests per second: in-agent p95 2.284 ms (target 1 ms), p99 5.441 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note json-nginx-inline: 250 requests per second, repetition 1: 127 answers arrived after the deadline of 1000 ms
- note json-nginx-inline: overhead target not met at 250 requests per second: in-agent p95 47.115 ms (target 1 ms), p99 410.156 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- NOT_RUN json-nginx-inline-large: cannot run in this stack: internal/starter/starter.json limits the body of POST /orders and POST /feedback to 4,096 bytes; a larger body is refused with 413 and can only be measured as a refusal; needs a published policy version whose JSON route accepts bodies up to 16,384 bytes, and a shop route that reads them
- NOT_RUN json-nginx-inline-validation: required measurement missing: no result file json-nginx-inline-validation.json
- NOT_RUN json-origin-direct: required measurement missing: no result file json-origin-direct.json
- NOT_RUN peak-200000: long profile without an explicit result file: the compose stack is a single machine with two agents; the upper target is defined for an isolated multi-node cluster; needs a passing 100,000 requests per second step, a controlled ramp and at least 15 minutes of steady measurement in an isolated multi-node cluster
- NOT_RUN response-apache-inline: required measurement missing: no result file response-apache-inline.json
- NOT_RUN response-nginx-inline: required measurement missing: no result file response-nginx-inline.json
- NOT_RUN scale-100000: long profile without an explicit result file: the compose stack is a single machine with two agents; the scale steps are defined for an isolated multi-node cluster; needs an isolated multi-node cluster (Helm profile), several generator hosts and an accepted previous step
- NOT_RUN scale-25000: long profile without an explicit result file: the compose stack is a single machine with two agents; the scale steps are defined for an isolated multi-node cluster; needs an isolated multi-node cluster (Helm profile), several generator hosts and an accepted previous step
- NOT_RUN scale-50000: long profile without an explicit result file: the compose stack is a single machine with two agents; the scale steps are defined for an isolated multi-node cluster; needs an isolated multi-node cluster (Helm profile), several generator hosts and an accepted previous step
- NOT_RUN search-adapter-direct: required measurement missing: no result file search-adapter-direct.json
- NOT_RUN search-adapter-direct-refusals: required measurement missing: no result file search-adapter-direct-refusals.json
- NOT_RUN search-apache-adapter: cannot run in this stack: deploy/apache/httpd.conf proxies only to the agent pool; the adapter is its own entry on the edge network and no upstream in Apache points at it; needs an upstream in Apache that proxies to adapter:8443 with the front certificate, in an isolated comparison stack
- FAIL search-apache-inline: 250 requests per second, repetition 1: generator saturated: start lag above 5.000 ms for 377 of 3750 iterations (p99 174.574 ms, maximum 272.028 ms)
- FAIL search-apache-inline: 1 repetition at 250 requests per second, 3 required (stopped at 250 requests per second after repetition 1: generator saturated: start lag above 5.000 ms for 377 of 3750 iterations (p99 174.574 ms, maximum 272.028 ms); last rate without this problem: 50 requests per second)
- note search-apache-inline: overhead target not met at 50 requests per second: in-agent p95 2.360 ms (target 1 ms), p99 6.000 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- note search-apache-inline: 250 requests per second, repetition 1: 129 answers arrived after the deadline of 1000 ms
- note search-apache-inline: overhead target not met at 250 requests per second: in-agent p95 14.091 ms (target 1 ms), p99 132.927 ms (target 2 ms); the target is an acceptance condition of the long profiles only
- NOT_RUN search-apache-inline-security: required measurement missing: no result file search-apache-inline-security.json
- NOT_RUN search-apache-inline-validation: required measurement missing: no result file search-apache-inline-validation.json
- NOT_RUN search-apache-shop: cannot run in this stack: deploy/apache/httpd.conf has no route to the shop, the apache container is not on the origin network and the shop accepts only the client certificates of agent, adapter and tester; needs an isolated reference stack in which Apache holds an origin client certificate and a virtual host that proxies to shop:8443; it must never exist in the production profile
- NOT_RUN search-nginx-adapter: cannot run in this stack: deploy/nginx/conf.d/waf.conf proxies only to the agent pool; the adapter is its own entry on the edge network and no upstream in NGINX points at it; needs an upstream in NGINX that proxies to adapter:8443 with the front certificate, in an isolated comparison stack
- NOT_RUN search-nginx-inline-security: required measurement missing: no result file search-nginx-inline-security.json
- NOT_RUN search-nginx-inline-validation: required measurement missing: no result file search-nginx-inline-validation.json
- NOT_RUN search-nginx-shop: cannot run in this stack: deploy/nginx/conf.d/waf.conf has no route to the shop, the nginx container is not on the origin network and the shop accepts only the client certificates of agent, adapter and tester; needs an isolated reference stack in which NGINX holds an origin client certificate and a virtual host that proxies to shop:8443; it must never exist in the production profile
- NOT_RUN search-origin-direct: required measurement missing: no result file search-origin-direct.json
- NOT_RUN soak: long profile without an explicit result file: the compose stack runs generator, entries, agents, shop, PostgreSQL and Valkey on one development machine; section 14.1 allows this profile only in an isolated environment with enough resources; needs a verified sustainable rate (the placeholder 5,500 per second is 65 percent of the first target and must be replaced by 60 to 70 percent of the verified rate), replica loss and policy updates during the run
- NOT_RUN surge-16900: long profile without an explicit result file: the compose stack runs generator, entries, agents, shop, PostgreSQL and Valkey on one development machine; section 14.1 allows this profile only in an isolated environment with enough resources; needs a passing first target in the same environment, then the surge step and a return to 8,450 requests per second with queue drain and error recovery recorded
- NOT_RUN upload-apache-inline: required measurement missing: no result file upload-apache-inline.json
- NOT_RUN upload-nginx-inline: required measurement missing: no result file upload-nginx-inline.json
- NOT_RUN quality: required measurement missing: no result file quality.json
