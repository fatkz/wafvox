import json
import os
import re
import shutil
import tempfile
import unittest
from pathlib import Path

import lib

ROOT = lib.ROOT
CHART = Path("deploy") / "helm" / "wafvox"
SCRATCH = ROOT / ".local" / "tmp"
PROFILES = ("pilot", "high-volume", "local-demo")
PRODUCT = ("agent", "control", "worker", "web", "migrate")
CONVERTER = (
    '{{- $items := list }}\n'
    '{{- range splitList "\\n---\\n" (printf "\\n%s" .Values.input) }}\n'
    '{{- $doc := fromYaml . }}\n'
    '{{- if $doc }}\n'
    '{{- $items = append $items $doc }}\n'
    '{{- end }}\n'
    '{{- end }}\n'
    '{{ toJson (dict "items" $items) }}\n'
)
_CACHE = {}


def helm():
    configured = os.environ.get("HELM", "")
    local = ROOT / ".local" / "bin" / "helm"
    wrapper = ROOT / "tests" / "stage15" / "host" / "helm-container.sh"
    candidate = configured or str(local if local.is_file() else wrapper)
    if not (os.path.isfile(candidate) and os.access(candidate, os.X_OK)):
        raise RuntimeError("INFRA-ERROR helm executable not found at " + candidate + ", set HELM to the pinned helm binary or to tests/stage15/host/helm-container.sh")
    return candidate


def run_helm(*args):
    return lib.sh([helm(), *args], timeout=120)


def template(profile=None, *extra):
    argv = ["template", "rel", str(CHART), "--namespace", "waf"]
    if profile:
        argv += ["-f", str(CHART / "profiles" / (profile + ".yaml"))]
    return run_helm(*argv, *extra)


def convert(text):
    SCRATCH.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="stage15-", dir=SCRATCH) as scratch:
        os.chmod(scratch, 0o755)
        chart = Path(scratch) / "convert"
        (chart / "templates").mkdir(parents=True)
        (chart / "Chart.yaml").write_text("apiVersion: v2\nname: convert\nversion: 0.0.0\n", encoding="utf-8")
        (chart / "templates" / "out.yaml").write_text(CONVERTER, encoding="utf-8")
        source = Path(scratch) / "input.yaml"
        source.write_text(text, encoding="utf-8")
        relative = Path(scratch).relative_to(ROOT)
        proc = run_helm("template", "convert", str(relative / "convert"), "--set-file", "input=" + str(relative / "input.yaml"))
    if proc.returncode != 0:
        raise RuntimeError("INFRA-ERROR rendered manifests could not be converted " + proc.stderr[-400:])
    lines = [line for line in proc.stdout.splitlines() if line.startswith("{")]
    items = json.loads(lines[0])["items"]
    broken = [item for item in items if "Error" in item and "kind" not in item]
    if broken:
        raise RuntimeError("INFRA-ERROR a rendered document is not valid YAML " + str(broken[0])[:300])
    return items


def rendered(profile=None, *extra):
    key = (profile, extra)
    if key not in _CACHE:
        proc = template(profile, *extra)
        if proc.returncode != 0:
            raise AssertionError("helm template failed for " + str(key) + "\n" + proc.stderr[-1200:])
        _CACHE[key] = (proc.stdout, convert(proc.stdout))
    return _CACHE[key]


def docs(profile=None, *extra):
    return rendered(profile, *extra)[1]


def component(item):
    return item["metadata"].get("labels", {}).get("app.kubernetes.io/component", "")


def find(items, kind, name):
    found = [item for item in items if item["kind"] == kind and component(item) == name]
    if len(found) != 1:
        raise AssertionError("expected one " + kind + " for " + name + ", found " + str(len(found)))
    return found[0]


def workloads(items):
    return [item for item in items if item["kind"] in ("Deployment", "StatefulSet", "Job")]


def pod(item):
    return item["spec"]["template"]["spec"]


def containers(item):
    spec = pod(item)
    return spec.get("initContainers", []) + spec["containers"]


def environment(item, name):
    container = [c for c in pod(item)["containers"] if c["name"] == name][0]
    return {entry["name"]: entry.get("value") for entry in container.get("env", [])}


def selector_component(peer):
    return peer.get("podSelector", {}).get("matchLabels", {}).get("app.kubernetes.io/component")


def rule_ports(rule):
    return sorted(port["port"] for port in rule.get("ports", []))


def every_view():
    yield "default", docs()
    for profile in PROFILES:
        yield profile, docs(profile)


class Lint(unittest.TestCase):
    def test_strict_lint_passes_for_default_and_every_profile(self):
        proc = run_helm("lint", "--strict", str(CHART))
        self.assertEqual(proc.returncode, 0, proc.stdout[-800:] + proc.stderr[-400:])
        for profile in PROFILES:
            proc = run_helm("lint", "--strict", str(CHART), "-f", str(CHART / "profiles" / (profile + ".yaml")))
            self.assertEqual(proc.returncode, 0, profile + "\n" + proc.stdout[-800:] + proc.stderr[-400:])

    def test_every_values_file_renders_only_known_kinds(self):
        allowed = {"Deployment", "StatefulSet", "Job", "Service", "ServiceAccount", "NetworkPolicy", "HorizontalPodAutoscaler", "PodDisruptionBudget", "Ingress", "ConfigMap"}
        for name, items in every_view():
            kinds = {item["kind"] for item in items}
            self.assertFalse(kinds - allowed, name)
            self.assertTrue({"Deployment", "Service", "NetworkPolicy", "ServiceAccount"} <= kinds, name)

    def test_schema_rejects_invalid_values(self):
        cases = {
            "agents.replicas=1": "replicas",
            "agents.autoscaling.minReplicas=1": "minReplicas",
            "agents.image.tag=latest": "tag",
            "worker.liveWrites=yes": "liveWrites",
            "unknownSetting=1": "unknownSetting",
            "agents.workload.kind=DaemonSet": "kind",
            "postgres.external.port=6543": "port",
            "agents.origin.url=http://plain.example.com": "url",
            "agents.uploads.imageParallel=0": "imageParallel",
            "scope.tenant=": "tenant",
            "agents.join.existingSecret=Bad_Name": "existingSecret",
            "agents.join.key=": "key",
            "agents.join.key=../escape": "key",
            "agents.stateStore.wait=soon": "wait",
            "agents.stateStore.wait=-5s": "wait",
            "agents.autoscaling.requestMetric.enabled=true": "requestMetric",
            "agents.autoscaling.inflightMetric.name=waf_requests_per_second": "name",
        }
        for setting, needle in cases.items():
            proc = template(None, "--set", setting)
            self.assertNotEqual(proc.returncode, 0, setting)
            self.assertIn("schema", proc.stderr, setting)
            self.assertIn(needle, proc.stderr, setting)
        proc = template(None, "--set", "agents.image.tag=", "--set", "agents.image.digest=")
        self.assertNotEqual(proc.returncode, 0)

    def test_templates_reject_unsafe_combinations(self):
        cases = {
            ("agents.policy.source=bundle",): "agents.policy.site",
            ("worker.liveWrites=true",): "worker.egressAllow",
            ("agents.autoscaling.maxReplicas=2", "agents.autoscaling.minReplicas=3"): "maxReplicas",
            ("agents.drain.preStopSeconds=40",): "terminationGracePeriodSeconds",
            ("controlPlane.enabled=false",): "agents.control.url",
            ("agents.origin.isolate.enabled=true",): "podSelector",
            ("postgres.demo.enabled=true",): "migrations.mode",
            ("agents.join.existingSecret=waf-agent-join", "agents.policy.source=bundle", "agents.policy.site=site-1", "controlPlane.enabled=false"): "agents.join",
        }
        for settings, needle in cases.items():
            extra = []
            for setting in settings:
                extra += ["--set", setting]
            proc = template(None, *extra)
            self.assertNotEqual(proc.returncode, 0, settings)
            self.assertIn(needle, proc.stderr, settings)


class Agents(unittest.TestCase):
    def test_at_least_two_agents_and_no_unavailable_replica_during_rollout(self):
        for name, items in every_view():
            agent = find(items, "Deployment", "agent")
            scalers = [item for item in items if item["kind"] == "HorizontalPodAutoscaler"]
            if scalers:
                self.assertNotIn("replicas", agent["spec"], name)
                self.assertGreaterEqual(scalers[0]["spec"]["minReplicas"], 2, name)
            else:
                self.assertGreaterEqual(agent["spec"]["replicas"], 2, name)
            strategy = agent["spec"]["strategy"]
            self.assertEqual(strategy["type"], "RollingUpdate", name)
            self.assertEqual(strategy["rollingUpdate"]["maxUnavailable"], 0, name)
            self.assertNotIn(strategy["rollingUpdate"]["maxSurge"], (0, "0", "0%"), name)
            self.assertGreaterEqual(agent["spec"]["minReadySeconds"], 1, name)

    def test_agents_are_spread_over_zones_and_nodes(self):
        for name, items in every_view():
            spec = pod(find(items, "Deployment", "agent"))
            keys = {c["topologyKey"]: c for c in spec["topologySpreadConstraints"]}
            self.assertEqual(set(keys), {"topology.kubernetes.io/zone", "kubernetes.io/hostname"}, name)
            for constraint in keys.values():
                self.assertEqual(constraint["maxSkew"], 1, name)
                self.assertEqual(constraint["labelSelector"]["matchLabels"]["app.kubernetes.io/component"], "agent", name)
            anti = spec["affinity"]["podAntiAffinity"]
            self.assertTrue(anti.get("requiredDuringSchedulingIgnoredDuringExecution") or anti.get("preferredDuringSchedulingIgnoredDuringExecution"), name)
        hard = pod(find(docs("high-volume"), "Deployment", "agent"))
        self.assertEqual({c["whenUnsatisfiable"] for c in hard["topologySpreadConstraints"]}, {"DoNotSchedule"})
        self.assertIn("requiredDuringSchedulingIgnoredDuringExecution", hard["affinity"]["podAntiAffinity"])

    def test_probes_use_the_health_endpoints_the_binaries_serve(self):
        health = (ROOT / "internal" / "httpx" / "health.go").read_text(encoding="utf-8")
        self.assertIn('"GET /healthz"', health)
        self.assertIn('"GET /readyz"', health)
        self.assertIn('env("HEALTH_LISTEN", "127.0.0.1:8081")', (ROOT / "cmd" / "agent" / "main.go").read_text(encoding="utf-8"))
        self.assertIn('const HEALTH_PATH = "/login"', (ROOT / "web" / "server.mjs").read_text(encoding="utf-8"))
        for name, items in every_view():
            for service in ("agent", "control", "worker"):
                item = find(items, "Deployment", service)
                container = pod(item)["containers"][0]
                ports = {port["name"]: port["containerPort"] for port in container["ports"]}
                self.assertEqual(ports["health"], 8081, name + service)
                self.assertEqual(environment(item, container["name"])["HEALTH_LISTEN"], ":8081", name + service)
                expected = {"startupProbe": "/healthz", "livenessProbe": "/healthz", "readinessProbe": "/readyz"}
                for probe, path in expected.items():
                    target = container[probe]["httpGet"]
                    self.assertEqual((target["path"], target["port"], target["scheme"]), (path, "health", "HTTP"), name + service + probe)
            panel = pod(find(items, "Deployment", "web"))["containers"][0]
            for probe in ("startupProbe", "livenessProbe", "readinessProbe"):
                target = panel[probe]["httpGet"]
                self.assertEqual((target["path"], target["port"], target["scheme"]), ("/login", "https", "HTTPS"), name + probe)

    def test_agent_listeners_match_the_binary_defaults(self):
        source = (ROOT / "cmd" / "agent" / "main.go").read_text(encoding="utf-8")
        for variable, port in (("AGENT_LISTEN", 8443), ("AGENT_PROXY_LISTEN", 8444), ("AGENT_API_LISTEN", 8445), ("AGENT_ADMIN_LISTEN", 9444)):
            self.assertIn('env("' + variable + '", ":' + str(port) + '")', source)
        container = pod(find(docs(), "Deployment", "agent"))["containers"][0]
        ports = {port["name"]: port["containerPort"] for port in container["ports"]}
        self.assertEqual(ports, {"https": 8443, "proxy": 8444, "decision": 8445, "admin": 9444, "health": 8081})
        self.assertEqual(container["args"], ["serve"])
        services = [item for item in docs() if item["kind"] == "Service" and component(item) == "agent"]
        public = [item for item in services if item["spec"].get("clusterIP") != "None"][0]
        self.assertEqual([(p["name"], p["targetPort"]) for p in public["spec"]["ports"]], [("https", "https")])

    def test_termination_drains_open_connections(self):
        source = (ROOT / "cmd" / "agent" / "main.go").read_text(encoding="utf-8")
        self.assertIn("context.WithTimeout(context.Background(), 20*time.Second)", source)
        for name, items in every_view():
            spec = pod(find(items, "Deployment", "agent"))
            wait = spec["containers"][0]["lifecycle"]["preStop"]["sleep"]["seconds"]
            self.assertGreaterEqual(wait, 5, name)
            self.assertGreaterEqual(spec["terminationGracePeriodSeconds"], wait + 20 + 5, name)

    def test_disruption_budget_and_autoscaler_target_the_agents(self):
        for name, items in every_view():
            budget = find(items, "PodDisruptionBudget", "agent")
            self.assertEqual(budget["spec"]["maxUnavailable"], 1, name)
            self.assertEqual(budget["spec"]["selector"]["matchLabels"]["app.kubernetes.io/component"], "agent", name)
        for name in (None, "high-volume"):
            items = docs(name)
            agent = find(items, "Deployment", "agent")
            scaler = find(items, "HorizontalPodAutoscaler", "agent")
            self.assertEqual(scaler["spec"]["scaleTargetRef"], {"apiVersion": "apps/v1", "kind": "Deployment", "name": agent["metadata"]["name"]})
            self.assertGreaterEqual(scaler["spec"]["maxReplicas"], scaler["spec"]["minReplicas"])
            cpu = [m for m in scaler["spec"]["metrics"] if m["type"] == "Resource"][0]["resource"]
            self.assertEqual((cpu["name"], cpu["target"]["type"]), ("cpu", "Utilization"))
            self.assertLessEqual(cpu["target"]["averageUtilization"], 70)
            behavior = scaler["spec"]["behavior"]
            self.assertEqual(behavior["scaleUp"]["stabilizationWindowSeconds"], 0)
            self.assertGreaterEqual(behavior["scaleDown"]["stabilizationWindowSeconds"], 300)
        custom = [m for m in find(docs("high-volume"), "HorizontalPodAutoscaler", "agent")["spec"]["metrics"] if m["type"] == "Pods"]
        self.assertEqual(len(custom), 1)
        self.assertEqual(custom[0]["pods"]["target"]["type"], "AverageValue")
        self.assertGreaterEqual(find(docs("high-volume"), "HorizontalPodAutoscaler", "agent")["spec"]["minReplicas"], 3)

    def test_custom_autoscaling_signal_is_the_inflight_gauge_the_agent_exports(self):
        source = (ROOT / "cmd" / "agent" / "inflight.go").read_text(encoding="utf-8")
        self.assertIn('"waf_inflight_requests %d\\n"', source)
        default = find(docs(), "HorizontalPodAutoscaler", "agent")
        self.assertEqual([m["type"] for m in default["spec"]["metrics"]], ["Resource"])
        enabled = find(docs(None, "--set", "agents.autoscaling.inflightMetric.enabled=true"), "HorizontalPodAutoscaler", "agent")
        for scaler in (enabled, find(docs("high-volume"), "HorizontalPodAutoscaler", "agent")):
            custom = [m for m in scaler["spec"]["metrics"] if m["type"] == "Pods"]
            self.assertEqual(len(custom), 1)
            self.assertEqual(custom[0]["pods"]["metric"]["name"], "waf_inflight_requests")
            self.assertEqual(custom[0]["pods"]["target"]["type"], "AverageValue")
            self.assertRegex(custom[0]["pods"]["target"]["averageValue"], r"^[1-9][0-9]*$")
        for path in sorted((ROOT / CHART).rglob("*")):
            if path.is_file():
                text = path.read_text(encoding="utf-8")
                self.assertNotIn("waf_requests_per_second", text, str(path))
                self.assertNotIn("requestMetric", text, str(path))

    def test_join_token_is_mounted_as_a_file_so_replicas_enrol_unattended(self):
        source = (ROOT / "cmd" / "agent" / "join.go").read_text(encoding="utf-8")
        self.assertIn('os.Getenv("AGENT_JOIN_TOKEN_FILE")', source)
        for name, items in every_view():
            agent = find(items, "Deployment", "agent")
            self.assertNotIn("AGENT_JOIN_TOKEN_FILE", environment(agent, "agent"), name)
            self.assertNotIn("join", [v["name"] for v in pod(agent)["volumes"]], name)
        views = {
            "Deployment": docs(None, "--set", "agents.join.existingSecret=waf-agent-join"),
            "StatefulSet": docs(None, "--set", "agents.join.existingSecret=waf-agent-join", "--set", "agents.workload.kind=StatefulSet", "--set", "agents.state.storage=pvc"),
        }
        for kind, items in views.items():
            agent = find(items, kind, "agent")
            self.assertEqual(environment(agent, "agent")["AGENT_JOIN_TOKEN_FILE"], "/run/join/token", kind)
            mounts = {m["name"]: m for m in pod(agent)["containers"][0]["volumeMounts"]}
            self.assertEqual((mounts["join"]["mountPath"], mounts["join"]["readOnly"]), ("/run/join", True), kind)
            self.assertNotIn("subPath", mounts["join"], kind)
            volume = [v for v in pod(agent)["volumes"] if v["name"] == "join"][0]
            self.assertEqual(volume["secret"], {"secretName": "waf-agent-join", "optional": True, "defaultMode": 288, "items": [{"key": "token", "path": "token"}]}, kind)
            self.assertFalse([item for item in items if item["kind"] == "Secret"], kind)
            self.assertEqual(environment(agent, "agent")["AGENT_BOOTSTRAP"], "off", kind)
        renamed = find(docs(None, "--set", "agents.join.existingSecret=waf-agent-join", "--set", "agents.join.key=pool-a"), "Deployment", "agent")
        volume = [v for v in pod(renamed)["volumes"] if v["name"] == "join"][0]
        self.assertEqual(volume["secret"]["items"], [{"key": "pool-a", "path": "token"}])
        self.assertEqual(environment(renamed, "agent")["AGENT_JOIN_TOKEN_FILE"], "/run/join/token")

    def test_state_store_wait_is_passed_to_the_agent(self):
        source = (ROOT / "cmd" / "agent" / "protect.go").read_text(encoding="utf-8")
        self.assertIn('os.Getenv("AGENT_STATE_WAIT")', source)
        for name, items in every_view():
            self.assertEqual(environment(find(items, "Deployment", "agent"), "agent").get("AGENT_STATE_WAIT"), "0", name)
        bounded = find(docs(None, "--set", "agents.stateStore.wait=90s"), "Deployment", "agent")
        self.assertEqual(environment(bounded, "agent")["AGENT_STATE_WAIT"], "90s")

    def test_every_agent_pod_owns_its_state_volume(self):
        for name, items in every_view():
            agent = find(items, "Deployment", "agent")
            mounts = {m["name"]: m for m in pod(agent)["containers"][0]["volumeMounts"]}
            self.assertEqual(mounts["state"]["mountPath"], "/var/lib/waf-agent", name)
            self.assertFalse(mounts["state"].get("readOnly"), name)
            volume = [v for v in pod(agent)["volumes"] if v["name"] == "state"][0]
            self.assertTrue("emptyDir" in volume or "ephemeral" in volume, name)
            self.assertNotIn("persistentVolumeClaim", volume, name)
        ephemeral = [v for v in pod(find(docs("high-volume"), "Deployment", "agent"))["volumes"] if v["name"] == "state"][0]
        self.assertEqual(ephemeral["ephemeral"]["volumeClaimTemplate"]["spec"]["accessModes"], ["ReadWriteOnce"])
        stateful = find(docs(None, "--set", "agents.workload.kind=StatefulSet", "--set", "agents.state.storage=pvc"), "StatefulSet", "agent")
        self.assertEqual([claim["metadata"]["name"] for claim in stateful["spec"]["volumeClaimTemplates"]], ["state"])
        self.assertEqual(stateful["spec"]["persistentVolumeClaimRetentionPolicy"], {"whenDeleted": "Retain", "whenScaled": "Retain"})

    def test_agent_secret_layout_matches_the_setup_command(self):
        setup = (ROOT / "cmd" / "setup" / "main.go").read_text(encoding="utf-8")
        for fragment in ('nested("gateway", tlsEntries("gateway-server"))', 'nested("origin", tlsEntries("agent-client"))', '"control/ca.crt"', '"state/redis_password"', '"session/hmac.key"', '"policy/signing.pub"', '"policy/starter.bundle.json"', '{"tls.crt", leaves[name].CertPEM}, {"tls.key", leaves[name].KeyPEM}, {"ca.crt", ca.CertPEM}'):
            self.assertIn(fragment, setup)
        agent = find(docs("local-demo"), "Deployment", "agent")
        mounts = {m["name"]: m for m in pod(agent)["containers"][0]["volumeMounts"]}
        self.assertEqual((mounts["secrets"]["mountPath"], mounts["secrets"]["readOnly"]), ("/run/secrets/waf", True))
        volume = [v for v in pod(agent)["volumes"] if v["name"] == "secrets"][0]
        paths = sorted(entry["path"] for source in volume["projected"]["sources"] for entry in source["secret"]["items"])
        self.assertEqual(paths, sorted([
            "gateway/tls.crt", "gateway/tls.key", "gateway/ca.crt", "origin/tls.crt", "origin/tls.key", "origin/ca.crt",
            "control/ca.crt", "state/redis_password", "session/hmac.key", "policy/signing.pub", "policy/starter.bundle.json",
        ]))
        for source in volume["projected"]["sources"]:
            for entry in source["secret"]["items"]:
                self.assertEqual(entry["key"], entry["path"].split("/", 1)[1])
        managed = [v for v in pod(find(docs(), "Deployment", "agent"))["volumes"] if v["name"] == "secrets"][0]
        self.assertNotIn("policy/starter.bundle.json", [e["path"] for s in managed["projected"]["sources"] for e in s["secret"]["items"]])
        self.assertEqual(environment(find(docs(), "Deployment", "agent"), "agent")["AGENT_BOOTSTRAP"], "off")


class Hardening(unittest.TestCase):
    def test_every_pod_is_non_root_read_only_and_without_capabilities(self):
        for name, items in every_view():
            for item in workloads(items):
                where = name + " " + item["metadata"]["name"]
                spec = pod(item)
                security = spec["securityContext"]
                self.assertIs(security["runAsNonRoot"], True, where)
                self.assertGreater(security["runAsUser"], 0, where)
                self.assertEqual(security["seccompProfile"], {"type": "RuntimeDefault"}, where)
                self.assertIs(spec["automountServiceAccountToken"], False, where)
                self.assertIs(spec["enableServiceLinks"], False, where)
                self.assertNotIn("hostNetwork", spec, where)
                self.assertNotIn("hostPID", spec, where)
                if component(item) in PRODUCT:
                    self.assertEqual((security["runAsUser"], security["runAsGroup"]), (65532, 65532), where)
                for container in containers(item):
                    context = container["securityContext"]
                    self.assertIs(context["readOnlyRootFilesystem"], True, where)
                    self.assertIs(context["allowPrivilegeEscalation"], False, where)
                    self.assertIs(context["privileged"], False, where)
                    self.assertEqual(context["capabilities"], {"drop": ["ALL"]}, where)
                    self.assertGreater(context.get("runAsUser", security["runAsUser"]), 0, where)
                    resources = container["resources"]
                    self.assertTrue(resources["requests"].get("cpu") and resources["requests"].get("memory"), where)
                    self.assertTrue(resources["limits"].get("memory"), where)
                for volume in spec.get("volumes", []):
                    self.assertNotIn("hostPath", volume, where)

    def test_product_images_run_as_the_user_the_dockerfile_declares(self):
        core = (ROOT / "deploy" / "docker" / "core.Dockerfile").read_text(encoding="utf-8")
        self.assertIn("--chown=65532:65532", core)
        self.assertIn(":nonroot@", lib.versions()["RUNTIME_IMAGE"])
        self.assertIn("USER 65532:65532", (ROOT / "web" / "Dockerfile").read_text(encoding="utf-8"))

    def test_service_accounts_do_not_mount_tokens(self):
        for name, items in every_view():
            accounts = {item["metadata"]["name"]: item for item in items if item["kind"] == "ServiceAccount"}
            for item in workloads(items):
                account = pod(item)["serviceAccountName"]
                self.assertIn(account, accounts, name)
                self.assertIs(accounts[account]["automountServiceAccountToken"], False, name + account)
            self.assertFalse([item for item in items if item["kind"] in ("Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding")], name)

    def test_no_secret_material_is_rendered(self):
        for name in (None,) + PROFILES:
            text, items = rendered(name)
            self.assertFalse([item for item in items if item["kind"] == "Secret"], name)
            for marker in ("BEGIN ", "stringData", "requirepass ", "PRIVATE KEY"):
                self.assertNotIn(marker, text, str(name) + marker)
            for item in workloads(items):
                for container in containers(item):
                    for entry in container.get("env", []):
                        self.assertNotIn("secretKeyRef", json.dumps(entry), entry["name"])
                        if re.search(r"PASSWORD|SECRET|TOKEN|_KEY", entry["name"]):
                            self.assertTrue(entry["name"].endswith("_FILE"), entry["name"])
                            self.assertTrue(entry["value"].startswith("/"), entry["name"])
            for item in items:
                if item["kind"] == "ConfigMap":
                    self.assertNotRegex(json.dumps(item["data"]), r"(?i)password|requirepass|secret[^s]")

    def test_images_come_from_values_and_never_float(self):
        for name, items in every_view():
            for item in workloads(items):
                for container in containers(item):
                    image = container["image"]
                    reference = image.rsplit("/", 1)[-1]
                    self.assertRegex(reference, r"(:[A-Za-z0-9_][A-Za-z0-9._-]*|@sha256:[a-f0-9]{64})", image)
                    self.assertNotRegex(image, r":latest(@|$)", image)
        items = docs("local-demo")
        versions = lib.versions()
        self.assertEqual(pod(find(items, "StatefulSet", "postgres"))["containers"][0]["image"], versions["POSTGRES_IMAGE"])
        self.assertEqual(pod(find(items, "StatefulSet", "valkey"))["containers"][0]["image"], versions["VALKEY_IMAGE"])
        custom = docs(None, "--set", "agents.image.repository=registry.example.com/x/agent", "--set", "agents.image.tag=", "--set", "agents.image.digest=sha256:" + "ab" * 32)
        self.assertEqual(pod(find(custom, "Deployment", "agent"))["containers"][0]["image"], "registry.example.com/x/agent@sha256:" + "ab" * 32)


class Planes(unittest.TestCase):
    def test_control_plane_is_its_own_workload_with_service_and_migration_job(self):
        source = (ROOT / "cmd" / "control" / "app.go").read_text(encoding="utf-8")
        self.assertIn('env("CONTROL_LISTEN", ":8443")', source)
        self.assertIn('env("CONTROL_AGENT_LISTEN", ":8444")', source)
        for name, items in every_view():
            control = find(items, "Deployment", "control")
            agent = find(items, "Deployment", "agent")
            self.assertNotEqual(control["metadata"]["name"], agent["metadata"]["name"], name)
            self.assertNotEqual(pod(control)["serviceAccountName"], pod(agent)["serviceAccountName"], name)
            self.assertEqual(control["spec"]["strategy"]["rollingUpdate"]["maxUnavailable"], 0, name)
            service = find(items, "Service", "control")
            self.assertEqual({p["name"]: p["targetPort"] for p in service["spec"]["ports"]}, {"api": "api", "agents": "agents"}, name)
            ports = {p["name"]: p["containerPort"] for p in pod(control)["containers"][0]["ports"]}
            self.assertEqual((ports["api"], ports["agents"]), (8443, 8444), name)
            job = find(items, "Job", "migrate")
            self.assertEqual(pod(job)["containers"][0]["args"], ["migrate"], name)
            self.assertEqual(pod(job)["containers"][0]["image"], pod(control)["containers"][0]["image"], name)
            self.assertEqual(pod(job)["restartPolicy"], "Never", name)
            keys = sorted(entry["key"] for entry in pod(job)["volumes"][0]["secret"]["items"])
            self.assertEqual(keys, ["app_password", "owner_password", "superuser_password"], name)
            control_keys = [entry["key"] for volume in pod(control)["volumes"] if "projected" in volume for source in volume["projected"]["sources"] for entry in source["secret"]["items"]]
            self.assertNotIn("superuser_password", control_keys, name)
            self.assertNotIn("owner_password", control_keys, name)
        hook = find(docs(), "Job", "migrate")["metadata"]["annotations"]
        self.assertEqual(hook["helm.sh/hook"], "pre-install,pre-upgrade")
        self.assertNotIn("annotations", find(docs("local-demo"), "Job", "migrate")["metadata"])

    def test_agent_retention_is_passed_to_the_control_plane(self):
        source = (ROOT / "internal" / "control" / "fleet" / "cleanup.go").read_text(encoding="utf-8")
        self.assertIn("func ParseRetention(text string) (time.Duration, error)", source)
        self.assertIn("DefaultRetention = 7 * 24 * time.Hour", source)
        for name, items in every_view():
            self.assertEqual(environment(find(items, "Deployment", "control"), "control")["CONTROL_AGENT_RETENTION"], "7d", name)
        for value in ("off", "240h", "30d"):
            custom = find(docs(None, "--set", "controlPlane.agentRetention=" + value), "Deployment", "control")
            self.assertEqual(environment(custom, "control")["CONTROL_AGENT_RETENTION"], value)
        for value in ("0", "7", "1w", "forever"):
            proc = template(None, "--set-string", "controlPlane.agentRetention=" + value)
            self.assertNotEqual(proc.returncode, 0, value)
            self.assertIn("agentRetention", proc.stderr, value)

    def test_schema_exists_before_the_control_plane_starts(self):
        for name in (None, "pilot", "high-volume"):
            items = docs(name)
            job = find(items, "Job", "migrate")["metadata"]["annotations"]
            self.assertEqual(job["helm.sh/hook"], "pre-install,pre-upgrade", name)
            self.assertEqual(job["helm.sh/hook-delete-policy"], "before-hook-creation", name)
            needed = [find(items, "ServiceAccount", "migrate"), find(items, "NetworkPolicy", "migrate")]
            for item in needed:
                marks = item["metadata"].get("annotations", {})
                self.assertEqual(marks.get("helm.sh/hook"), "pre-install,pre-upgrade", str(name) + item["kind"])
                self.assertEqual(marks.get("helm.sh/hook-delete-policy"), "before-hook-creation", str(name) + item["kind"])
                self.assertLess(int(marks["helm.sh/hook-weight"]), int(job["helm.sh/hook-weight"]), str(name) + item["kind"])
            self.assertEqual(pod(find(items, "Job", "migrate"))["serviceAccountName"], needed[0]["metadata"]["name"], name)
            for item in items:
                if component(item) != "migrate":
                    self.assertNotIn("helm.sh/hook", item["metadata"].get("annotations", {}), str(name) + item["kind"] + item["metadata"]["name"])
            self.assertNotIn("initContainers", pod(find(items, "Deployment", "control")), name)
        demo = docs("local-demo")
        for kind in ("Job", "ServiceAccount", "NetworkPolicy"):
            self.assertNotIn("helm.sh/hook", find(demo, kind, "migrate")["metadata"].get("annotations", {}), kind)
        self.assertRegex(find(demo, "Job", "migrate")["metadata"]["name"], r"-1$")
        none = docs(None, "--set", "migrations.mode=none")
        self.assertFalse([item for item in none if component(item) == "migrate"])

    def test_agents_point_at_the_control_agent_listener_and_the_state_store(self):
        items = docs("pilot")
        control = find(items, "Service", "control")["metadata"]["name"]
        env = environment(find(items, "Deployment", "agent"), "agent")
        self.assertEqual(env["AGENT_CONTROL_URL"], "https://" + control + ":8444")
        self.assertEqual(env["AGENT_REDIS_ADDR"], "valkey.data.svc.cluster.local:6379")
        self.assertEqual(env["AGENT_ORIGIN_URL"], "https://shop.apps.svc.cluster.local:8443")
        self.assertEqual((env["AGENT_TENANT"], env["AGENT_ENVIRONMENT"]), ("acme", "pilot"))
        worker = environment(find(items, "Deployment", "worker"), "worker")
        self.assertEqual((worker["WORKER_TENANT"], worker["WORKER_ENVIRONMENT"], worker["WORKER_REDIS_ADDR"]), ("acme", "pilot", env["AGENT_REDIS_ADDR"]))
        panel = environment(find(items, "Deployment", "web"), "web")
        self.assertEqual(panel["CONTROL_INTERNAL_URL"], "https://" + control + ":8443")
        self.assertEqual(environment(find(items, "Deployment", "control"), "control")["PGHOST"], "postgres.data.svc.cluster.local")

    def test_defaults_are_safe(self):
        items = docs()
        worker = environment(find(items, "Deployment", "worker"), "worker")
        self.assertEqual(worker["WORKER_LIVE_WRITES"], "0")
        self.assertEqual(worker["WORKER_EGRESS_ALLOW"], "")
        agent = environment(find(items, "Deployment", "agent"), "agent")
        self.assertEqual(agent["AGENT_UPLOADS"], "on")
        self.assertEqual(agent["AGENT_AUTOMATION"], "0")
        self.assertNotIn("AGENT_SESSIONS", agent)
        for item in workloads(items):
            for container in containers(item):
                for entry in container.get("env", []):
                    self.assertNotRegex(entry["name"], r"^(AI_|CELERIS|JEV|OPENAI|ANTHROPIC)", entry["name"])
                    self.assertNotIn("TEST_HOOKS", entry["name"])
                    self.assertNotIn("DEMO", entry["name"])
        self.assertFalse([item for item in items if item["kind"] in ("StatefulSet", "Ingress", "ConfigMap")])

    def test_product_name_is_configurable_and_not_fixed(self):
        default = environment(find(docs(), "Deployment", "control"), "control")
        self.assertEqual(default["PRODUCT_NAME"], "")
        named = docs(None, "--set", "productName=Edge Shield")
        for service in ("agent", "control", "worker", "web"):
            self.assertEqual(environment(find(named, "Deployment", service), service)["PRODUCT_NAME"], "Edge Shield")

    def test_example_profiles_hold_no_placeholders_and_no_unimplemented_services(self):
        for profile in ("pilot", "high-volume"):
            text = rendered(profile)[0]
            self.assertNotIn(".invalid", text, profile)
        for name in (None,) + PROFILES:
            text = rendered(name)[0].lower()
            for word in ("jetstream", "nats", "kafka"):
                self.assertNotIn(word, text, str(name) + word)
        for name in (None, "pilot", "local-demo"):
            text = rendered(name)[0].lower()
            self.assertNotIn("clickhouse", text, str(name))
        hv_text = rendered("high-volume")[0].lower()
        self.assertIn("clickhouse", hv_text)

    def test_high_volume_profile_has_clickhouse_egress_and_env(self):
        items = docs("high-volume")
        control_env = environment(find(items, "Deployment", "control"), "control")
        self.assertEqual(control_env["CONTROL_CLICKHOUSE_URL"], "https://clickhouse.db.example.com:8443")
        self.assertEqual(control_env["CONTROL_CLICKHOUSE_DATABASE"], "waf_analytics")
        default_env = environment(find(docs(), "Deployment", "control"), "control")
        self.assertNotIn("CONTROL_CLICKHOUSE_URL", default_env)

    def test_in_cluster_stores_are_single_replica_and_marked_demo_only(self):
        items = docs("local-demo")
        for store in ("postgres", "valkey"):
            item = find(items, "StatefulSet", store)
            self.assertEqual(item["spec"]["replicas"], 1)
            self.assertEqual(item["metadata"]["labels"]["deployment-profile"], "demo-only")
            self.assertIn("Demo only", item["metadata"]["annotations"]["deployment-profile/notice"])
        for profile in (None, "pilot", "high-volume"):
            self.assertFalse([item for item in docs(profile) if item["kind"] == "StatefulSet"], profile)


class Network(unittest.TestCase):
    def policies(self, items):
        return {item["metadata"]["name"]: item for item in items if item["kind"] == "NetworkPolicy"}

    def test_every_pod_starts_from_deny_all(self):
        for name, items in every_view():
            policies = self.policies(items)
            deny = [p for p in policies.values() if not p["spec"].get("ingress") and not p["spec"].get("egress") and "app.kubernetes.io/component" not in p["spec"]["podSelector"].get("matchLabels", {})]
            self.assertEqual(len(deny), 1, name)
            self.assertEqual(sorted(deny[0]["spec"]["policyTypes"]), ["Egress", "Ingress"], name)
            labels = deny[0]["spec"]["podSelector"]["matchLabels"]
            for item in workloads(items):
                pod_labels = item["spec"]["template"]["metadata"]["labels"]
                self.assertTrue(labels.items() <= pod_labels.items(), name + item["metadata"]["name"])
                selected = [p for p in policies.values() if p["spec"]["podSelector"].get("matchLabels", {}).get("app.kubernetes.io/component") == component(item)]
                self.assertEqual(len(selected), 1, name + item["metadata"]["name"])
                self.assertEqual(sorted(selected[0]["spec"]["policyTypes"]), ["Egress", "Ingress"], name)

    def test_agents_reach_only_origin_state_store_control_and_dns(self):
        items = docs("local-demo")
        policy = find(items, "NetworkPolicy", "agent")
        targets = []
        for rule in policy["spec"]["egress"]:
            for peer in rule["to"]:
                targets.append((selector_component(peer) or json.dumps(peer.get("podSelector", peer), sort_keys=True), rule_ports(rule)))
        self.assertEqual(len(targets), 4)
        self.assertIn(("valkey", [6379]), targets)
        self.assertIn(("control", [8444]), targets)
        self.assertIn((json.dumps({"matchLabels": {"app": "shop"}}, sort_keys=True), [8443]), targets)
        self.assertEqual([t for t in targets if t[1] == [53, 53]][0][1], [53, 53])
        for rule in policy["spec"]["egress"]:
            for peer in rule["to"]:
                self.assertNotIn("ipBlock", peer)
                self.assertNotIn(selector_component(peer), ("postgres", "worker", "web"))
        closed = find(docs(), "NetworkPolicy", "agent")
        self.assertEqual(sorted(rule_ports(rule) for rule in closed["spec"]["egress"]), [[53, 53], [8444]])
        self.assertEqual([rule_ports(rule) for rule in closed["spec"]["ingress"]], [[8443]])

    def test_only_agents_reach_the_origin(self):
        items = docs("local-demo")
        origin = [p for p in self.policies(items).values() if p["spec"]["podSelector"] == {"matchLabels": {"app": "shop"}}]
        self.assertEqual(len(origin), 1)
        self.assertEqual(origin[0]["spec"]["policyTypes"], ["Ingress"])
        self.assertEqual(len(origin[0]["spec"]["ingress"]), 1)
        peers = origin[0]["spec"]["ingress"][0]["from"]
        self.assertEqual([selector_component(peer) for peer in peers], ["agent"])
        for name, policy in self.policies(items).items():
            if component(policy) == "agent" or policy is origin[0]:
                continue
            self.assertNotIn('"app": "shop"', json.dumps(policy["spec"].get("egress", [])), name)

    def test_state_store_and_database_accept_only_their_clients(self):
        items = docs("local-demo")
        store = find(items, "NetworkPolicy", "valkey")
        self.assertEqual([(sorted(selector_component(p) for p in rule["from"]), rule_ports(rule)) for rule in store["spec"]["ingress"]], [(["agent", "worker"], [6379])])
        self.assertFalse(store["spec"].get("egress"))
        database = find(items, "NetworkPolicy", "postgres")
        self.assertEqual([(sorted(selector_component(p) for p in rule["from"]), rule_ports(rule)) for rule in database["spec"]["ingress"]], [(["control", "migrate"], [5432])])
        self.assertFalse(database["spec"].get("egress"))
        external = docs("high-volume")
        control = [rule for rule in find(external, "NetworkPolicy", "control")["spec"]["egress"] if rule_ports(rule) == [5432]]
        self.assertEqual(control[0]["to"], [{"ipBlock": {"cidr": "10.20.0.0/24"}}])
        for service in ("agent", "worker", "web"):
            self.assertFalse([rule for rule in find(external, "NetworkPolicy", service)["spec"]["egress"] if rule_ports(rule) == [5432]], service)
        for service in ("control", "web", "migrate"):
            self.assertFalse([rule for rule in find(external, "NetworkPolicy", service)["spec"]["egress"] if rule_ports(rule) == [6379]], service)

    def test_worker_is_unreachable_from_panel_and_control_and_alone_holds_credentials(self):
        for name, items in every_view():
            worker = find(items, "NetworkPolicy", "worker")
            for rule in worker["spec"].get("ingress", []):
                for peer in rule.get("from", []):
                    self.assertNotIn(selector_component(peer), ("web", "control", "agent"), name)
            for rule in worker["spec"]["egress"]:
                for peer in rule["to"]:
                    self.assertNotIn(selector_component(peer), ("web", "control", "agent", "postgres"), name)
            for service in ("web", "control", "agent"):
                for rule in find(items, "NetworkPolicy", service)["spec"]["egress"]:
                    for peer in rule["to"]:
                        self.assertNotEqual(selector_component(peer), "worker", name + service)
        self.assertEqual(sorted(rule_ports(rule) for rule in find(docs(), "NetworkPolicy", "worker")["spec"]["egress"]), [[53, 53]])
        text, items = rendered("high-volume")
        worker = find(items, "Deployment", "worker")
        self.assertEqual(text.count("secretName: worker-vault"), 1)
        self.assertIn("worker-vault", json.dumps(pod(worker)["volumes"]))
        for item in workloads(items):
            if item is not worker:
                self.assertNotIn("worker-vault", json.dumps(item), item["metadata"]["name"])
                self.assertNotIn("waf-worker", json.dumps(pod(item).get("volumes", [])), item["metadata"]["name"])
        main = [c for c in pod(worker)["containers"] if c["name"] == "worker"][0]
        vault = [m for m in main["volumeMounts"] if m["mountPath"] == "/var/lib/waf-worker/vault"][0]
        self.assertIs(vault["readOnly"], True)
        self.assertNotIn("vault-source", [m["name"] for m in main["volumeMounts"]])

    def test_panel_talks_only_to_the_control_api(self):
        for name, items in every_view():
            panel = find(items, "NetworkPolicy", "web")
            targets = [(selector_component(peer), rule_ports(rule)) for rule in panel["spec"]["egress"] for peer in rule["to"] if rule_ports(rule) != [53, 53]]
            self.assertEqual(targets, [("control", [8443])], name)
            control = find(items, "NetworkPolicy", "control")
            ingress = {tuple(rule_ports(rule)): sorted(selector_component(peer) or "other" for peer in rule["from"]) for rule in control["spec"]["ingress"]}
            self.assertEqual(ingress, {(8443,): ["web"], (8444,): ["agent"]}, name)
