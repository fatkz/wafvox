import socket
import unittest

import lib
import stack

PRIVATE = {"postgres": [5432], "redis": [6379], "shop": [8443, 9443]}


def addresses(container):
    return [net["IPAddress"] for net in container["NetworkSettings"]["Networks"].values() if net.get("IPAddress")]


class Isolation(unittest.TestCase):
    def private(self):
        found = {stack.service_of(c): c for c in stack.containers() if stack.service_of(c) in PRIVATE}
        self.assertEqual(set(found), set(PRIVATE))
        return found

    def test_private_services_publish_no_ports(self):
        for name, container in self.private().items():
            self.assertFalse(container["HostConfig"].get("PortBindings"), name)
            published = [value for value in (container["NetworkSettings"].get("Ports") or {}).values() if value]
            self.assertEqual(published, [], name)

    def test_private_networks_are_internal_and_isolated(self):
        nets = {net["Name"]: net for net in stack.networks()}
        internal = set()
        for name, net in nets.items():
            if name.endswith("_edge"):
                self.assertFalse(net["Internal"], name)
                continue
            self.assertTrue(net["Internal"], name)
            self.assertEqual(net["Options"].get("com.docker.network.bridge.gateway_mode_ipv4"), "isolated", name)
            internal.add(name)
        self.assertGreaterEqual(len(internal), 3)
        for name, container in self.private().items():
            attached = set(container["NetworkSettings"]["Networks"])
            self.assertTrue(attached, name)
            self.assertTrue(attached.issubset(internal), name + " " + str(attached))

    def test_host_cannot_connect_to_private_service_addresses(self):
        attempts = 0
        for name, container in self.private().items():
            for address in addresses(container):
                for port in PRIVATE[name]:
                    attempts += 1
                    try:
                        socket.create_connection((address, port), timeout=1.5).close()
                    except OSError:
                        continue
                    self.fail(f"{name} {address}:{port} is reachable from the host")
        self.assertGreaterEqual(attempts, 4)

    def test_docker_host_namespace_cannot_reach_private_services(self):
        targets = []
        for name, container in self.private().items():
            for address in addresses(container):
                for port in PRIVATE[name]:
                    targets.append(f"{address}:{port}")
        self.assertGreaterEqual(len(targets), 4)
        script = "for t in " + " ".join(targets) + "; do nc -z -w 2 ${t%:*} ${t#*:} && echo OPEN $t; done; nc -z -w 2 127.0.0.1 " + str(stack.control_port()) + " && echo CONTROL_OPEN; echo DONE"
        proc = lib.sh(["docker", "run", "--rm", "--network", "host", "--entrypoint", "sh", lib.versions()["NGINX_IMAGE"], "-c", script], timeout=180)
        self.assertEqual(proc.returncode, 0, proc.stderr[-400:])
        self.assertIn("DONE", proc.stdout)
        self.assertIn("CONTROL_OPEN", proc.stdout)
        self.assertNotIn("OPEN 1", proc.stdout.replace("CONTROL_OPEN", ""))
        self.assertEqual([line for line in proc.stdout.splitlines() if line.startswith("OPEN")], [])

    def test_control_port_is_bound_to_loopback_only(self):
        control = [c for c in stack.containers() if stack.service_of(c) == "control"]
        self.assertEqual(len(control), 1)
        bindings = control[0]["HostConfig"]["PortBindings"]
        self.assertEqual(list(bindings), ["8443/tcp"])
        self.assertEqual([item["HostIp"] for item in bindings["8443/tcp"]], ["127.0.0.1"])
