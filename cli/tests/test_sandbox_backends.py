# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0

"""Tests for defenseclaw.sandbox_backends."""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from defenseclaw.config import Config, GuardrailConfig, OpenShellConfig, default_config
from defenseclaw.sandbox_backends import (
    build_backend_inputs,
    render_launcher_scripts,
    render_native_launcher_scripts,
    render_run_sandbox_script,
    render_native_systemd_units,
    resolve_runtime_network,
    resolve_policy_artifacts,
)


class TestResolvePolicyArtifacts(unittest.TestCase):
    def test_uses_canonical_filenames(self):
        artifacts = resolve_policy_artifacts("/tmp/defenseclaw")

        self.assertEqual(artifacts.rego_path, "/tmp/defenseclaw/openshell-policy.rego")
        self.assertEqual(artifacts.data_path, "/tmp/defenseclaw/openshell-policy.yaml")
        self.assertIsNone(artifacts.yaml_path)


class TestBuildBackendInputs(unittest.TestCase):
    def test_builds_native_inputs_from_config(self):
        cfg = default_config()
        cfg.openshell = OpenShellConfig(mode="standalone", host_networking=False)
        cfg.guardrail = GuardrailConfig(enabled=False, port=19101)
        cfg.gateway.api_port = 18080
        cfg.gateway.port = 18789

        inputs = build_backend_inputs(
            cfg,
            data_dir="/var/lib/defenseclaw",
            sandbox_home="/home/sandbox",
            host_ip="10.200.0.1",
            sandbox_ip="10.200.0.2",
            openclaw_binary="/usr/local/bin/openclaw",
        )

        self.assertEqual(inputs.backend, "native")
        self.assertEqual(inputs.backend_binary, "openshell-sandbox")
        self.assertEqual(inputs.data_dir, "/var/lib/defenseclaw")
        self.assertEqual(inputs.sandbox_home, "/home/sandbox")
        self.assertEqual(inputs.host_ip, "10.200.0.1")
        self.assertEqual(inputs.sandbox_ip, "10.200.0.2")
        self.assertFalse(inputs.host_networking)
        self.assertFalse(inputs.guardrail_enabled)
        self.assertEqual(inputs.api_port, 18080)
        self.assertEqual(inputs.guardrail_port, 19101)
        self.assertEqual(inputs.openclaw_port, 18789)
        self.assertEqual(inputs.openclaw_binary, "/usr/local/bin/openclaw")
        self.assertEqual(inputs.policy.rego_path, "/var/lib/defenseclaw/openshell-policy.rego")
        self.assertEqual(inputs.policy.data_path, "/var/lib/defenseclaw/openshell-policy.yaml")

    def test_builds_qcontrol_inputs_from_config(self):
        cfg = default_config()
        cfg.data_dir = tempfile.mkdtemp()
        cfg.openshell = OpenShellConfig(
            backend="qcontrol",
            backend_binary="/opt/qcontrol/bin/qcontrol",
        )
        cfg.guardrail = GuardrailConfig(enabled=True)

        inputs = build_backend_inputs(
            cfg,
            data_dir=cfg.data_dir,
            sandbox_home="/sandbox",
            host_ip="127.0.0.1",
            sandbox_ip="127.0.0.2",
            openclaw_binary="openclaw",
        )

        self.assertEqual(inputs.backend, "qcontrol")
        self.assertEqual(inputs.backend_binary, "/opt/qcontrol/bin/qcontrol")
        self.assertTrue(inputs.host_networking)
        self.assertTrue(inputs.guardrail_enabled)


class TestResolveRuntimeNetwork(unittest.TestCase):
    def test_native_uses_virtual_ips(self):
        runtime = resolve_runtime_network(
            "native",
            host_ip="10.200.0.1",
            sandbox_ip="10.200.0.2",
        )

        self.assertEqual(runtime.gateway_host, "10.200.0.2")
        self.assertEqual(runtime.guardrail_host, "10.200.0.1")
        self.assertEqual(runtime.openclaw_bind, "lan")

    def test_qcontrol_uses_loopback(self):
        runtime = resolve_runtime_network(
            "qcontrol",
            host_ip="10.200.0.1",
            sandbox_ip="10.200.0.2",
        )

        self.assertEqual(runtime.gateway_host, "127.0.0.1")
        self.assertEqual(runtime.guardrail_host, "127.0.0.1")
        self.assertEqual(runtime.openclaw_bind, "loopback")


class TestRenderNativeArtifacts(unittest.TestCase):
    def _native_inputs(self, *, host_networking: bool = True, guardrail_enabled: bool = True):
        cfg = default_config()
        cfg.openshell = OpenShellConfig(mode="standalone", host_networking=host_networking)
        cfg.guardrail = GuardrailConfig(enabled=guardrail_enabled, port=19101)
        cfg.gateway.api_port = 18080
        cfg.gateway.port = 18789
        return build_backend_inputs(
            cfg,
            data_dir="/var/lib/defenseclaw",
            sandbox_home="/home/sandbox",
            host_ip="10.200.0.1",
            sandbox_ip="10.200.0.2",
            openclaw_binary="/usr/local/bin/openclaw",
        )

    def test_render_native_systemd_units(self):
        units = render_native_systemd_units()

        self.assertIn("openshell-sandbox.service", units)
        self.assertIn("defenseclaw-sandbox.target", units)
        self.assertIn("ExecStart=/usr/local/lib/defenseclaw/start-sandbox.sh", units["openshell-sandbox.service"])

    def test_render_native_launchers_with_host_networking(self):
        scripts, start_openclaw = render_native_launcher_scripts(self._native_inputs())

        self.assertIn("pre-sandbox.sh", scripts)
        self.assertIn("start-sandbox.sh", scripts)
        self.assertIn("post-sandbox.sh", scripts)
        self.assertIn("cleanup-sandbox.sh", scripts)
        self.assertIn("openshell-sandbox", scripts["start-sandbox.sh"])
        self.assertIn("mount --bind", scripts["start-sandbox.sh"])
        self.assertIn("10.200.0.1", scripts["post-sandbox.sh"])
        self.assertIn("getaddrinfo", start_openclaw)

    def test_render_native_launchers_without_host_networking(self):
        scripts, start_openclaw = render_native_launcher_scripts(
            self._native_inputs(host_networking=False),
        )

        self.assertNotIn("mount --bind", scripts["start-sandbox.sh"])
        self.assertNotIn("--dport 53", scripts["post-sandbox.sh"])
        self.assertNotIn("getaddrinfo", start_openclaw)


class TestRenderQControlArtifacts(unittest.TestCase):
    def test_render_qcontrol_launchers(self):
        cfg = default_config()
        cfg.openshell = OpenShellConfig(
            mode="standalone",
            backend="qcontrol",
            backend_binary="/opt/qcontrol/bin/qcontrol",
        )
        inputs = build_backend_inputs(
            cfg,
            data_dir="/var/lib/defenseclaw",
            sandbox_home="/home/sandbox",
            host_ip="10.200.0.1",
            sandbox_ip="10.200.0.2",
            openclaw_binary="/usr/local/bin/openclaw",
        )

        scripts, start_openclaw = render_launcher_scripts(inputs)

        self.assertIn("qcontrol run --plugins openshell --adapter openclaw --", scripts["start-sandbox.sh"])
        self.assertIn("-- /usr/local/bin/openclaw gateway run", scripts["start-sandbox.sh"])
        self.assertNotIn("start-openclaw.sh", scripts["start-sandbox.sh"])
        self.assertIn("OPENSHELL_POLICY_RULES=", scripts["start-sandbox.sh"])
        self.assertIn("OPENSHELL_POLICY_DATA=", scripts["start-sandbox.sh"])
        self.assertIn('export HOME="$SANDBOX_HOME"', scripts["start-sandbox.sh"])
        self.assertIn('export OPENCLAW_HOME="$SANDBOX_HOME"', scripts["start-sandbox.sh"])
        self.assertIn('export OPENCLAW_STATE_DIR="$OPENCLAW_STATE_ROOT"', scripts["start-sandbox.sh"])
        self.assertIn('export OPENCLAW_CONFIG_PATH="$OPENCLAW_STATE_ROOT/openclaw.json"', scripts["start-sandbox.sh"])
        self.assertNotIn("openshell-sandbox", scripts["start-sandbox.sh"])
        self.assertEqual(scripts["post-sandbox.sh"].strip(), "#!/bin/bash\nexit 0")
        self.assertNotIn("HTTPS_PROXY", start_openclaw)
        self.assertIn('export HOME="$SANDBOX_HOME"', start_openclaw)
        self.assertIn('export OPENCLAW_HOME="$SANDBOX_HOME"', start_openclaw)
        self.assertIn('export OPENCLAW_STATE_DIR="$OPENCLAW_STATE_ROOT"', start_openclaw)
        self.assertIn('export OPENCLAW_CONFIG_PATH="$OPENCLAW_STATE_ROOT/openclaw.json"', start_openclaw)
        self.assertIn("openclaw gateway run", start_openclaw)

    def test_render_qcontrol_run_script_uses_idempotent_stop(self):
        cfg = default_config()
        cfg.openshell = OpenShellConfig(
            mode="standalone",
            backend="qcontrol",
            backend_binary="/opt/qcontrol/bin/qcontrol",
        )
        inputs = build_backend_inputs(
            cfg,
            data_dir="/var/lib/defenseclaw",
            sandbox_home="/home/sandbox",
            host_ip="10.200.0.1",
            sandbox_ip="10.200.0.2",
            openclaw_binary="/usr/local/bin/openclaw",
        )

        content = render_run_sandbox_script(
            inputs,
            gateway_bin="/usr/local/bin/defenseclaw-gateway",
            api_bind="127.0.0.1",
        )

        self.assertIn('STOPPING=""', content)
        self.assertIn('STOPFILE="$DATA_DIR/sandbox.stopping"', content)
        self.assertIn('if [ -f "$STOPFILE" ]; then', content)
        self.assertIn('printf \'%s %s\n\' "$pid" "$name" >> "$PIDFILE" 2>/dev/null || true', content)
        self.assertIn('if [ -f "$STOPFILE" ] && [ ! -f "$PIDFILE" ]; then', content)
        self.assertIn('if [ "$STOPPING" = "1" ]; then', content)
        self.assertIn('STOPPING="1"', content)
        self.assertIn(': > "$STOPFILE"', content)
        self.assertIn("trap - EXIT INT TERM", content)
        self.assertIn('pid_snapshot="$(mktemp "$DATA_DIR/sandbox.pids.XXXXXX")"', content)
        self.assertIn('done < "$pid_snapshot"', content)
