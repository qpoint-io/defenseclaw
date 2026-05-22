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
from defenseclaw.sandbox_backends import build_backend_inputs, resolve_policy_artifacts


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
