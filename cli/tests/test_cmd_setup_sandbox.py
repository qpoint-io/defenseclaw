"""Tests for sandbox helper functions in cmd_setup_sandbox.py."""

import hashlib
import json
import os
import shutil
import stat
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from click.testing import CliRunner
from defenseclaw.config import default_config
from defenseclaw.context import AppContext
from defenseclaw.commands.cmd_setup_sandbox import (
    _backend_uses_native_host_ops,
    _disable_sandbox,
    _ensure_qcontrol_sandbox_layout,
    _generate_launcher_scripts,
    _generate_resolv_conf,
    _generate_run_sandbox_script,
    _generate_systemd_units,
    _parse_host_resolv,
    _patch_openclaw_gateway,
    _pre_pair_device,
    _detect_qcontrol_config_dir,
    _seed_qcontrol_config,
    _resolve_setup_sandbox_home,
    _seed_qcontrol_openclaw_state,
    setup_sandbox,
)


def _patch_no_sudo():
    return patch(
        "defenseclaw.commands.cmd_init_sandbox._needs_sudo", return_value=False
    )


class TestParseHostResolv(unittest.TestCase):
    def test_returns_list(self):
        result = _parse_host_resolv()
        self.assertIsInstance(result, list)

    def test_entries_are_nonempty_strings(self):
        result = _parse_host_resolv()
        for entry in result:
            self.assertIsInstance(entry, str)
            self.assertTrue(len(entry) > 0)


class TestGenerateResolvConf(unittest.TestCase):
    def setUp(self):
        self.data_dir = tempfile.mkdtemp(prefix="dclaw-resolv-test-")

    def tearDown(self):
        shutil.rmtree(self.data_dir, ignore_errors=True)

    def test_explicit_dns(self):
        _generate_resolv_conf(self.data_dir, "8.8.8.8,1.1.1.1")
        path = os.path.join(self.data_dir, "sandbox-resolv.conf")
        self.assertTrue(os.path.isfile(path))
        with open(path) as f:
            content = f.read()
        self.assertIn("nameserver 8.8.8.8", content)
        self.assertIn("nameserver 1.1.1.1", content)

    def test_fallback_dns(self):
        _generate_resolv_conf(self.data_dir, "")
        path = os.path.join(self.data_dir, "sandbox-resolv.conf")
        self.assertTrue(os.path.isfile(path))
        with open(path) as f:
            content = f.read()
        self.assertIn("nameserver 8.8.8.8", content)
        self.assertIn("nameserver 1.1.1.1", content)

    def test_host_dns(self):
        _generate_resolv_conf(self.data_dir, "host")
        path = os.path.join(self.data_dir, "sandbox-resolv.conf")
        self.assertTrue(os.path.isfile(path))
        with open(path) as f:
            content = f.read()
        self.assertIn("nameserver", content)


class TestOpenShellPolicyTemplates(unittest.TestCase):
    def test_permissive_policy_allows_codex_chatgpt_backend(self):
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        policy_path = os.path.join(
            repo_root, "policies", "openshell", "permissive-data.yaml"
        )
        with open(policy_path) as f:
            content = f.read()

        self.assertIn('host: "api.openai.com"', content)
        self.assertIn('host: "chatgpt.com"', content)


class TestSeedQControlOpenClawState(unittest.TestCase):
    def setUp(self):
        self.source_home = tempfile.mkdtemp(prefix="dclaw-host-openclaw-")
        self.sandbox_home = tempfile.mkdtemp(prefix="dclaw-qcontrol-home-")

    def tearDown(self):
        shutil.rmtree(self.source_home, ignore_errors=True)
        shutil.rmtree(self.sandbox_home, ignore_errors=True)

    def _write_json(self, path, data):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            json.dump(data, f)

    def test_seeds_runtime_config_and_portable_auth(self):
        self._write_json(
            os.path.join(self.source_home, "openclaw.json"),
            {
                "agents": {
                    "defaults": {
                        "agentRuntime": {"id": "codex"},
                        "model": {"primary": "openai-codex/gpt-5.5"},
                        "workspace": os.path.join(self.source_home, "workspace"),
                    }
                },
                "auth": {"profiles": {"openai-codex:user@example.com": {}}},
                "plugins": {
                    "allow": ["codex", "defenseclaw"],
                    "entries": {"codex": {"enabled": True}, "defenseclaw": {"enabled": True}},
                    "load": {
                        "paths": [
                            "/opt/openclaw/codex",
                            os.path.join(self.source_home, "extensions", "defenseclaw"),
                        ]
                    },
                },
                "tools": {"profile": "coding"},
            },
        )
        source_agent = os.path.join(self.source_home, "agents", "main", "agent")
        self._write_json(
            os.path.join(source_agent, "auth-profiles.json"),
            {"version": 1, "profiles": {"openai-codex:user@example.com": {}}},
        )
        self._write_json(
            os.path.join(source_agent, "auth-state.json"),
            {"version": 1, "lastGood": {"openai-codex": "openai-codex:user@example.com"}},
        )
        self._write_json(
            os.path.join(source_agent, "models.json"),
            {"providers": {"openai-codex": {"models": []}}},
        )

        sandbox_config = os.path.join(self.sandbox_home, ".openclaw", "openclaw.json")
        self._write_json(
            sandbox_config,
            {
                "gateway": {"mode": "local", "port": 28789},
                "mcp": {"servers": {"qcontrol": {"command": "qcontrol"}}},
            },
        )

        result = _seed_qcontrol_openclaw_state(self.sandbox_home, self.source_home)

        self.assertIn("seeded from", result)
        with open(sandbox_config) as f:
            written = json.load(f)
        self.assertEqual(written["gateway"], {"mode": "local", "port": 28789})
        self.assertEqual(written["mcp"], {"servers": {"qcontrol": {"command": "qcontrol"}}})
        self.assertEqual(written["agents"]["defaults"]["agentRuntime"]["id"], "codex")
        self.assertEqual(
            written["agents"]["defaults"]["workspace"],
            os.path.join(self.sandbox_home, ".openclaw", "workspace"),
        )
        self.assertEqual(written["plugins"]["allow"], ["codex"])
        self.assertNotIn("defenseclaw", written["plugins"]["entries"])
        self.assertEqual(written["plugins"]["load"]["paths"], ["/opt/openclaw/codex"])

        dest_agent = os.path.join(self.sandbox_home, ".openclaw", "agents", "main", "agent")
        self.assertTrue(os.path.isfile(os.path.join(dest_agent, "auth-profiles.json")))
        self.assertTrue(os.path.isfile(os.path.join(dest_agent, "auth-state.json")))
        self.assertTrue(os.path.isfile(os.path.join(dest_agent, "models.json")))
        mode = stat.S_IMODE(os.stat(os.path.join(dest_agent, "auth-profiles.json")).st_mode)
        self.assertEqual(mode, 0o600)

    def test_skips_when_host_openclaw_missing(self):
        missing = os.path.join(self.source_home, "missing")

        result = _seed_qcontrol_openclaw_state(self.sandbox_home, missing)

        self.assertIn("skipped", result)


class TestSeedQControlConfig(unittest.TestCase):
    def setUp(self):
        self.source_config = tempfile.mkdtemp(prefix="dclaw-host-qcontrol-")
        self.sandbox_home = tempfile.mkdtemp(prefix="dclaw-qcontrol-home-")

    def tearDown(self):
        shutil.rmtree(self.source_config, ignore_errors=True)
        shutil.rmtree(self.sandbox_home, ignore_errors=True)

    def test_copies_host_qcontrol_config_into_sandbox_home(self):
        os.makedirs(os.path.join(self.source_config, "profiles"), exist_ok=True)
        with open(os.path.join(self.source_config, "config.toml"), "w") as f:
            f.write("[qcontrol]\n")
        with open(os.path.join(self.source_config, "profiles", "default.toml"), "w") as f:
            f.write("name = \"default\"\n")

        result = _seed_qcontrol_config(self.sandbox_home, self.source_config)

        self.assertIn("seeded from", result)
        dest = os.path.join(self.sandbox_home, ".config", "qcontrol")
        self.assertTrue(os.path.isfile(os.path.join(dest, "config.toml")))
        self.assertTrue(os.path.isfile(os.path.join(dest, "profiles", "default.toml")))

    def test_replaces_existing_sandbox_qcontrol_config(self):
        dest = os.path.join(self.sandbox_home, ".config", "qcontrol")
        os.makedirs(dest, exist_ok=True)
        with open(os.path.join(dest, "stale.toml"), "w") as f:
            f.write("stale = true\n")
        with open(os.path.join(self.source_config, "config.toml"), "w") as f:
            f.write("fresh = true\n")

        _seed_qcontrol_config(self.sandbox_home, self.source_config)

        self.assertFalse(os.path.exists(os.path.join(dest, "stale.toml")))
        self.assertTrue(os.path.isfile(os.path.join(dest, "config.toml")))

    def test_skips_when_host_qcontrol_config_missing(self):
        missing = os.path.join(self.source_config, "missing")

        result = _seed_qcontrol_config(self.sandbox_home, missing)

        self.assertIn("skipped", result)

    def test_detect_prefers_sudo_user_qcontrol_config(self):
        user_home = tempfile.mkdtemp(prefix="dclaw-sudo-user-home-")
        self.addCleanup(lambda: shutil.rmtree(user_home, ignore_errors=True))
        config_dir = os.path.join(user_home, ".config", "qcontrol")
        os.makedirs(config_dir)

        with patch.dict(os.environ, {"SUDO_USER": "demo-user"}, clear=False), \
             patch("pwd.getpwnam", return_value=SimpleNamespace(pw_dir=user_home)):
            detected = _detect_qcontrol_config_dir()

        self.assertEqual(detected, config_dir)


class _MockOpenshell:
    def __init__(self):
        self.backend = "native"
        self.backend_binary = ""
        self.host_networking = True


class _MockGuardrail:
    def __init__(self):
        self.port = 4000
        self.enabled = True


class _MockGateway:
    def __init__(self):
        self.api_port = 18790
        self.port = 18789


class _MockCfg:
    def __init__(self):
        self.data_dir = "/tmp/dclaw-mockcfg"
        self.gateway = _MockGateway()
        self.guardrail = _MockGuardrail()
        self.openshell = _MockOpenshell()


class TestSandboxBackendHelpers(unittest.TestCase):
    def test_backend_native_host_ops(self):
        self.assertTrue(_backend_uses_native_host_ops("native"))
        self.assertFalse(_backend_uses_native_host_ops("qcontrol"))

    def test_qcontrol_default_home_moves_under_data_dir(self):
        cfg = _MockCfg()
        cfg.openshell.backend = "qcontrol"
        cfg.openshell.sandbox_home = "/home/sandbox"

        resolved = _resolve_setup_sandbox_home(cfg, None)

        self.assertEqual(resolved, os.path.join(cfg.data_dir, "sandbox-home"))

    def test_native_default_home_stays_linux_native(self):
        cfg = _MockCfg()
        cfg.openshell.backend = "native"
        cfg.openshell.sandbox_home = "/home/sandbox"

        resolved = _resolve_setup_sandbox_home(cfg, None)

        self.assertEqual(resolved, "/home/sandbox")

    def test_ensure_qcontrol_sandbox_layout(self):
        root = tempfile.mkdtemp(prefix="dclaw-qcontrol-layout-")
        self.addCleanup(lambda: shutil.rmtree(root, ignore_errors=True))

        _ensure_qcontrol_sandbox_layout(root)

        self.assertTrue(os.path.isdir(os.path.join(root, ".openclaw")))
        self.assertTrue(os.path.isdir(os.path.join(root, ".openclaw", "devices")))
        self.assertTrue(os.path.isdir(os.path.join(root, ".openclaw", "extensions")))


class TestSetupSandboxCommandQControl(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp(prefix="dclaw-setup-qcontrol-")
        self.runner = CliRunner()

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    @patch("platform.system", return_value="Darwin")
    @patch("defenseclaw.commands.cmd_setup_sandbox._ensure_sudo_cache")
    @patch("defenseclaw.commands.cmd_setup_sandbox._validate_sandbox_prerequisites")
    @patch("defenseclaw.commands.cmd_setup_sandbox._ensure_qcontrol_sandbox_layout")
    @patch("defenseclaw.commands.cmd_setup_sandbox._install_policy_template")
    @patch("defenseclaw.commands.cmd_setup_sandbox._generate_launcher_scripts")
    @patch("defenseclaw.commands.cmd_setup_sandbox._generate_run_sandbox_script")
    @patch("defenseclaw.commands.cmd_setup_sandbox._generate_systemd_units")
    @patch("defenseclaw.commands.cmd_setup_sandbox._install_systemd_units")
    @patch("defenseclaw.commands.cmd_setup_sandbox._pre_pair_device", return_value=False)
    @patch("defenseclaw.commands.cmd_setup_sandbox._stop_host_openclaw")
    @patch("defenseclaw.commands.cmd_setup_sandbox._install_guardrail_plugin_to_sandbox")
    @patch("defenseclaw.commands.cmd_setup_sandbox._fix_data_dir_ownership")
    @patch("defenseclaw.commands.cmd_setup_sandbox._sudo_read_json", return_value=None)
    @patch("defenseclaw.commands.cmd_setup_sandbox._seed_qcontrol_openclaw_state", return_value="skipped (test)")
    @patch("defenseclaw.commands.cmd_setup_sandbox._seed_qcontrol_config", return_value="skipped (test)")
    def test_qcontrol_setup_skips_native_host_ops_and_sudo(
        self,
        _mock_seed_qcontrol_config,
        _mock_seed_state,
        _mock_read_json,
        mock_fix_ownership,
        _mock_install_plugin,
        _mock_stop_host_openclaw,
        _mock_pre_pair,
        mock_install_units,
        mock_generate_units,
        mock_generate_run,
        mock_generate_launchers,
        mock_install_policy,
        mock_layout,
        mock_validate_prereqs,
        mock_ensure_sudo,
        _mock_system,
    ):
        cfg = default_config()
        cfg.data_dir = self.tmp_dir
        cfg.audit_db = os.path.join(self.tmp_dir, "audit.db")
        cfg.openshell.backend = "qcontrol"
        cfg.save()

        app = AppContext()
        app.cfg = cfg

        result = self.runner.invoke(
            setup_sandbox,
            ["--non-interactive"],
            obj=app,
            env={"DEFENSECLAW_HOME": self.tmp_dir},
        )

        self.assertEqual(result.exit_code, 0, result.output + (result.stderr or ""))
        self.assertIn("systemd units:        skipped (qcontrol backend)", result.output)
        self.assertIn("qcontrol backend configured (no native systemd setup required).", result.output)
        self.assertIn(f"{self.tmp_dir}/scripts/run-sandbox.sh", result.output)
        self.assertNotIn(f"sudo {self.tmp_dir}/scripts/run-sandbox.sh", result.output)
        mock_ensure_sudo.assert_not_called()
        mock_validate_prereqs.assert_not_called()
        mock_layout.assert_called_once()
        mock_generate_units.assert_not_called()
        mock_install_units.assert_not_called()
        mock_fix_ownership.assert_not_called()
        mock_generate_launchers.assert_called_once()
        mock_generate_run.assert_called_once()
        mock_install_policy.assert_called_once()

    @patch("platform.system", return_value="Darwin")
    @patch("defenseclaw.commands.cmd_setup_sandbox._install_policy_template")
    @patch("defenseclaw.commands.cmd_setup_sandbox._generate_launcher_scripts")
    @patch("defenseclaw.commands.cmd_setup_sandbox._generate_run_sandbox_script")
    @patch("defenseclaw.commands.cmd_setup_sandbox._generate_systemd_units")
    @patch("defenseclaw.commands.cmd_setup_sandbox._install_systemd_units")
    @patch("defenseclaw.commands.cmd_setup_sandbox._pre_pair_device", return_value=False)
    @patch("defenseclaw.commands.cmd_setup_sandbox._stop_host_openclaw")
    @patch("defenseclaw.commands.cmd_setup_sandbox._seed_qcontrol_openclaw_state", return_value="skipped (test)")
    @patch("defenseclaw.commands.cmd_setup_sandbox._seed_qcontrol_config", return_value="skipped (test)")
    def test_qcontrol_setup_bootstraps_portable_openclaw_config(
        self,
        _mock_seed_qcontrol_config,
        _mock_seed_state,
        _mock_stop_host_openclaw,
        _mock_pre_pair,
        _mock_install_units,
        _mock_generate_units,
        _mock_generate_run,
        _mock_generate_launchers,
        _mock_install_policy,
        _mock_system,
    ):
        cfg = default_config()
        cfg.data_dir = self.tmp_dir
        cfg.audit_db = os.path.join(self.tmp_dir, "audit.db")
        cfg.openshell.backend = "qcontrol"
        cfg.save()

        app = AppContext()
        app.cfg = cfg

        result = self.runner.invoke(
            setup_sandbox,
            ["--non-interactive"],
            obj=app,
            env={"DEFENSECLAW_HOME": self.tmp_dir},
        )

        self.assertEqual(result.exit_code, 0, result.output + (result.stderr or ""))
        oc_config = os.path.join(self.tmp_dir, "sandbox-home", ".openclaw", "openclaw.json")
        self.assertTrue(os.path.isfile(oc_config))
        with open(oc_config) as f:
            written = json.load(f)
        self.assertEqual(written["gateway"]["mode"], "local")
        self.assertEqual(written["gateway"]["bind"], "loopback")
        self.assertEqual(written["gateway"]["port"], 18789)


class TestGenerateSystemdUnits(unittest.TestCase):
    def setUp(self):
        self.data_dir = tempfile.mkdtemp(prefix="dclaw-systemd-test-")
        self.sandbox_home = tempfile.mkdtemp(prefix="dclaw-sandbox-home-")

    def tearDown(self):
        shutil.rmtree(self.data_dir, ignore_errors=True)
        shutil.rmtree(self.sandbox_home, ignore_errors=True)

    def test_unit_files_created(self):
        _generate_systemd_units(
            self.data_dir, self.sandbox_home,
            "10.200.0.1", "10.200.0.2", _MockCfg(),
        )
        systemd_dir = os.path.join(self.data_dir, "systemd")
        expected_files = [
            "openshell-sandbox.service",
            "defenseclaw-sandbox.target",
        ]
        for name in expected_files:
            self.assertTrue(
                os.path.isfile(os.path.join(systemd_dir, name)),
                f"{name} not found",
            )

    def test_unit_files_contain_keywords(self):
        _generate_systemd_units(
            self.data_dir, self.sandbox_home,
            "10.200.0.1", "10.200.0.2", _MockCfg(),
        )
        systemd_dir = os.path.join(self.data_dir, "systemd")

        with open(os.path.join(systemd_dir, "openshell-sandbox.service")) as f:
            content = f.read()
        self.assertIn("ExecStart", content)
        self.assertIn("WantedBy", content)

        with open(os.path.join(systemd_dir, "defenseclaw-sandbox.target")) as f:
            content = f.read()
        self.assertIn("WantedBy", content)

    def test_no_gateway_service_generated(self):
        _generate_systemd_units(
            self.data_dir, self.sandbox_home,
            "10.200.0.1", "10.200.0.2", _MockCfg(),
        )
        sidecar_path = os.path.join(self.data_dir, "systemd", "defenseclaw-gateway.service")
        self.assertFalse(os.path.exists(sidecar_path))


class TestGenerateLauncherScripts(unittest.TestCase):
    def setUp(self):
        self.data_dir = tempfile.mkdtemp(prefix="dclaw-scripts-test-")
        self.sandbox_home = tempfile.mkdtemp(prefix="dclaw-sandbox-home-")
        self._sudo_patcher = _patch_no_sudo()
        self._sudo_patcher.start()

    def tearDown(self):
        self._sudo_patcher.stop()
        shutil.rmtree(self.data_dir, ignore_errors=True)
        shutil.rmtree(self.sandbox_home, ignore_errors=True)

    def test_scripts_created(self):
        _generate_launcher_scripts(
            self.data_dir, self.sandbox_home, "10.200.0.1", "10.200.0.2", _MockCfg(),
        )
        scripts_dir = os.path.join(self.data_dir, "scripts")
        expected = [
            "pre-sandbox.sh",
            "start-sandbox.sh",
            "post-sandbox.sh",
            "cleanup-sandbox.sh",
        ]
        for name in expected:
            self.assertTrue(
                os.path.isfile(os.path.join(scripts_dir, name)),
                f"{name} not found",
            )

    def test_scripts_are_executable(self):
        _generate_launcher_scripts(
            self.data_dir, self.sandbox_home, "10.200.0.1", "10.200.0.2", _MockCfg(),
        )
        scripts_dir = os.path.join(self.data_dir, "scripts")
        for name in ("pre-sandbox.sh", "start-sandbox.sh", "post-sandbox.sh", "cleanup-sandbox.sh"):
            mode = os.stat(os.path.join(scripts_dir, name)).st_mode
            self.assertTrue(mode & stat.S_IXUSR, f"{name} is not executable")

    def test_start_sandbox_contains_openshell(self):
        _generate_launcher_scripts(
            self.data_dir, self.sandbox_home, "10.200.0.1", "10.200.0.2", _MockCfg(),
        )
        with open(os.path.join(self.data_dir, "scripts", "start-sandbox.sh")) as f:
            content = f.read()
        self.assertIn("openshell-sandbox", content)

    def test_post_sandbox_contains_host_ip(self):
        host_ip = "10.200.0.1"
        _generate_launcher_scripts(
            self.data_dir, self.sandbox_home, host_ip, "10.200.0.2", _MockCfg(),
        )
        with open(os.path.join(self.data_dir, "scripts", "post-sandbox.sh")) as f:
            content = f.read()
        self.assertIn(host_ip, content)


class _CfgFactory:
    """Build _MockCfg variants for the host_networking x guardrail_enabled matrix."""

    @staticmethod
    def make(host_networking: bool, guardrail_enabled: bool):
        cfg = _MockCfg()
        cfg.openshell = _MockOpenshell()
        cfg.openshell.host_networking = host_networking
        cfg.guardrail = _MockGuardrail()
        cfg.guardrail.enabled = guardrail_enabled
        return cfg


class TestLauncherScriptConditionals(unittest.TestCase):
    """Verify scripts respect host_networking and guardrail.enabled flags."""

    def setUp(self):
        self.data_dir = tempfile.mkdtemp(prefix="dclaw-cond-test-")
        self.sandbox_home = tempfile.mkdtemp(prefix="dclaw-cond-home-")
        self._sudo_patcher = _patch_no_sudo()
        self._sudo_patcher.start()

    def tearDown(self):
        self._sudo_patcher.stop()
        shutil.rmtree(self.data_dir, ignore_errors=True)
        shutil.rmtree(self.sandbox_home, ignore_errors=True)

    def _read_script(self, name):
        with open(os.path.join(self.data_dir, "scripts", name)) as f:
            return f.read()

    def _gen(self, host_networking, guardrail_enabled):
        cfg = _CfgFactory.make(host_networking, guardrail_enabled)
        _generate_launcher_scripts(
            self.data_dir, self.sandbox_home, "10.200.0.1", "10.200.0.2", cfg,
        )

    # --- (True, True) — full rules ---

    def test_dns_on_guardrail_on_post_has_dns_rules(self):
        self._gen(True, True)
        content = self._read_script("post-sandbox.sh")
        self.assertIn("--dport 53", content)
        self.assertIn("MASQUERADE", content)

    def test_dns_on_guardrail_on_post_has_guardrail_rules(self):
        self._gen(True, True)
        content = self._read_script("post-sandbox.sh")
        self.assertIn("18790", content)
        self.assertIn("4000", content)

    def test_dns_on_guardrail_on_start_has_mount(self):
        self._gen(True, True)
        content = self._read_script("start-sandbox.sh")
        self.assertIn("mount --bind", content)

    def test_dns_on_guardrail_on_openclaw_has_dns_wait(self):
        self._gen(True, True)
        with open(os.path.join(self.sandbox_home, "start-openclaw.sh")) as f:
            content = f.read()
        self.assertIn("getaddrinfo", content)

    # --- (True, False) — DNS only ---

    def test_dns_on_guardrail_off_post_has_dns_no_guardrail(self):
        self._gen(True, False)
        content = self._read_script("post-sandbox.sh")
        self.assertIn("--dport 53", content)
        self.assertIn("MASQUERADE", content)
        self.assertNotIn('--dport "$API_PORT"', content)
        self.assertNotIn('--dport "$GUARDRAIL_PORT"', content)

    def test_dns_on_guardrail_off_start_has_mount(self):
        self._gen(True, False)
        content = self._read_script("start-sandbox.sh")
        self.assertIn("mount --bind", content)

    # --- (False, True) — guardrail only ---

    def test_dns_off_guardrail_on_post_has_guardrail_no_dns(self):
        self._gen(False, True)
        content = self._read_script("post-sandbox.sh")
        self.assertNotIn("--dport 53", content)
        self.assertNotIn("MASQUERADE", content)
        self.assertIn("18790", content)
        self.assertIn("4000", content)

    def test_dns_off_guardrail_on_start_no_mount(self):
        self._gen(False, True)
        content = self._read_script("start-sandbox.sh")
        self.assertNotIn("mount --bind", content)
        self.assertIn("openshell-sandbox", content)

    def test_dns_off_guardrail_on_openclaw_no_dns_wait(self):
        self._gen(False, True)
        with open(os.path.join(self.sandbox_home, "start-openclaw.sh")) as f:
            content = f.read()
        self.assertNotIn("getaddrinfo", content)

    # --- (False, False) — no rules ---

    def test_dns_off_guardrail_off_post_is_noop(self):
        self._gen(False, False)
        content = self._read_script("post-sandbox.sh")
        self.assertNotIn("NSENTER", content)
        self.assertNotIn("MASQUERADE", content)
        self.assertIn("exit 0", content)

    def test_dns_off_guardrail_off_start_no_mount(self):
        self._gen(False, False)
        content = self._read_script("start-sandbox.sh")
        self.assertNotIn("mount --bind", content)
        self.assertIn("openshell-sandbox", content)

    def test_dns_off_guardrail_off_openclaw_no_dns_wait(self):
        self._gen(False, False)
        with open(os.path.join(self.sandbox_home, "start-openclaw.sh")) as f:
            content = f.read()
        self.assertNotIn("getaddrinfo", content)
        self.assertIn("openclaw gateway run", content)


class TestQControlLauncherScripts(unittest.TestCase):
    def setUp(self):
        self.data_dir = tempfile.mkdtemp(prefix="dclaw-qcontrol-test-")
        self.sandbox_home = tempfile.mkdtemp(prefix="dclaw-qcontrol-home-")

    def tearDown(self):
        shutil.rmtree(self.data_dir, ignore_errors=True)
        shutil.rmtree(self.sandbox_home, ignore_errors=True)

    @patch("defenseclaw.commands.cmd_setup_sandbox._sudo_write")
    def test_qcontrol_start_script_uses_rules_plus_data_mode(self, mock_sudo_write):
        cfg = _MockCfg()
        cfg.openshell.backend = "qcontrol"
        cfg.openshell.backend_binary = "/opt/qcontrol/bin/qcontrol"

        _generate_launcher_scripts(
            self.data_dir, self.sandbox_home, "10.200.0.1", "10.200.0.2", cfg,
        )

        with open(os.path.join(self.data_dir, "scripts", "start-sandbox.sh")) as f:
            content = f.read()
        self.assertIn("qcontrol run --plugins openshell --adapter openclaw --", content)
        self.assertIn("openclaw gateway run", content)
        self.assertNotIn("start-openclaw.sh", content)
        self.assertIn("OPENSHELL_POLICY_RULES=", content)
        self.assertIn("OPENSHELL_POLICY_DATA=", content)
        self.assertIn('export HOME="$SANDBOX_HOME"', content)
        self.assertIn('export OPENCLAW_CONFIG_PATH="$OPENCLAW_STATE_ROOT/openclaw.json"', content)
        self.assertNotIn("openshell-sandbox", content)
        self.assertTrue(os.path.isfile(os.path.join(self.sandbox_home, "start-openclaw.sh")))
        mock_sudo_write.assert_not_called()


class TestPatchOpenClawGateway(unittest.TestCase):
    def test_qcontrol_path_uses_loopback_bind_and_host(self):
        self.addCleanup(lambda: os.path.exists("/tmp/dclaw-openclaw-qcontrol.json") and os.remove("/tmp/dclaw-openclaw-qcontrol.json"))
        cfg = {
            "gateway": {},
            "models": {
                "providers": {
                    "defenseclaw": {
                        "baseUrl": "http://localhost:4000",
                    },
                },
            },
        }

        with patch("defenseclaw.commands.cmd_setup_sandbox._needs_sudo", return_value=False):
            ok = _patch_openclaw_gateway(
                "/tmp/dclaw-openclaw-qcontrol.json",
                18789,
                existing_cfg=cfg,
                host_ip="127.0.0.1",
                bind="loopback",
            )

        self.assertTrue(ok)
        with open("/tmp/dclaw-openclaw-qcontrol.json") as f:
            written = json.load(f)
        self.assertEqual(written["gateway"]["bind"], "loopback")
        self.assertEqual(written["gateway"]["port"], 18789)
        self.assertEqual(
            written["models"]["providers"]["defenseclaw"]["baseUrl"],
            "http://127.0.0.1:4000",
        )

    @patch("defenseclaw.commands.cmd_setup_sandbox.subprocess.run")
    @patch("defenseclaw.commands.cmd_setup_sandbox._needs_sudo", return_value=True)
    def test_qcontrol_path_writes_directly_without_sudo(self, _mock_needs_sudo, mock_run):
        path = "/tmp/dclaw-openclaw-qcontrol-empty.json"
        self.addCleanup(lambda: os.path.exists(path) and os.remove(path))

        ok = _patch_openclaw_gateway(
            path,
            18789,
            existing_cfg={},
            host_ip="127.0.0.1",
            bind="loopback",
            backend="qcontrol",
        )

        self.assertTrue(ok)
        self.assertTrue(os.path.isfile(path))
        with open(path) as f:
            written = json.load(f)
        self.assertEqual(written["gateway"]["mode"], "local")
        self.assertEqual(written["gateway"]["bind"], "loopback")
        self.assertEqual(written["gateway"]["port"], 18789)
        mock_run.assert_not_called()


class TestGenerateRunSandboxScript(unittest.TestCase):
    def setUp(self):
        self.data_dir = tempfile.mkdtemp(prefix="dclaw-run-script-test-")

    def tearDown(self):
        shutil.rmtree(self.data_dir, ignore_errors=True)

    def _read_script(self):
        with open(os.path.join(self.data_dir, "scripts", "run-sandbox.sh")) as f:
            return f.read()

    def test_native_run_script_waits_for_namespace(self):
        cfg = _MockCfg()

        _generate_run_sandbox_script(self.data_dir, "10.200.0.1", cfg)

        content = self._read_script()
        self.assertIn("Waiting for sandbox namespace", content)
        self.assertIn("run-sandbox.sh requires root", content)
        self.assertIn("_kill_strays openshell-sandbox", content)
        self.assertIn("http://10.200.0.1:18790/health", content)

    def test_qcontrol_run_script_skips_namespace_wait(self):
        cfg = _MockCfg()
        cfg.openshell.backend = "qcontrol"
        cfg.openshell.backend_binary = "/opt/qcontrol/bin/qcontrol"
        cfg.gateway.host = "127.0.0.1"

        _generate_run_sandbox_script(self.data_dir, "10.200.0.1", cfg)

        content = self._read_script()
        self.assertIn("Waiting for qcontrol runtime", content)
        self.assertNotIn("Waiting for sandbox namespace", content)
        self.assertNotIn("run-sandbox.sh requires root", content)
        self.assertIn("_kill_strays /opt/qcontrol/bin/qcontrol", content)
        self.assertIn("http://127.0.0.1:18790/health", content)
        self.assertNotIn("namespace not created after 30s", content)


class TestDisableSandboxBackendAware(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp(prefix="dclaw-disable-qcontrol-")

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    @patch("defenseclaw.commands.cmd_setup_sandbox._disable_systemd_units")
    @patch("defenseclaw.commands.cmd_setup_sandbox._remove_iptables_rules")
    @patch("defenseclaw.commands.cmd_setup_sandbox._restore_openclaw_ownership")
    @patch("defenseclaw.commands.cmd_setup_sandbox._restore_openclaw_gateway")
    @patch("defenseclaw.commands.cmd_setup_sandbox.subprocess.run")
    def test_qcontrol_disable_skips_native_teardown(
        self,
        mock_run,
        mock_restore_gateway,
        mock_restore_ownership,
        mock_remove_iptables,
        mock_disable_units,
    ):
        mock_run.return_value = SimpleNamespace(returncode=1)
        cfg = default_config()
        cfg.data_dir = self.tmp_dir
        cfg.audit_db = os.path.join(self.tmp_dir, "audit.db")
        cfg.openshell.mode = "standalone"
        cfg.openshell.backend = "qcontrol"
        cfg.gateway.host = "127.0.0.1"
        cfg.save()

        app = AppContext()
        app.cfg = cfg

        _disable_sandbox(app)

        mock_disable_units.assert_not_called()
        mock_remove_iptables.assert_not_called()
        mock_restore_ownership.assert_not_called()
        mock_restore_gateway.assert_not_called()
        self.assertEqual(app.cfg.gateway.host, "127.0.0.1")



class TestPrePairDevice(unittest.TestCase):
    def setUp(self):
        self.data_dir = tempfile.mkdtemp(prefix="dclaw-pair-test-")
        self.sandbox_home = tempfile.mkdtemp(prefix="dclaw-sandbox-home-")
        os.makedirs(os.path.join(self.sandbox_home, ".openclaw"), exist_ok=True)
        self._sudo_patcher = _patch_no_sudo()
        self._sudo_patcher.start()

    def tearDown(self):
        self._sudo_patcher.stop()
        shutil.rmtree(self.data_dir, ignore_errors=True)
        shutil.rmtree(self.sandbox_home, ignore_errors=True)

    def test_no_device_key(self):
        result = _pre_pair_device(self.data_dir, self.sandbox_home)
        self.assertFalse(result)

    def _read_paired(self):
        paired_path = os.path.join(self.sandbox_home, ".openclaw", "devices", "paired.json")
        with open(paired_path) as f:
            return json.load(f)

    def test_with_ed25519_key(self):
        key_data = os.urandom(64)
        key_path = os.path.join(self.data_dir, "device.key")
        with open(key_path, "wb") as f:
            f.write(key_data)

        result = _pre_pair_device(self.data_dir, self.sandbox_home)
        self.assertTrue(result)

        paired = self._read_paired()
        self.assertIsInstance(paired, dict)
        self.assertEqual(len(paired), 1)
        device = list(paired.values())[0]
        self.assertEqual(device["displayName"], "defenseclaw-sidecar")
        self.assertEqual(device["role"], "operator")

    def test_updates_existing_device(self):
        key_data = os.urandom(64)
        key_path = os.path.join(self.data_dir, "device.key")
        with open(key_path, "wb") as f:
            f.write(key_data)

        _pre_pair_device(self.data_dir, self.sandbox_home)
        _pre_pair_device(self.data_dir, self.sandbox_home)

        paired = self._read_paired()
        self.assertEqual(len(paired), 1, "Should update, not duplicate")

    def test_32_byte_pubkey(self):
        key_data = os.urandom(32)
        key_path = os.path.join(self.data_dir, "device.key")
        with open(key_path, "wb") as f:
            f.write(key_data)

        result = _pre_pair_device(self.data_dir, self.sandbox_home)
        self.assertTrue(result)

        paired = self._read_paired()
        self.assertEqual(len(paired), 1)
        device = list(paired.values())[0]
        self.assertEqual(device["displayName"], "defenseclaw-sidecar")

    def test_pem_encoded_key(self):
        import base64

        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        priv = Ed25519PrivateKey.generate()
        seed = priv.private_bytes_raw()
        pub = priv.public_key().public_bytes_raw()

        pem_data = (
            "-----BEGIN ED25519 PRIVATE KEY-----\n"
            + base64.b64encode(seed).decode() + "\n"
            + "-----END ED25519 PRIVATE KEY-----\n"
        )
        key_path = os.path.join(self.data_dir, "device.key")
        with open(key_path, "w") as f:
            f.write(pem_data)

        result = _pre_pair_device(self.data_dir, self.sandbox_home)
        self.assertTrue(result)

        paired = self._read_paired()
        self.assertEqual(len(paired), 1)
        device_id = hashlib.sha256(pub).hexdigest()
        self.assertIn(device_id, paired)
        device = paired[device_id]
        self.assertEqual(device["displayName"], "defenseclaw-sidecar")
        self.assertEqual(device["role"], "operator")
        self.assertEqual(device["deviceId"], device_id)

    def test_pem_key_matches_go_fingerprint(self):
        """Verify Python derives the same device ID as the Go gateway."""
        import base64
        import hashlib

        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from defenseclaw.commands.cmd_setup_sandbox import _extract_ed25519_pubkey

        priv = Ed25519PrivateKey.generate()
        seed = priv.private_bytes_raw()
        pub = priv.public_key().public_bytes_raw()

        pem_data = (
            "-----BEGIN ED25519 PRIVATE KEY-----\n"
            + base64.b64encode(seed).decode() + "\n"
            + "-----END ED25519 PRIVATE KEY-----\n"
        ).encode()

        extracted_pub = _extract_ed25519_pubkey(pem_data)
        self.assertEqual(extracted_pub, pub)
        self.assertEqual(
            hashlib.sha256(extracted_pub).hexdigest(),
            hashlib.sha256(pub).hexdigest(),
        )


# ---------------------------------------------------------------------------
# S4.5 — connector-aware sandbox setup
# ---------------------------------------------------------------------------


class TestValidateSandboxConnector(unittest.TestCase):
    """``_validate_sandbox_connector`` must abort early on non-OpenClaw."""

    def _make_cfg(self, connector_value: str | None) -> object:
        """Build a stand-in for FullConfig that exposes the same surface
        the validator reads from."""
        class _Guardrail:
            def __init__(self, connector: str | None):
                self.connector = connector

        class _Cfg:
            def __init__(self, connector_value: str | None):
                self.guardrail = _Guardrail(connector_value)

            # If callers prefer the modern Config.active_connector
            # entry point, this matches the post-S4.1 shape.
            def active_connector(self) -> str:
                return (self.guardrail.connector or "openclaw").strip().lower() or "openclaw"

        return _Cfg(connector_value)

    def test_openclaw_passes(self):
        from defenseclaw.commands.cmd_setup_sandbox import (
            _validate_sandbox_connector,
        )
        # Should not raise.
        _validate_sandbox_connector(self._make_cfg("openclaw"))

    def test_empty_string_treated_as_openclaw(self):
        from defenseclaw.commands.cmd_setup_sandbox import (
            _validate_sandbox_connector,
        )
        _validate_sandbox_connector(self._make_cfg(""))

    def test_none_treated_as_openclaw(self):
        from defenseclaw.commands.cmd_setup_sandbox import (
            _validate_sandbox_connector,
        )
        _validate_sandbox_connector(self._make_cfg(None))

    def test_codex_aborts_with_clickexception(self):
        import click as _click
        from defenseclaw.commands.cmd_setup_sandbox import (
            _validate_sandbox_connector,
        )
        with self.assertRaises(_click.ClickException) as ctx:
            _validate_sandbox_connector(self._make_cfg("codex"))
        msg = str(ctx.exception.message)
        self.assertIn("guardrail.connector=openclaw", msg)
        self.assertIn("codex", msg.lower())
        # Remediation guidance must point at host mode.
        self.assertIn("defenseclaw setup", msg)

    def test_claudecode_aborts(self):
        import click as _click
        from defenseclaw.commands.cmd_setup_sandbox import (
            _validate_sandbox_connector,
        )
        with self.assertRaises(_click.ClickException):
            _validate_sandbox_connector(self._make_cfg("claudecode"))

    def test_zeptoclaw_aborts(self):
        import click as _click
        from defenseclaw.commands.cmd_setup_sandbox import (
            _validate_sandbox_connector,
        )
        with self.assertRaises(_click.ClickException):
            _validate_sandbox_connector(self._make_cfg("zeptoclaw"))

    def test_uppercase_connector_normalized(self):
        from defenseclaw.commands.cmd_setup_sandbox import (
            _validate_sandbox_connector,
        )
        # Case-insensitive — "OpenClaw" must be accepted.
        _validate_sandbox_connector(self._make_cfg("OpenClaw"))

    def test_whitespace_only_treated_as_openclaw(self):
        from defenseclaw.commands.cmd_setup_sandbox import (
            _validate_sandbox_connector,
        )
        _validate_sandbox_connector(self._make_cfg("   "))


class TestSandboxFrameworkRoots(unittest.TestCase):
    def _make_cfg(self, connector: str) -> object:
        class _Guardrail:
            def __init__(self, c):
                self.connector = c

        class _Cfg:
            def __init__(self, c):
                self.guardrail = _Guardrail(c)

            def active_connector(self) -> str:
                return (self.guardrail.connector or "openclaw").strip().lower()

        return _Cfg(connector)

    def test_openclaw_returns_dotopenclaw(self):
        from defenseclaw.commands.cmd_setup_sandbox import (
            _sandbox_framework_roots,
        )
        roots = _sandbox_framework_roots(self._make_cfg("openclaw"), "/home/sandbox")
        self.assertEqual(roots, ["/home/sandbox/.openclaw"])

    def test_unknown_connector_returns_empty(self):
        from defenseclaw.commands.cmd_setup_sandbox import (
            _sandbox_framework_roots,
        )
        # Defense-in-depth — even if a caller bypasses validation, the
        # iteration over [] is safe.
        self.assertEqual(
            _sandbox_framework_roots(self._make_cfg("codex"), "/home/sandbox"),
            [],
        )


class TestSupportedSandboxConnectors(unittest.TestCase):
    """Lock the supported set so adding a connector requires explicit intent."""

    def test_only_openclaw(self):
        from defenseclaw.commands.cmd_setup_sandbox import (
            SUPPORTED_SANDBOX_CONNECTORS,
        )
        self.assertEqual(SUPPORTED_SANDBOX_CONNECTORS, frozenset({"openclaw"}))


if __name__ == "__main__":
    unittest.main()
