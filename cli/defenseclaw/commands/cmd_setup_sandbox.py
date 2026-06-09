"""Sandbox setup command — defenseclaw sandbox setup."""

from __future__ import annotations

import json as _json
import os
import shutil
import subprocess

import click

from defenseclaw import ux
from defenseclaw.commands.cmd_init_sandbox import (
    _detect_openclaw_home,
    _ensure_sudo_cache,
    _fix_data_dir_ownership,
    _needs_sudo,
    _sudo_prefix,
    _sudo_write,
)
from defenseclaw.config import DEFAULT_SANDBOX_HOME
from defenseclaw.sandbox_backends import (
    build_backend_inputs,
    render_launcher_scripts,
    render_run_sandbox_script,
    render_native_systemd_units,
    resolve_runtime_network,
)
from defenseclaw.context import AppContext, pass_ctx


def _selected_sandbox_backend(cfg) -> str:
    """Return the configured sandbox backend, defaulting to native."""

    if hasattr(cfg.openshell, "effective_backend"):
        return cfg.openshell.effective_backend()
    return getattr(cfg.openshell, "backend", "native") or "native"


def _backend_uses_native_host_ops(backend: str) -> bool:
    """Return True when the backend requires native Linux host orchestration."""

    return backend == "native"


def _resolve_setup_sandbox_home(cfg, sandbox_home: str | None) -> str:
    """Resolve the sandbox home path used by sandbox setup."""

    if sandbox_home:
        return sandbox_home

    configured = (
        cfg.openshell.effective_sandbox_home()
        if hasattr(cfg.openshell, "effective_sandbox_home")
        else getattr(cfg.openshell, "sandbox_home", DEFAULT_SANDBOX_HOME) or DEFAULT_SANDBOX_HOME
    )
    if _selected_sandbox_backend(cfg) == "qcontrol" and configured == DEFAULT_SANDBOX_HOME:
        return os.path.join(cfg.data_dir, "sandbox-home")
    return configured


def _ensure_qcontrol_sandbox_layout(sandbox_home: str) -> None:
    """Create the minimum user-owned sandbox layout required for qcontrol."""

    for rel in (
        "",
        ".openclaw",
        ".openclaw/devices",
        ".openclaw/extensions",
        ".openclaw/agents",
    ):
        os.makedirs(os.path.join(sandbox_home, rel), exist_ok=True)


def _same_path(left: str, right: str) -> bool:
    """Return True when two paths resolve to the same location."""

    try:
        return os.path.samefile(left, right)
    except OSError:
        return os.path.abspath(left) == os.path.abspath(right)


def _read_json_file(path: str) -> dict | None:
    try:
        with open(path) as f:
            value = _json.load(f)
    except (OSError, _json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def _copy_file_if_present(src: str, dst: str, *, mode: int | None = None) -> bool:
    if not os.path.isfile(src):
        return False
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    shutil.copy2(src, dst)
    if mode is not None:
        os.chmod(dst, mode)
    return True


def _filter_sandbox_openclaw_plugins(value: object) -> object:
    """Remove host-specific DefenseClaw plugin paths from copied OpenClaw config."""

    if not isinstance(value, dict):
        return value

    plugins = _json.loads(_json.dumps(value))
    load = plugins.get("load")
    if isinstance(load, dict):
        paths = load.get("paths")
        if isinstance(paths, list):
            load["paths"] = [
                path for path in paths
                if not (isinstance(path, str) and "/extensions/defenseclaw" in path)
            ]
    entries = plugins.get("entries")
    if isinstance(entries, dict):
        entries.pop("defenseclaw", None)
    allow = plugins.get("allow")
    if isinstance(allow, list):
        plugins["allow"] = [item for item in allow if item != "defenseclaw"]
    return plugins


def _seed_qcontrol_openclaw_state(sandbox_home: str, source_home: str | None = None) -> str:
    """Seed qcontrol's sandbox-local OpenClaw state from the host install.

    The native OpenShell path historically reused the real OpenClaw home through
    a symlink. qcontrol uses an isolated state tree, so copy only the runnable
    OpenClaw defaults/auth files needed for inference and keep sandbox-owned
    gateway/MCP settings local.
    """

    source_home = source_home or _detect_openclaw_home()
    if not source_home:
        return "skipped (host OpenClaw not found)"

    source_home = os.path.expanduser(source_home)
    sandbox_openclaw = os.path.join(sandbox_home, ".openclaw")
    if _same_path(source_home, sandbox_openclaw):
        return "skipped (host and sandbox OpenClaw homes match)"

    source_config = os.path.join(source_home, "openclaw.json")
    source_json = _read_json_file(source_config)
    if source_json is None:
        return "skipped (host openclaw.json missing or invalid)"

    dest_config = os.path.join(sandbox_openclaw, "openclaw.json")
    dest_json = _read_json_file(dest_config) or {}
    preserved_gateway = dest_json.get("gateway")
    preserved_mcp = dest_json.get("mcp")

    copied_keys = 0
    for key in (
        "agents",
        "auth",
        "models",
        "plugins",
        "tools",
        "skills",
        "hooks",
        "session",
    ):
        if key not in source_json:
            continue
        dest_json[key] = (
            _filter_sandbox_openclaw_plugins(source_json[key])
            if key == "plugins"
            else _json.loads(_json.dumps(source_json[key]))
        )
        copied_keys += 1

    if preserved_gateway is not None:
        dest_json["gateway"] = preserved_gateway
    if preserved_mcp is not None:
        dest_json["mcp"] = preserved_mcp

    defaults = dest_json.get("agents", {}).get("defaults")
    if isinstance(defaults, dict) and defaults.get("workspace"):
        defaults["workspace"] = os.path.join(sandbox_openclaw, "workspace")

    os.makedirs(os.path.dirname(dest_config), exist_ok=True)
    with open(dest_config, "w") as f:
        f.write(_json.dumps(dest_json, indent=2, ensure_ascii=False) + "\n")

    source_agent = os.path.join(source_home, "agents", "main", "agent")
    dest_agent = os.path.join(sandbox_openclaw, "agents", "main", "agent")
    copied_files = 0
    for filename in ("auth-profiles.json", "auth-state.json"):
        if _copy_file_if_present(
            os.path.join(source_agent, filename),
            os.path.join(dest_agent, filename),
            mode=0o600,
        ):
            copied_files += 1
    if _copy_file_if_present(
        os.path.join(source_agent, "models.json"),
        os.path.join(dest_agent, "models.json"),
    ):
        copied_files += 1

    return f"seeded from {source_home} ({copied_keys} config keys, {copied_files} files)"


def _detect_qcontrol_config_dir() -> str | None:
    """Detect the operator's qcontrol config directory.

    Mirrors OpenClaw home detection: prefer SUDO_USER's home when setup is run
    through sudo, then the current user's home, then root.
    """

    import pwd as _pwd

    candidates: list[str] = []
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user:
        try:
            pw = _pwd.getpwnam(sudo_user)
            candidates.append(os.path.join(pw.pw_dir, ".config", "qcontrol"))
        except KeyError:
            pass

    candidates.append(os.path.expanduser("~/.config/qcontrol"))
    if os.path.exists("/root/.config/qcontrol"):
        candidates.append("/root/.config/qcontrol")

    seen: set[str] = set()
    for candidate in candidates:
        resolved = os.path.realpath(candidate)
        if resolved in seen:
            continue
        seen.add(resolved)
        if os.path.isdir(candidate):
            return candidate
    return None


def _seed_qcontrol_config(sandbox_home: str, source_config_dir: str | None = None) -> str:
    """Copy the operator's qcontrol config into the sandbox-local HOME."""

    source_config_dir = (
        os.path.expanduser(source_config_dir)
        if source_config_dir
        else _detect_qcontrol_config_dir()
    )
    if not source_config_dir:
        return "skipped (host qcontrol config not found)"
    if not os.path.isdir(source_config_dir):
        return "skipped (host qcontrol config not found)"

    dest_config_dir = os.path.join(sandbox_home, ".config", "qcontrol")
    if _same_path(source_config_dir, dest_config_dir):
        return "skipped (host and sandbox qcontrol config match)"

    if os.path.exists(dest_config_dir):
        shutil.rmtree(dest_config_dir)
    os.makedirs(os.path.dirname(dest_config_dir), exist_ok=True)
    shutil.copytree(source_config_dir, dest_config_dir)
    return f"seeded from {source_config_dir}"


def _write_backend_managed_file(cfg, path: str, content: str, mode: int = 0o644) -> bool:
    """Write a backend-managed file using the backend's expected ownership model."""

    if _selected_sandbox_backend(cfg) == "qcontrol":
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(content)
        os.chmod(path, mode)
        return True
    return _sudo_write(content, path, mode=mode)


def _read_backend_managed_json(cfg, path: str) -> dict | None:
    """Read a backend-managed JSON file using the backend's ownership model."""

    if _selected_sandbox_backend(cfg) == "qcontrol":
        try:
            with open(path) as f:
                return _json.load(f)
        except (OSError, _json.JSONDecodeError):
            return None
    return _sudo_read_json(path)


def _sudo_read_json(path: str) -> dict | None:
    """Read a JSON file that may require sudo (e.g. inside /home/sandbox/)."""
    try:
        if _needs_sudo():
            result = subprocess.run(
                [*_sudo_prefix(), "cat", path],
                capture_output=True, text=True, check=True,
            )
            return _json.loads(result.stdout)
        with open(path) as f:
            return _json.load(f)
    except (OSError, _json.JSONDecodeError, subprocess.CalledProcessError):
        return None


def restore_sandbox_ownership_if_needed(cfg) -> None:
    """Restore sandbox ownership of the framework root dir if running in standalone mode.

    Iterates over every framework root reported by
    :func:`_sandbox_framework_roots` so non-OpenClaw connectors get the
    same treatment if/when they're added to :data:`SUPPORTED_SANDBOX_CONNECTORS`.
    """
    if not cfg.openshell.is_standalone():
        return
    sandbox_home = cfg.openshell.effective_sandbox_home()
    for root in _sandbox_framework_roots(cfg, sandbox_home):
        target = os.path.realpath(root)
        try:
            subprocess.run(
                [*_sudo_prefix(), "chown", "-R", "sandbox:sandbox", target],
                capture_output=True, check=False,
            )
        except FileNotFoundError:
            return


# ---------------------------------------------------------------------------
# Connector validation (S4.5)
# ---------------------------------------------------------------------------

# Connectors whose sandbox lifecycle DefenseClaw can drive end-to-end.
# Currently only OpenClaw — Codex / Claude Code / ZeptoClaw don't expose a
# headless server-mode binary that can be supervised by openshell-sandbox,
# so we fail-fast rather than silently writing OpenClaw paths into their
# config trees.
SUPPORTED_SANDBOX_CONNECTORS: frozenset[str] = frozenset({"openclaw"})


def _resolve_active_connector(cfg) -> str:
    """Return the active connector name, normalized to lowercase.

    Mirrors :meth:`Config.active_connector` but tolerates older
    in-process configs that haven't been migrated yet.
    """
    if hasattr(cfg, "active_connector") and callable(cfg.active_connector):
        try:
            return (cfg.active_connector() or "openclaw").lower()
        except Exception:
            pass
    if hasattr(cfg, "guardrail") and hasattr(cfg.guardrail, "connector"):
        return (cfg.guardrail.connector or "openclaw").strip().lower() or "openclaw"
    return "openclaw"


def _validate_sandbox_connector(cfg) -> None:
    """Abort sandbox setup when the active connector isn't OpenClaw.

    Raises a ``click.ClickException`` with a clear remediation message so
    operators don't end up with a half-wired sandbox pointing at
    ``$SANDBOX_HOME/.openclaw`` when they actually run Codex.
    """
    connector = _resolve_active_connector(cfg)
    if connector in SUPPORTED_SANDBOX_CONNECTORS:
        return
    raise click.ClickException(
        "Sandbox mode currently requires guardrail.connector=openclaw. "
        f"Active connector is '{connector}'.\n\n"
        "  Options:\n"
        "    1. Switch to host mode for this connector: defenseclaw setup\n"
        "    2. Set guardrail.connector=openclaw in ~/.defenseclaw/config.yaml\n"
        "       and re-run 'defenseclaw sandbox setup'.\n\n"
        "  Tracked under S4.5/F23 — Codex, Claude Code, and ZeptoClaw\n"
        "  sandbox lifecycles will be added in a follow-up PR."
    )


def _sandbox_framework_roots(cfg, sandbox_home: str) -> list[str]:
    """Return the directories the sandbox setup needs to chown / ACL.

    For OpenClaw this is ``$SANDBOX_HOME/.openclaw``. The return value is
    a list so future connectors can declare multiple roots
    (e.g. ``$SANDBOX_HOME/.codex`` plus a shared cache dir) without
    touching every callsite.
    """
    connector = _resolve_active_connector(cfg)
    if connector == "openclaw":
        return [os.path.join(sandbox_home, ".openclaw")]
    # Non-OpenClaw connectors should never reach this code path — see
    # _validate_sandbox_connector above. Returning [] keeps the
    # iteration safe if a caller bypasses validation.
    return []


def _find_openclaw_binary() -> str:
    """Locate the openclaw binary for use in generated launcher scripts.

    Checks system PATH first, then the invoking user's npm global prefix
    (which may not be on PATH, especially under sudo).
    """
    found = shutil.which("openclaw")
    if found:
        return found

    sudo_user = os.environ.get("SUDO_USER") or os.environ.get("USER", "")
    if sudo_user:
        try:
            import pwd as _pwd
            pw = _pwd.getpwnam(sudo_user)
            result = subprocess.run(
                ["sudo", "-u", sudo_user, "npm", "config", "get", "prefix"],
                capture_output=True, text=True, timeout=10,
            )
            if result.returncode == 0:
                prefix = result.stdout.strip()
                if prefix:
                    candidate = os.path.join(prefix, "bin", "openclaw")
                    if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                        return candidate

            for bindir in [".local/bin", ".nvm/current/bin"]:
                candidate = os.path.join(pw.pw_dir, bindir, "openclaw")
                if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                    return candidate
        except (KeyError, FileNotFoundError, subprocess.TimeoutExpired):
            pass

    return "openclaw"


# ---------------------------------------------------------------------------
# setup sandbox
# ---------------------------------------------------------------------------

@click.command("setup")
@click.option("--sandbox-ip", default="10.200.0.2", help="Bridge IP of the sandbox (default: 10.200.0.2)")
@click.option("--host-ip", default="10.200.0.1", help="Bridge IP of the host (default: 10.200.0.1)")
@click.option("--sandbox-home", default=None, help="Sandbox user home directory (default: /home/sandbox)")
@click.option("--openclaw-port", type=int, default=18789, help="OpenClaw gateway port inside sandbox")
@click.option(
    "--policy",
    type=click.Choice(["default", "strict", "permissive"]),
    default="permissive",
    help="Network policy template",
)
@click.option("--dns", default="8.8.8.8,1.1.1.1", help="DNS nameservers (comma-separated, or 'host')")
@click.option("--no-auto-pair", is_flag=True, help="Disable automatic device pre-pairing")
@click.option("--no-host-networking", is_flag=True,
              help="Skip host-side iptables rules (DNS, UI forwarding, MASQUERADE)")
@click.option("--no-guardrail", is_flag=True,
              help="Skip guardrail network setup (API_PORT + GUARDRAIL_PORT iptables)")
@click.option("--disable", is_flag=True, help="Revert to host mode (no sandbox)")
@click.option("--non-interactive", is_flag=True, help="Skip confirmation prompts")
@pass_ctx
def setup_sandbox(
    app: AppContext,
    sandbox_ip: str,
    host_ip: str,
    sandbox_home: str | None,
    openclaw_port: int,
    policy: str,
    dns: str,
    no_auto_pair: bool,
    no_host_networking: bool,
    no_guardrail: bool,
    disable: bool,
    non_interactive: bool,
) -> None:
    """Configure DefenseClaw for openshell-sandbox standalone mode.

    Full orchestration: configures networking, generates systemd units,
    patches OpenClaw config, sets up device pairing, and installs policy.

    \b
    Example:
      defenseclaw sandbox setup --sandbox-ip 10.200.0.2 --host-ip 10.200.0.1
      defenseclaw sandbox setup --policy strict --no-auto-pair
      defenseclaw sandbox setup --disable
    """
    import platform

    from defenseclaw.commands.cmd_setup import (
        _mask,
        _save_secret_to_dotenv,
    )

    if not app.cfg:
        from defenseclaw.config import load
        app.cfg = load()
    if not app.store:
        from defenseclaw.db import Store
        from defenseclaw.logger import Logger
        app.store = Store(app.cfg.audit_db)
        app.logger = Logger(app.store, app.cfg.splunk)
    backend = _selected_sandbox_backend(app.cfg)

    connector = (app.cfg.guardrail.connector or "openclaw").lower()
    if connector != "openclaw" and not disable:
        click.echo(
            f"  ERROR: Sandbox setup currently requires the OpenClaw connector.\n"
            f"  Active connector: {connector}\n"
            f"  Change with: defenseclaw setup guardrail --connector openclaw",
            err=True,
        )
        raise SystemExit(1)

    if disable:
        if _backend_uses_native_host_ops(backend):
            _ensure_sudo_cache()
        _disable_sandbox(app)
        return

    if _backend_uses_native_host_ops(backend) and platform.system() != "Linux":
        click.echo("  ERROR: Sandbox mode requires Linux.", err=True)
        raise SystemExit(1)

    # S4.5 — sandbox mode is OpenClaw-only today.
    #
    # Every helper below this point assumes ``$SANDBOX_HOME/.openclaw`` is the
    # framework root, runs ``openclaw gateway run`` inside the sandbox, and
    # patches ``openclaw.json``. Codex / Claude Code / ZeptoClaw don't have
    # equivalents in their sandbox-friendly form yet, so failing fast here is
    # safer than silently wiring DefenseClaw to write OpenClaw paths into a
    # Codex-only host.
    _validate_sandbox_connector(app.cfg)

    if _backend_uses_native_host_ops(backend):
        _ensure_sudo_cache()

    sandbox_home = _resolve_setup_sandbox_home(app.cfg, sandbox_home)
    data_dir = app.cfg.data_dir
    runtime_network = resolve_runtime_network(
        backend,
        host_ip=host_ip,
        sandbox_ip=sandbox_ip,
    )

    click.echo()
    ux.section("Configuring sandbox mode")

    # 1. Validate prerequisites
    if _backend_uses_native_host_ops(backend):
        _validate_sandbox_prerequisites(sandbox_home)
    else:
        _ensure_qcontrol_sandbox_layout(sandbox_home)

    # 2. Configure DefenseClaw
    app.cfg.openshell.mode = "standalone"
    app.cfg.openshell.sandbox_home = sandbox_home
    if no_auto_pair:
        app.cfg.openshell.auto_pair = False
    if no_host_networking:
        app.cfg.openshell.host_networking = False
    if no_guardrail:
        app.cfg.guardrail.enabled = False

    app.cfg.gateway.host = runtime_network.gateway_host
    app.cfg.gateway.port = openclaw_port
    if app.cfg.guardrail.enabled:
        app.cfg.guardrail.host = runtime_network.guardrail_host
    app.cfg.gateway.watcher.enabled = True
    app.cfg.gateway.watcher.skill.enabled = True
    app.cfg.gateway.watcher.skill.take_action = True

    app.cfg.claw.home_dir = os.path.join(sandbox_home, ".openclaw")
    app.cfg.claw.config_file = os.path.join(sandbox_home, ".openclaw", "openclaw.json")

    click.echo(f"    {ux.bold('openshell.mode:')}       standalone")
    click.echo(f"    {ux.bold('openshell.backend:')}    {backend}")
    click.echo(f"    {ux.bold('openshell.sandbox_home:')} {sandbox_home}")
    click.echo(f"    {ux.bold('openshell.host_networking:')} {app.cfg.openshell.host_networking}")
    click.echo(f"    {ux.bold('gateway.host:')}         {app.cfg.gateway.host}")
    if app.cfg.guardrail.enabled:
        click.echo(f"    {ux.bold('guardrail.host:')}       {app.cfg.guardrail.host}")
    else:
        click.echo(
            f"    {ux.bold('guardrail:')}            disabled (use 'defenseclaw setup guardrail' to enable)"
        )
    click.echo(f"    {ux.bold('claw.home_dir:')}        {app.cfg.claw.home_dir}")

    # 3. Seed and read OpenClaw config (token resolution deferred to after pairing — step 9b).
    oc_config = os.path.join(sandbox_home, ".openclaw", "openclaw.json")
    if backend == "qcontrol":
        click.echo(
            f"    {ux.bold('openclaw state:')}      "
            f"{_seed_qcontrol_openclaw_state(sandbox_home)}"
        )
        click.echo(
            f"    {ux.bold('qcontrol config:')}     "
            f"{_seed_qcontrol_config(sandbox_home)}"
        )
    oc_json = _read_backend_managed_json(app.cfg, oc_config)
    if oc_json is None and backend == "qcontrol":
        _patch_openclaw_gateway(
            oc_config,
            openclaw_port,
            existing_cfg={},
            host_ip=runtime_network.guardrail_host,
            bind=runtime_network.openclaw_bind,
            backend=backend,
        )
        oc_json = _read_backend_managed_json(app.cfg, oc_config)

    # 4. Install policy template
    _install_policy_template(data_dir, policy)
    click.echo(f"    {ux.bold('policy template:')}      {policy}")

    # 5. Generate DNS resolv.conf (only when host networking is active)
    if app.cfg.openshell.host_networking:
        _generate_resolv_conf(data_dir, dns)
        click.echo(f"    {ux.bold('dns nameservers:')}      {dns}")
    else:
        dns_backend = "qcontrol" if backend == "qcontrol" else "openshell-sandbox"
        click.echo(
            f"    {ux.bold('dns:')}                  managed by {dns_backend} (host networking disabled)"
        )

    # 6. Patch sandbox-side OpenClaw config (port + bind + guardrail baseUrl)
    if oc_json is not None:
        _patch_openclaw_gateway(
            oc_config,
            openclaw_port,
            existing_cfg=oc_json,
            host_ip=runtime_network.guardrail_host,
            bind=runtime_network.openclaw_bind,
            backend=backend,
        )
        click.echo(
            "    openclaw.json:        patched "
            f"(gateway.port={openclaw_port}, gateway.bind={runtime_network.openclaw_bind})"
        )

    # 7. Generate systemd unit files
    if _backend_uses_native_host_ops(backend):
        _generate_systemd_units(data_dir, sandbox_home, host_ip, sandbox_ip, app.cfg)
        click.echo(f"    systemd units:        generated in {data_dir}")
    else:
        click.echo("    systemd units:        skipped (qcontrol backend)")

    # 8. Generate launcher scripts
    _generate_launcher_scripts(data_dir, sandbox_home, host_ip, sandbox_ip, app.cfg)
    click.echo(f"    launcher scripts:     generated in {data_dir}")

    # 9. Device pre-pairing
    if not no_auto_pair:
        paired = _pre_pair_device(data_dir, sandbox_home)
        if paired:
            click.echo("    device pairing:       pre-paired")
        else:
            click.echo("    device pairing:       skipped (device.key not found)")
    else:
        click.echo("    device pairing:       manual (--no-auto-pair)")

    # 9b. Read the shared gateway.auth.token from openclaw.json.
    #     This is the canonical auth token — device-auth.json is a client-side
    #     cache used by the OpenClaw Node.js client, not by our Go gateway.
    detected_token = (oc_json or {}).get("gateway", {}).get("auth", {}).get("token", "")

    if detected_token:
        _save_secret_to_dotenv("OPENCLAW_GATEWAY_TOKEN", detected_token, data_dir)
        app.cfg.gateway.token = ""
        app.cfg.gateway.token_env = "OPENCLAW_GATEWAY_TOKEN"
        click.echo(f"    gateway.token:        detected ({_mask(detected_token)})")
    else:
        click.echo("    gateway.token:        not found (sidecar will auto-detect on connect)")

    # 10a. CodeGuard native assets are opt-in and must be installed
    # explicitly with `defenseclaw codeguard install`.
    click.echo("    codeguard:           skipped (explicit opt-in required)")

    # 10b. Install guardrail plugin into the sandbox-owned OpenClaw extensions
    if app.cfg.guardrail.enabled:
        _install_guardrail_plugin_to_sandbox(sandbox_home)

    # 11. Fix ownership and traversal — all files written above (openclaw.json
    #     patch, paired.json, policy templates) were created as the invoking
    #     user.  Restore sandbox ownership so the OpenClaw process can
    #     read/write them.  Also ensure parent directories (e.g. /root/) have
    #     o+x so the sandbox user can follow the symlink to the real OpenClaw home.
    if _backend_uses_native_host_ops(backend):
        oc_target = os.path.realpath(os.path.join(sandbox_home, ".openclaw"))
        try:
            subprocess.run(
                [*_sudo_prefix(), "chown", "-R", "sandbox:sandbox", oc_target],
                capture_output=True, check=False,
            )
        except FileNotFoundError:
            pass

        from defenseclaw.commands.cmd_init_sandbox import _ensure_parent_traversal
        _ensure_parent_traversal(oc_target)

    # 12. Add invoking user to sandbox group so the gateway watcher can
    #     observe skill/extension directories owned by sandbox:sandbox.
    if _backend_uses_native_host_ops(backend):
        _add_user_to_sandbox_group()
        _grant_watcher_acls(sandbox_home, app.cfg)

    # 13. Save config
    app.cfg.save()

    # 14. Stop host-side OpenClaw — the sandbox will run its own instance.
    #     Leaving the host one running causes duplicate openclaw-gateway
    #     processes and token conflicts.
    _stop_host_openclaw()

    # 15. Install systemd units and launcher scripts (if systemd present)
    has_systemd = _backend_uses_native_host_ops(backend) and shutil.which("systemctl") is not None
    installed = _install_systemd_units(data_dir) if has_systemd else False

    # 16. Generate convenience run-sandbox.sh for non-systemd environments
    _generate_run_sandbox_script(data_dir, host_ip, app.cfg)

    # 17. Fix data_dir ownership — files written by root (systemd units,
    #     scripts, config) should be owned by the invoking user.
    if _backend_uses_native_host_ops(backend):
        _fix_data_dir_ownership(data_dir)

    ux.banner("Summary")
    ux.ok("Sandbox mode configured successfully.")

    if installed:
        ux.ok("Systemd units installed and daemon reloaded")
        click.echo()
        ux.section("Next steps")
        click.echo("    1. Start the sandbox:")
        click.echo("       sudo systemctl start defenseclaw-sandbox.target")
        click.echo()
        click.echo("    2. (Re)start the gateway:")
        click.echo("       defenseclaw-gateway start")
        click.echo()
        click.echo("  Stop:")
        click.echo("       sudo systemctl stop defenseclaw-sandbox.target")
        click.echo()
        click.echo("  Logs:")
        click.echo("       sudo journalctl -u openshell-sandbox -f")
        click.echo(f"       {data_dir}/gateway.log")
        click.echo(f"       {data_dir}/gateway.jsonl  (structured verdicts/judge/lifecycle)")
    elif has_systemd:
        ux.warn("Systemd units were generated but could not be installed automatically.")
        ux.subhead(f"Files are at: {data_dir}/systemd/ and {data_dir}/scripts/")
        click.echo()
        ux.section("Next steps")
        click.echo("    1. Install systemd units manually (requires root):")
        click.echo(f"       sudo cp {data_dir}/systemd/*.service /etc/systemd/system/")
        click.echo(f"       sudo cp {data_dir}/systemd/*.target /etc/systemd/system/")
        click.echo("       sudo mkdir -p /usr/local/lib/defenseclaw")
        click.echo(f"       sudo cp {data_dir}/scripts/*.sh /usr/local/lib/defenseclaw/")
        click.echo("       sudo chmod +x /usr/local/lib/defenseclaw/*.sh")
        click.echo("       sudo systemctl daemon-reload")
        click.echo()
        click.echo("    2. Start the sandbox:")
        click.echo("       sudo systemctl start defenseclaw-sandbox.target")
        click.echo()
        click.echo("    3. (Re)start the gateway:")
        click.echo("       defenseclaw-gateway start")
        click.echo()
        click.echo("  Stop:")
        click.echo("       sudo systemctl stop defenseclaw-sandbox.target")
        click.echo()
        click.echo("  Logs:")
        click.echo("       sudo journalctl -u openshell-sandbox -f")
        click.echo(f"       {data_dir}/gateway.log")
        click.echo(f"       {data_dir}/gateway.jsonl  (structured verdicts/judge/lifecycle)")
    else:
        if _backend_uses_native_host_ops(backend):
            ux.subhead("No systemd detected (container/minimal environment).")
        else:
            ux.subhead("qcontrol backend configured (no native systemd setup required).")
        click.echo()
        ux.section("Next steps")
        click.echo("    1. Start the sandbox manually:")
        if _backend_uses_native_host_ops(backend):
            click.echo(f"       sudo {data_dir}/scripts/run-sandbox.sh")
        else:
            click.echo(f"       {data_dir}/scripts/run-sandbox.sh")
        click.echo()
        click.echo("  Stop:")
        if _backend_uses_native_host_ops(backend):
            click.echo(f"       sudo {data_dir}/scripts/run-sandbox.sh stop")
        else:
            click.echo(f"       {data_dir}/scripts/run-sandbox.sh stop")
        click.echo()
        click.echo("  Logs:")
        click.echo(f"       {data_dir}/gateway.log")
        click.echo(f"       {data_dir}/gateway.jsonl  (structured verdicts/judge/lifecycle)")
    click.echo()


def _restore_openclaw_ownership(data_dir: str, sandbox_home: str) -> None:
    """Restore original ownership of the OpenClaw home directory from backup.

    Reads the backup file saved during init, runs chown -R to restore
    original uid:gid, removes the symlink from sandbox home, and
    deletes the backup file.
    """
    import json as _json_mod

    from defenseclaw.commands.cmd_init_sandbox import OPENCLAW_OWNERSHIP_BACKUP

    backup_path = os.path.join(data_dir, OPENCLAW_OWNERSHIP_BACKUP)
    if not os.path.isfile(backup_path):
        return

    try:
        with open(backup_path) as f:
            backup = _json_mod.load(f)
    except (OSError, _json_mod.JSONDecodeError) as exc:
        click.echo(f"  Ownership:     failed to read backup ({exc})")
        return

    openclaw_home = backup.get("openclaw_home", "")
    uid = backup.get("original_uid")
    gid = backup.get("original_gid")

    if not openclaw_home or uid is None or gid is None:
        click.echo("  Ownership:     invalid backup data")
        return

    # Restore ownership
    try:
        result = subprocess.run(
            [*_sudo_prefix(), "chown", "-R", f"{uid}:{gid}", openclaw_home],
            capture_output=True, text=True,
        )
        if result.returncode == 0:
            click.echo(f"  Ownership:     restored to {uid}:{gid} on {openclaw_home}")
        else:
            click.echo(f"  Ownership:     restore failed ({result.stderr.strip()})")
    except FileNotFoundError:
        click.echo("  Ownership:     chown not found")

    # Restore parent directory permissions (remove o+x we added).
    # Validate each path is a true ancestor of openclaw_home and
    # the mode is sane to guard against tampered backup files.
    real_oc_home = os.path.realpath(openclaw_home)
    for entry in backup.get("parents_modified", []):
        ppath = entry.get("path", "")
        orig_mode = entry.get("original_mode", "")
        if not ppath or not orig_mode:
            continue
        real_ppath = os.path.realpath(ppath)
        if not real_oc_home.startswith(real_ppath + "/"):
            click.echo(f"  Traversal:     skipping non-ancestor {ppath}")
            continue
        try:
            mode_int = int(orig_mode, 8)
        except ValueError:
            click.echo(f"  Traversal:     skipping invalid mode {orig_mode!r}")
            continue
        if mode_int & 0o002:
            click.echo(f"  Traversal:     skipping world-writable mode {orig_mode}")
            continue
        result = subprocess.run(
            [*_sudo_prefix(), "chmod", oct(mode_int)[-4:], real_ppath],
            capture_output=True, check=False,
        )
        if result.returncode == 0:
            click.echo(f"  Traversal:     restored {ppath} to {orig_mode}")

    # Remove symlink from sandbox home
    symlink_path = os.path.join(sandbox_home, ".openclaw")
    if os.path.islink(symlink_path):
        result = subprocess.run(
            [*_sudo_prefix(), "rm", "-f", symlink_path],
            capture_output=True, text=True,
        )
        if result.returncode == 0:
            click.echo(f"  Symlink:       removed {symlink_path}")
        else:
            click.echo(f"  Symlink:       remove failed ({result.stderr.strip()})")

    # Remove backup file
    try:
        os.remove(backup_path)
    except OSError:
        pass


def _disable_sandbox(app: AppContext) -> None:
    """Revert to host mode: restore OpenClaw ownership, clean up symlink, reset config."""
    backend = _selected_sandbox_backend(app.cfg)
    sandbox_home = app.cfg.openshell.effective_sandbox_home()

    # Capture current sandbox IPs/port before resetting config.
    # gateway.host may already be reset to 127.0.0.1 if --disable ran before,
    # so fall back to the well-known default sandbox IP.
    cfg_host = app.cfg.gateway.host
    sandbox_ip = cfg_host if cfg_host not in ("127.0.0.1", "localhost", "") else "10.200.0.2"
    openclaw_port = int(app.cfg.gateway.port)

    # 1. Stop and disable systemd units
    if _backend_uses_native_host_ops(backend):
        _disable_systemd_units()

    # 2. Remove iptables rules
    if _backend_uses_native_host_ops(backend) and app.cfg.openshell.host_networking:
        _remove_iptables_rules(sandbox_ip, openclaw_port)

    # 3. Restore gateway config in openclaw.json BEFORE removing the symlink
    oc_config = os.path.join(sandbox_home, ".openclaw", "openclaw.json")
    oc_exists = subprocess.run(
        [*_sudo_prefix(), "test", "-f", oc_config], capture_output=True,
    ).returncode == 0
    if oc_exists:
        _restore_openclaw_gateway(oc_config)

    # 4. Restore original OpenClaw ownership and remove symlink
    if _backend_uses_native_host_ops(backend):
        _restore_openclaw_ownership(app.cfg.data_dir, sandbox_home)

    app.cfg.openshell.mode = ""
    app.cfg.gateway.host = "127.0.0.1"
    app.cfg.gateway.port = 18789
    app.cfg.guardrail.host = "localhost"
    app.cfg.gateway.watcher.enabled = False
    app.cfg.claw.home_dir = "~/.openclaw"
    app.cfg.claw.config_file = "~/.openclaw/openclaw.json"
    app.cfg.claw.openclaw_home_original = ""
    app.cfg.save()
    click.echo("  Sandbox mode disabled. Config reverted to host mode.")
    click.echo("  Re-run 'defenseclaw setup guardrail' to update openclaw.json baseUrl.")


def _disable_systemd_units() -> None:
    """Stop and disable sandbox systemd units."""
    units = ["defenseclaw-sandbox.target", "openshell-sandbox.service"]
    for unit in units:
        subprocess.run(
            [*_sudo_prefix(), "systemctl", "stop", unit],
            capture_output=True, check=False,
        )
        subprocess.run(
            [*_sudo_prefix(), "systemctl", "disable", unit],
            capture_output=True, check=False,
        )
    subprocess.run(
        [*_sudo_prefix(), "systemctl", "daemon-reload"],
        capture_output=True, check=False,
    )
    click.echo("  Systemd:       sandbox units stopped and disabled")


def _remove_iptables_rules(sandbox_ip: str, openclaw_port: int) -> None:
    """Remove iptables NAT rules added during sandbox setup."""
    rules = [
        ["-t", "nat", "-D", "OUTPUT", "-d", "127.0.0.1",
         "-p", "tcp", "--dport", str(openclaw_port),
         "-j", "DNAT", "--to-destination", f"{sandbox_ip}:{openclaw_port}"],
        ["-t", "nat", "-D", "POSTROUTING", "-d", sandbox_ip,
         "-p", "tcp", "--dport", str(openclaw_port),
         "-j", "MASQUERADE"],
        ["-t", "nat", "-D", "POSTROUTING", "-s", "10.200.0.0/24",
         "-p", "udp", "--dport", "53",
         "-j", "MASQUERADE"],
    ]
    removed = 0
    for rule in rules:
        result = subprocess.run(
            [*_sudo_prefix(), "iptables", *rule],
            capture_output=True, check=False,
        )
        if result.returncode == 0:
            removed += 1
    subprocess.run(
        [*_sudo_prefix(), "sysctl", "-w", "net.ipv4.conf.all.route_localnet=0"],
        capture_output=True, check=False,
    )
    if removed > 0:
        click.echo(f"  iptables:      removed {removed} NAT rules")
    else:
        click.echo("  iptables:      clean (already removed by sandbox shutdown)")


def _validate_sandbox_prerequisites(sandbox_home: str) -> None:
    """Check that required prerequisites exist; abort if missing."""
    import pwd
    missing: list[str] = []
    try:
        pwd.getpwnam("sandbox")
    except KeyError:
        missing.append("'sandbox' user not found")

    if not os.path.isdir(sandbox_home):
        missing.append(f"sandbox home {sandbox_home} does not exist")

    if missing:
        detail = "\n  ".join(f"- {m}" for m in missing)
        raise click.ClickException(
            f"Sandbox not initialized. Run 'defenseclaw sandbox init' first.\n  {detail}"
        )


def _add_user_to_sandbox_group() -> None:
    """Add the invoking user to the sandbox group.

    This lets the gateway's file watcher (running as the invoking user)
    read skill/extension directories owned by sandbox:sandbox.
    """
    sudo_user = os.environ.get("SUDO_USER") or os.environ.get("USER", "")
    if not sudo_user or sudo_user in ("root", "sandbox"):
        return

    import grp
    try:
        members = grp.getgrnam("sandbox").gr_mem
    except KeyError:
        return

    if sudo_user in members:
        return

    result = subprocess.run(
        [*_sudo_prefix(), "usermod", "-aG", "sandbox", sudo_user],
        capture_output=True, text=True,
    )
    if result.returncode == 0:
        click.echo(f"    group membership:    {sudo_user} added to sandbox group")
        msg = ux.dim("(log out and back in for this to take effect)")
        click.echo(f"                         {msg}")
    else:
        click.echo(f"    group membership:    failed ({result.stderr.strip()})", err=True)


def _grant_watcher_acls(sandbox_home: str, cfg) -> None:
    """Grant the invoking user read+execute ACLs on sandbox directories.

    The gateway watcher runs as the invoking user and needs to traverse
    sandbox-owned directories to watch for skill/plugin changes. Group
    membership alone requires a re-login; setfacl takes effect immediately.
    """
    sudo_user = os.environ.get("SUDO_USER") or os.environ.get("USER", "")
    if not sudo_user or sudo_user in ("root", "sandbox"):
        return

    if not shutil.which("setfacl"):
        return

    oc_home = os.path.join(sandbox_home, ".openclaw")
    dirs = [
        sandbox_home,
        oc_home,
        os.path.join(oc_home, "skills"),
        os.path.join(oc_home, "workspace"),
        os.path.join(oc_home, "workspace", "skills"),
        os.path.join(oc_home, "extensions"),
    ]
    # The gateway also needs to read openclaw.json for skill dir autodiscovery
    files = [
        os.path.join(oc_home, "openclaw.json"),
    ]

    granted = 0
    for d in dirs:
        if not os.path.isdir(d):
            continue
        result = subprocess.run(
            [*_sudo_prefix(), "setfacl", "-m", f"u:{sudo_user}:rx,m::rx", d],
            capture_output=True, check=False,
        )
        if result.returncode == 0:
            granted += 1
    for f in files:
        if not os.path.isfile(f):
            continue
        result = subprocess.run(
            [*_sudo_prefix(), "setfacl", "-m", f"u:{sudo_user}:r,m::r", f],
            capture_output=True, check=False,
        )
        if result.returncode == 0:
            granted += 1
    if granted:
        click.echo(f"    watcher ACLs:        granted read access on {granted} paths")


def _stop_host_openclaw() -> None:
    """Stop the host-side OpenClaw gateway before the sandbox starts its own.

    Only targets processes owned by the invoking user (SUDO_USER or USER),
    never the sandbox user's processes.
    """
    sudo_user = os.environ.get("SUDO_USER") or os.environ.get("USER", "")
    if not sudo_user or sudo_user in ("root", "sandbox"):
        return

    result = subprocess.run(
        ["pgrep", "-u", sudo_user, "-f", "openclaw-gateway"],
        capture_output=True, text=True,
    )
    if result.returncode != 0 or not result.stdout.strip():
        return

    openclaw_bin = _find_openclaw_binary()
    if not openclaw_bin:
        return

    # Always run as the original user — we're stopping *their* gateway,
    # and we may be running as root via sudo.
    run_as = ["sudo", "-u", sudo_user] if os.getuid() == 0 else []
    try:
        subprocess.run(
            [*run_as, openclaw_bin, "gateway", "stop"],
            capture_output=True, timeout=10,
        )
        click.echo("    host openclaw:       stopped (sandbox will run its own)")
    except subprocess.TimeoutExpired:
        click.echo("    host openclaw:       stop timed out (kill manually if needed)")


def _install_codeguard_to_sandbox(cfg, sandbox_home: str) -> None:
    """Deprecated no-op: native CodeGuard assets are explicit opt-in only."""
    _ = cfg
    _ = sandbox_home
    click.echo("    codeguard:           skipped (explicit opt-in required)")


def _install_guardrail_plugin_to_sandbox(sandbox_home: str) -> None:
    """Install the DefenseClaw guardrail plugin into the sandbox OpenClaw extensions.

    Copies the plugin files and registers it in openclaw.json so OpenClaw
    routes LLM traffic through the guardrail proxy.
    """
    from defenseclaw.paths import bundled_extensions_dir

    source_dir = bundled_extensions_dir()
    if not source_dir.is_dir() or not (source_dir / "package.json").is_file():
        click.echo("    guardrail plugin:    skipped (plugin source not found)")
        return

    oc_ext = os.path.join(sandbox_home, ".openclaw", "extensions", "defenseclaw")
    subprocess.run(
        [*_sudo_prefix(), "mkdir", "-p", os.path.dirname(oc_ext)],
        capture_output=True, check=False,
    )
    subprocess.run(
        [*_sudo_prefix(), "rm", "-rf", oc_ext],
        capture_output=True, check=False,
    )
    subprocess.run(
        [*_sudo_prefix(), "cp", "-r", str(source_dir), oc_ext],
        capture_output=True, check=False,
    )

    oc_config = os.path.join(sandbox_home, ".openclaw", "openclaw.json")
    oc_json = _sudo_read_json(oc_config)
    if oc_json is not None:
        plugins = oc_json.setdefault("plugins", {})
        allow = plugins.setdefault("allow", [])
        if "defenseclaw" not in allow:
            allow.append("defenseclaw")
        content = _json.dumps(oc_json, indent=2, ensure_ascii=False) + "\n"
        _sudo_write(content, oc_config)

    click.echo(f"    guardrail plugin:    installed to {oc_ext}")


def _patch_openclaw_gateway(
    openclaw_config: str, port: int, *, existing_cfg: dict | None = None,
    host_ip: str = "10.200.0.1",
    bind: str = "lan",
    backend: str = "native",
) -> bool:
    """Patch gateway port and bind into openclaw.json for sandbox mode.

    Only sets mode/port/bind — the auth token is owned by OpenClaw and
    never written by DefenseClaw.  Also rewrites the guardrail provider
    baseUrl from localhost → host_ip so the sandbox can reach the proxy.
    """
    if existing_cfg is not None:
        import copy
        cfg = copy.deepcopy(existing_cfg)
    else:
        cfg = _sudo_read_json(openclaw_config)
        if cfg is None:
            return False

    gw = cfg.setdefault("gateway", {})
    gw["mode"] = "local"
    gw["port"] = port
    gw["bind"] = bind

    dc_provider = cfg.get("models", {}).get("providers", {}).get("defenseclaw", {})
    if dc_provider and "baseUrl" in dc_provider:
        from urllib.parse import urlparse
        parsed = urlparse(dc_provider["baseUrl"])
        dc_provider["baseUrl"] = f"http://{host_ip}:{parsed.port or 4000}"

    content = _json.dumps(cfg, indent=2, ensure_ascii=False) + "\n"

    if backend == "qcontrol":
        os.makedirs(os.path.dirname(openclaw_config), exist_ok=True)
        with open(openclaw_config, "w") as f:
            f.write(content)
    elif _needs_sudo():
        import tempfile
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as tmp:
            tmp.write(content)
            tmp_path = tmp.name
        subprocess.run([*_sudo_prefix(), "cp", tmp_path, openclaw_config],
                       capture_output=True, check=False)
        os.unlink(tmp_path)
    else:
        with open(openclaw_config, "w") as f:
            f.write(content)

    if backend != "qcontrol":
        subprocess.run(
            [*_sudo_prefix(), "chown", "sandbox:sandbox", openclaw_config],
            capture_output=True, check=False,
        )
    return True


def _restore_openclaw_gateway(openclaw_config: str) -> bool:
    """Restore gateway defaults in openclaw.json after sandbox mode."""
    cfg = _sudo_read_json(openclaw_config)
    if cfg is None:
        return False

    gw = cfg.get("gateway", {})
    gw["mode"] = "local"
    gw["port"] = 18789
    gw["bind"] = "loopback"

    dc_provider = cfg.get("models", {}).get("providers", {}).get("defenseclaw", {})
    if dc_provider and "baseUrl" in dc_provider:
        from urllib.parse import urlparse
        parsed = urlparse(dc_provider["baseUrl"])
        dc_provider["baseUrl"] = f"http://localhost:{parsed.port or 4000}"

    content = _json.dumps(cfg, indent=2, ensure_ascii=False) + "\n"

    if _needs_sudo():
        import tempfile
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as tmp:
            tmp.write(content)
            tmp_path = tmp.name
        subprocess.run([*_sudo_prefix(), "cp", tmp_path, openclaw_config],
                       capture_output=True, check=False)
        os.unlink(tmp_path)
    else:
        with open(openclaw_config, "w") as f:
            f.write(content)

    # Ownership is restored by _restore_openclaw_ownership, not here.
    return True


def _install_policy_template(data_dir: str, policy_name: str) -> None:
    """Copy the selected policy template to the data dir."""
    policy_dir = os.path.join(data_dir, "policies")
    os.makedirs(policy_dir, exist_ok=True)

    repo_root = _find_repo_root()
    if not repo_root:
        click.echo("  WARNING: Could not find repo root. Policy templates not installed.", err=True)
        return

    rego_src = os.path.join(repo_root, "policies", "openshell", "default.rego")
    data_src = os.path.join(repo_root, "policies", "openshell", f"{policy_name}-data.yaml")

    for src, dst_name in [(rego_src, "openshell-policy.rego"), (data_src, "openshell-policy.yaml")]:
        if os.path.isfile(src):
            shutil.copy2(src, os.path.join(data_dir, dst_name))


def _generate_resolv_conf(data_dir: str, dns_arg: str) -> None:
    """Write sandbox-resolv.conf with configured nameservers."""
    import ipaddress as _ipaddress

    if dns_arg == "host":
        nameservers = _parse_host_resolv()
    else:
        nameservers = [ns.strip() for ns in dns_arg.split(",") if ns.strip()]

    validated: list[str] = []
    for ns in nameservers:
        try:
            _ipaddress.ip_address(ns)
            validated.append(ns)
        except ValueError:
            click.echo(f"  Warning: skipping invalid nameserver: {ns!r}")
    nameservers = validated or ["8.8.8.8", "1.1.1.1"]

    resolv_path = os.path.join(data_dir, "sandbox-resolv.conf")
    with open(resolv_path, "w") as f:
        for ns in nameservers:
            f.write(f"nameserver {ns}\n")


def _parse_host_resolv() -> list[str]:
    """Parse nameservers from host /etc/resolv.conf."""
    try:
        with open("/etc/resolv.conf") as f:
            return [
                line.split()[1]
                for line in f
                if line.strip().startswith("nameserver") and len(line.split()) >= 2
            ]
    except OSError:
        return []


def _generate_systemd_units(
    data_dir: str,
    sandbox_home: str,
    host_ip: str,
    sandbox_ip: str,
    cfg,
) -> None:
    """Generate systemd unit files for the sandbox and sidecar."""
    systemd_dir = os.path.join(data_dir, "systemd")
    os.makedirs(systemd_dir, exist_ok=True)

    for name, content in render_native_systemd_units().items():
        with open(os.path.join(systemd_dir, name), "w") as f:
            f.write(content)


def _install_systemd_units(data_dir: str) -> bool:
    """Install generated systemd units and launcher scripts into system paths.

    Returns True if all steps succeeded.
    """
    import glob

    systemd_src = os.path.join(data_dir, "systemd")
    scripts_src = os.path.join(data_dir, "scripts")
    systemd_dst = "/etc/systemd/system"
    scripts_dst = "/usr/local/lib/defenseclaw"

    if not os.path.isdir(systemd_src):
        click.echo("    systemd install:     skipped (units not generated)")
        return False

    sudo = _sudo_prefix()
    try:
        for f in glob.glob(os.path.join(systemd_src, "*.service")) + \
                 glob.glob(os.path.join(systemd_src, "*.target")):
            subprocess.run([*sudo, "cp", f, systemd_dst],
                           capture_output=True, check=True)

        subprocess.run([*sudo, "mkdir", "-p", scripts_dst],
                       capture_output=True, check=True)
        if os.path.isdir(scripts_src):
            for f in glob.glob(os.path.join(scripts_src, "*.sh")):
                subprocess.run([*sudo, "cp", f, scripts_dst],
                               capture_output=True, check=True)
                subprocess.run([*sudo, "chmod", "755",
                                os.path.join(scripts_dst, os.path.basename(f))],
                               capture_output=True, check=False)

        subprocess.run(
            [*sudo, "systemctl", "daemon-reload"],
            capture_output=True, check=True,
        )
        click.echo("    systemd install:     units and scripts installed")
        return True
    except PermissionError:
        click.echo("    systemd install:     skipped (not root)")
        return False
    except FileNotFoundError:
        click.echo("    systemd install:     skipped (systemctl not found)")
        return False
    except subprocess.CalledProcessError as exc:
        click.echo(f"    systemd install:     daemon-reload failed ({exc})")
        return False


def _generate_launcher_scripts(
    data_dir: str,
    sandbox_home: str,
    host_ip: str,
    sandbox_ip: str,
    cfg,
) -> None:
    """Generate launcher shell scripts for the sandbox lifecycle.

    Reads ``cfg.openshell.host_networking`` and ``cfg.guardrail.enabled`` to
    conditionally include DNS plumbing, UI forwarding, and guardrail iptables rules.
    """
    scripts_dir = os.path.join(data_dir, "scripts")
    os.makedirs(scripts_dir, exist_ok=True)

    inputs = build_backend_inputs(
        cfg,
        data_dir=data_dir,
        sandbox_home=sandbox_home,
        host_ip=host_ip,
        sandbox_ip=sandbox_ip,
        openclaw_binary=_find_openclaw_binary(),
    )
    scripts, start_openclaw = render_launcher_scripts(inputs)

    for name, content in scripts.items():
        path = os.path.join(scripts_dir, name)
        with open(path, "w") as f:
            f.write(content)
        os.chmod(path, 0o755)

    oc_script = os.path.join(sandbox_home, "start-openclaw.sh")
    if not _write_backend_managed_file(cfg, oc_script, start_openclaw, mode=0o755):
        click.echo(f"  WARNING: Could not write {oc_script}. Create it manually.", err=True)


def _generate_run_sandbox_script(data_dir: str, host_ip: str, cfg) -> None:
    """Generate a standalone run-sandbox.sh that starts everything without systemd."""
    scripts_dir = os.path.join(data_dir, "scripts")
    os.makedirs(scripts_dir, exist_ok=True)

    gateway_bin = shutil.which("defenseclaw-gateway") or "defenseclaw-gateway"
    inputs = build_backend_inputs(
        cfg,
        data_dir=data_dir,
        sandbox_home=cfg.openshell.effective_sandbox_home()
        if hasattr(cfg.openshell, "effective_sandbox_home")
        else getattr(cfg.openshell, "sandbox_home", "/home/sandbox") or "/home/sandbox",
        host_ip=host_ip,
        sandbox_ip=(
            getattr(cfg.gateway, "host", "")
            if getattr(cfg.gateway, "host", "") not in ("", "127.0.0.1", "localhost")
            else "127.0.0.1"
        ),
        openclaw_binary=_find_openclaw_binary(),
    )
    runtime_network = resolve_runtime_network(
        inputs.backend,
        host_ip=host_ip,
        sandbox_ip=inputs.sandbox_ip,
    )
    script = render_run_sandbox_script(
        inputs,
        gateway_bin=gateway_bin,
        api_bind=runtime_network.guardrail_host,
    )

    path = os.path.join(scripts_dir, "run-sandbox.sh")
    with open(path, "w") as f:
        f.write(script)
    os.chmod(path, 0o755)


def _extract_ed25519_pubkey(key_data: bytes) -> bytes | None:
    """Extract the Ed25519 public key from a device key file.

    Supports PEM-encoded seeds (as written by the Go gateway) and raw
    32/64-byte keys. Returns the 32-byte public key or None.
    """
    import base64

    # PEM format: -----BEGIN ED25519 PRIVATE KEY-----\n<base64 seed>\n-----END ...
    text = key_data.decode("utf-8", errors="replace")
    if "BEGIN ED25519 PRIVATE KEY" in text:
        lines = text.strip().splitlines()
        b64_lines = [line for line in lines if not line.startswith("-----")]
        try:
            seed = base64.b64decode("".join(b64_lines))
        except Exception:
            return None
        if len(seed) != 32:
            return None
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        priv = Ed25519PrivateKey.from_private_bytes(seed)
        pub_bytes = priv.public_key().public_bytes_raw()
        return pub_bytes

    # Raw binary: 64-byte key (seed + pub) or 32-byte pub
    if len(key_data) == 64:
        return key_data[32:]
    if len(key_data) == 32:
        return key_data
    return None


def _pre_pair_device(data_dir: str, sandbox_home: str) -> bool:
    """Pre-inject the sidecar's device key into OpenClaw's devices/paired.json."""
    import base64
    import hashlib
    import time

    device_key_file = os.path.join(data_dir, "device.key")
    if not os.path.isfile(device_key_file):
        return False

    try:
        with open(device_key_file, "rb") as f:
            key_data = f.read()
    except OSError:
        return False

    pub_key = _extract_ed25519_pubkey(key_data)
    if pub_key is None:
        return False

    pub_b64 = base64.urlsafe_b64encode(pub_key).decode().rstrip("=")
    device_id = hashlib.sha256(pub_key).hexdigest()

    devices_dir = os.path.join(sandbox_home, ".openclaw", "devices")
    paired_path = os.path.join(devices_dir, "paired.json")
    paired: dict = {}

    if os.path.isfile(paired_path):
        try:
            with open(paired_path) as f:
                paired = _json.load(f)
            if not isinstance(paired, dict):
                paired = {}
        except (OSError, _json.JSONDecodeError):
            paired = {}

    now_ms = int(time.time() * 1000)
    existing = paired.get(device_id, {})
    paired[device_id] = {
        "deviceId": device_id,
        "publicKey": pub_b64,
        "displayName": "defenseclaw-sidecar",
        "platform": "linux",
        "deviceFamily": existing.get("deviceFamily"),
        "clientId": "gateway-client",
        "clientMode": "backend",
        "role": "operator",
        "roles": ["operator"],
        "scopes": [
            "operator.read",
            "operator.write",
            "operator.admin",
            "operator.approvals",
        ],
        "approvedScopes": [
            "operator.read",
            "operator.write",
            "operator.admin",
            "operator.approvals",
        ],
        "tokens": existing.get("tokens", {}),
        "createdAtMs": existing.get("createdAtMs", now_ms),
        "approvedAtMs": now_ms,
    }

    sudo = _sudo_prefix()
    subprocess.run([*sudo, "mkdir", "-p", devices_dir],
                   capture_output=True, check=False)

    content = _json.dumps(paired, indent=2) + "\n"
    _sudo_write(content, paired_path)

    subprocess.run(
        [*sudo, "chown", "-R", "sandbox:sandbox", devices_dir],
        capture_output=True, check=False,
    )

    return True


def _find_repo_root() -> str | None:
    """Walk up from this file to find the repo root (contains policies/ dir)."""
    path = os.path.dirname(os.path.abspath(__file__))
    for _ in range(10):
        if os.path.isdir(os.path.join(path, "policies")):
            return path
        parent = os.path.dirname(path)
        if parent == path:
            break
        path = parent
    return None
