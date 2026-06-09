"""Sandbox backend selection and resolved runtime inputs."""

from __future__ import annotations

import os
import shlex
from dataclasses import dataclass


@dataclass(frozen=True)
class OpenShellPolicyArtifacts:
    """Resolved OpenShell policy artifact paths prepared by DefenseClaw."""

    rego_path: str
    data_path: str
    yaml_path: str | None = None


@dataclass(frozen=True)
class SandboxBackendInputs:
    """Resolved inputs shared by sandbox runtime backends."""

    backend: str
    backend_binary: str
    data_dir: str
    sandbox_home: str
    host_ip: str
    sandbox_ip: str
    host_networking: bool
    guardrail_enabled: bool
    api_port: int
    guardrail_port: int
    openclaw_port: int
    openclaw_binary: str
    policy: OpenShellPolicyArtifacts


@dataclass(frozen=True)
class SandboxRuntimeNetwork:
    """Backend-specific host/bind addresses for sandbox mode."""

    gateway_host: str
    guardrail_host: str
    openclaw_bind: str


def resolve_policy_artifacts(data_dir: str) -> OpenShellPolicyArtifacts:
    """Return the canonical OpenShell policy artifact paths under ``data_dir``."""

    return OpenShellPolicyArtifacts(
        rego_path=os.path.join(data_dir, "openshell-policy.rego"),
        data_path=os.path.join(data_dir, "openshell-policy.yaml"),
    )


def build_backend_inputs(
    cfg,
    *,
    data_dir: str,
    sandbox_home: str,
    host_ip: str,
    sandbox_ip: str,
    openclaw_binary: str,
) -> SandboxBackendInputs:
    """Resolve the backend-neutral runtime inputs for sandbox launchers."""

    openshell_cfg = cfg.openshell
    backend = (
        openshell_cfg.effective_backend()
        if hasattr(openshell_cfg, "effective_backend")
        else getattr(openshell_cfg, "backend", "native") or "native"
    )
    backend_binary = (
        openshell_cfg.effective_backend_binary()
        if hasattr(openshell_cfg, "effective_backend_binary")
        else getattr(openshell_cfg, "backend_binary", "")
    )
    if not backend_binary:
        backend_binary = "qcontrol" if backend == "qcontrol" else "openshell-sandbox"

    return SandboxBackendInputs(
        backend=backend,
        backend_binary=backend_binary,
        data_dir=data_dir,
        sandbox_home=sandbox_home,
        host_ip=host_ip,
        sandbox_ip=sandbox_ip,
        host_networking=bool(openshell_cfg.host_networking),
        guardrail_enabled=bool(cfg.guardrail.enabled),
        api_port=int(cfg.gateway.api_port),
        guardrail_port=int(cfg.guardrail.port),
        openclaw_port=int(cfg.gateway.port),
        openclaw_binary=openclaw_binary,
        policy=resolve_policy_artifacts(data_dir),
    )


def resolve_runtime_network(
    backend: str,
    *,
    host_ip: str,
    sandbox_ip: str,
) -> SandboxRuntimeNetwork:
    """Resolve backend-specific runtime addresses and bind mode."""

    if backend == "qcontrol":
        return SandboxRuntimeNetwork(
            gateway_host="127.0.0.1",
            guardrail_host="127.0.0.1",
            openclaw_bind="loopback",
        )

    return SandboxRuntimeNetwork(
        gateway_host=sandbox_ip,
        guardrail_host=host_ip,
        openclaw_bind="lan",
    )


def render_native_systemd_units() -> dict[str, str]:
    """Return the native OpenShell systemd units keyed by filename."""

    sandbox_unit = """[Unit]
Description=OpenShell Sandbox (DefenseClaw-managed)
Documentation=https://github.com/defenseclaw/defenseclaw
After=network.target

[Service]
Type=exec
ExecStartPre=/usr/local/lib/defenseclaw/pre-sandbox.sh
ExecStart=/usr/local/lib/defenseclaw/start-sandbox.sh
ExecStartPost=/usr/local/lib/defenseclaw/post-sandbox.sh
ExecStopPost=/usr/local/lib/defenseclaw/cleanup-sandbox.sh

Restart=always
RestartSec=30
RestartMaxDelaySec=120

StandardOutput=journal
StandardError=journal
SyslogIdentifier=openshell-sandbox

[Install]
WantedBy=defenseclaw-sandbox.target
"""

    target_unit = """[Unit]
Description=DefenseClaw Sandbox
Wants=openshell-sandbox.service

[Install]
WantedBy=multi-user.target
"""

    return {
        "openshell-sandbox.service": sandbox_unit,
        "defenseclaw-sandbox.target": target_unit,
    }


def render_native_launcher_scripts(
    inputs: SandboxBackendInputs,
) -> tuple[dict[str, str], str]:
    """Return native launcher scripts plus the sandbox OpenClaw entrypoint."""

    q_sandbox_home = shlex.quote(inputs.sandbox_home)
    q_data_dir = shlex.quote(inputs.data_dir)
    q_host_ip = shlex.quote(inputs.host_ip)
    q_sandbox_ip = shlex.quote(inputs.sandbox_ip)
    q_policy_rego = shlex.quote(inputs.policy.rego_path)
    q_policy_data = shlex.quote(inputs.policy.data_path)
    q_backend_binary = shlex.quote(inputs.backend_binary)
    q_openclaw_bin = shlex.quote(inputs.openclaw_binary)

    pre_sandbox = f"""#!/bin/bash
set -euo pipefail

SANDBOX_HOME={q_sandbox_home}
OC_LINK="$SANDBOX_HOME/.openclaw"

# Resolve the real OpenClaw home (follows symlink)
if [ -L "$OC_LINK" ]; then
    OC_REAL=$(readlink "$OC_LINK")
else
    OC_REAL="$OC_LINK"
fi

# Ensure parent directories are traversable (o+x) so the sandbox user
# can follow the symlink. /root/ is typically 700 which blocks access.
dir=$(dirname "$OC_REAL")
while [ "$dir" != "/" ] && [ -n "$dir" ]; do
    perms=$(stat -c %a "$dir" 2>/dev/null || echo "")
    if [ -n "$perms" ]; then
        other_x=$((perms % 10))
        if [ $((other_x & 1)) -eq 0 ]; then
            chmod o+x "$dir"
            echo "Added o+x to $dir"
        fi
    fi
    dir=$(dirname "$dir")
done

# Fix ownership — ensure sandbox user owns everything under OpenClaw home
chown -R sandbox:sandbox "$OC_REAL" 2>/dev/null || true

# Also fix /home/sandbox/.openclaw (the actual home dir, not just symlink target).
# Node.js uses atomic writes (write-to-temp then rename) which bypass default
# ACLs entirely, and explicit open(path, 0600) resets the ACL mask to ---.
# Both patterns require a blanket fix-up on every startup.
_fix_acls() {{
    local target="$1"
    [ -d "$target" ] || return 0
    chown -R sandbox:sandbox "$target" 2>/dev/null || true
    setfacl -R -m u:sandbox:rwX "$target" 2>/dev/null || true
    setfacl -R -d -m u:sandbox:rwX "$target" 2>/dev/null || true
    setfacl -R -m m::rwx "$target" 2>/dev/null || true
    setfacl -R -d -m m::rwx "$target" 2>/dev/null || true
}}

if command -v setfacl >/dev/null 2>&1; then
    _fix_acls "$OC_REAL"
    # Sandbox home may differ from symlink target (e.g. /home/sandbox/.openclaw
    # is a real dir while OC_REAL points to /root/.openclaw).
    if [ "$SANDBOX_HOME/.openclaw" != "$OC_REAL" ] && [ -d "$SANDBOX_HOME/.openclaw" ]; then
        _fix_acls "$SANDBOX_HOME/.openclaw"
    fi
    # Parent traversal via ACL (targeted — doesn't open /root to all users)
    dir="$OC_REAL"
    while [ "$dir" != "/" ] && [ -n "$dir" ]; do
        dir=$(dirname "$dir")
        setfacl -m u:sandbox:rx "$dir" 2>/dev/null || true
    done
fi

for ns in $(ip netns list 2>/dev/null | grep -E 'sandbox|openshell' | awk '{{print $1}}'); do
    ip netns delete "$ns" 2>/dev/null && echo "Cleaned orphan namespace: $ns"
done

for veth in $(ip link show 2>/dev/null | grep -oP 'veth-h-\\S+(?=@)'); do
    ip link delete "$veth" 2>/dev/null && echo "Cleaned stale veth: $veth"
done

find "$SANDBOX_HOME/.openclaw/agents/" -name "*.lock" -delete 2>/dev/null || true

if [ -f "$SANDBOX_HOME/.openclaw/gateway.pid" ]; then
    pid=$(cat "$SANDBOX_HOME/.openclaw/gateway.pid")
    if ! (kill -0 "$pid" 2>/dev/null && \\
          grep -q openshell "/proc/$pid/cmdline" 2>/dev/null); then
        rm -f "$SANDBOX_HOME/.openclaw/gateway.pid"
        echo "Cleaned stale PID file (pid=$pid)"
    fi
fi
"""

    if inputs.host_networking:
        start_sandbox_body = f"""\
exec unshare --mount -- bash -c '
    mount --bind '"$RESOLV_FILE"' /etc/resolv.conf
    exec {q_backend_binary} \\
        --policy-rules '"$POLICY_REGO"' \\
        --policy-data '"$POLICY_DATA"' \\
        --log-level info \\
        --timeout 0 \\
        -w '"$SANDBOX_HOME"' \\
        -- '"$SANDBOX_HOME"'/start-openclaw.sh
'
"""
    else:
        start_sandbox_body = f"""\
exec {q_backend_binary} \\
    --policy-rules "$POLICY_REGO" \\
    --policy-data "$POLICY_DATA" \\
    --log-level info \\
    --timeout 0 \\
    -w {q_sandbox_home} \\
    -- {q_sandbox_home}/start-openclaw.sh
"""

    start_sandbox = f"""#!/bin/bash
set -euo pipefail

DEFENSECLAW_DIR={q_data_dir}
RESOLV_FILE="$DEFENSECLAW_DIR/sandbox-resolv.conf"
POLICY_REGO={q_policy_rego}
POLICY_DATA={q_policy_data}
SANDBOX_HOME={q_sandbox_home}

{start_sandbox_body}"""

    needs_iptables = inputs.host_networking or inputs.guardrail_enabled
    if needs_iptables:
        iptables_rules = ""

        if inputs.host_networking:
            iptables_rules += """
for ns in $(grep '^nameserver' "$DEFENSECLAW_DIR/sandbox-resolv.conf" | awk '{print $2}'); do
    $NSENTER iptables -I OUTPUT 1 -p udp -d "$ns" --dport 53 -j ACCEPT 2>/dev/null || true
done
"""

        if inputs.guardrail_enabled:
            iptables_rules += """
$NSENTER iptables -I OUTPUT 1 -p tcp -d "$HOST_IP" --dport "$API_PORT" -j ACCEPT 2>/dev/null || true
$NSENTER iptables -I OUTPUT 1 -p tcp -d "$HOST_IP" \\
    --dport "$GUARDRAIL_PORT" -j ACCEPT 2>/dev/null || true
"""

        masquerade_block = ""
        if inputs.host_networking:
            masquerade_block = """
# MASQUERADE DNS on the HOST side so responses from external nameservers
# route back to the sandbox IP (10.200.0.x).  Scoped to UDP port 53 only —
# all other sandbox traffic goes through the OPA proxy.
iptables -t nat -C POSTROUTING -s 10.200.0.0/24 -p udp --dport 53 -j MASQUERADE 2>/dev/null || \\
    iptables -t nat -A POSTROUTING -s 10.200.0.0/24 -p udp --dport 53 -j MASQUERADE 2>/dev/null || true

# Allow DNAT from localhost to non-loopback addresses (required for UI forwarding).
sysctl -w net.ipv4.conf.all.route_localnet=1 >/dev/null 2>&1 || true

# Forward localhost:OPENCLAW_PORT to the sandbox so the UI is accessible
# from the host without SSH tunneling. Only local processes can reach this
# (OUTPUT chain, not PREROUTING).
iptables -t nat -C OUTPUT -d 127.0.0.1 -p tcp --dport "$OPENCLAW_PORT" \\
    -j DNAT --to-destination "$SANDBOX_IP:$OPENCLAW_PORT" 2>/dev/null || \\
    iptables -t nat -A OUTPUT -d 127.0.0.1 -p tcp --dport "$OPENCLAW_PORT" \\
    -j DNAT --to-destination "$SANDBOX_IP:$OPENCLAW_PORT" 2>/dev/null || true
iptables -t nat -C POSTROUTING -d "$SANDBOX_IP" -p tcp --dport "$OPENCLAW_PORT" \\
    -j MASQUERADE 2>/dev/null || \\
    iptables -t nat -A POSTROUTING -d "$SANDBOX_IP" -p tcp --dport "$OPENCLAW_PORT" \\
    -j MASQUERADE 2>/dev/null || true
"""

        post_sandbox = f"""#!/bin/bash
set -euo pipefail

DEFENSECLAW_DIR={q_data_dir}
HOST_IP={q_host_ip}
SANDBOX_IP={q_sandbox_ip}
API_PORT={inputs.api_port}
GUARDRAIL_PORT={inputs.guardrail_port}
OPENCLAW_PORT={inputs.openclaw_port}

# Wait for the veth pair to come up
for i in $(seq 1 30); do
    if ip addr show | grep -q "$HOST_IP"; then
        break
    fi
    sleep 1
done

if ! ip addr show | grep -q "$HOST_IP"; then
    echo "WARNING: veth pair not detected — openshell-sandbox manages networking internally" >&2
fi

# Resolve a command prefix for running iptables in the sandbox network
# namespace.  Try 'ip netns exec' first (works on real Linux hosts where
# openshell-sandbox registers the namespace under /var/run/netns/).  Fall
# back to 'nsenter --target <pid> --net' which works even in Docker where
# the namespace bind-mount may not be visible.
NSENTER=""

NS=$(ip netns list 2>/dev/null | grep -E 'sandbox|openshell' | awk '{{print $1}}' | head -1)
if [ -n "$NS" ] && ip netns exec "$NS" true 2>/dev/null; then
    NSENTER="ip netns exec $NS"
else
    for pid in $(pgrep -f openshell-sandbox 2>/dev/null); do
        child=$(pgrep -P "$pid" 2>/dev/null | head -1)
        if [ -n "$child" ]; then
            NSENTER="nsenter --target $child --net"
            break
        fi
    done
fi

if [ -z "$NSENTER" ]; then
    echo "NOTE: sandbox namespace not accessible — OPA proxy handles network policy"
    exit 0
fi
{iptables_rules}
echo "Injected iptables rules via $NSENTER"
{masquerade_block}"""
    else:
        post_sandbox = """#!/bin/bash
# No iptables rules needed (DNS override and guardrail both disabled)
exit 0
"""

    cleanup_iptables = ""
    if inputs.host_networking:
        cleanup_iptables = f"""
# Remove UI port forwarding rules
iptables -t nat -D OUTPUT -d 127.0.0.1 -p tcp --dport {inputs.openclaw_port} \\
    -j DNAT --to-destination {inputs.sandbox_ip}:{inputs.openclaw_port} 2>/dev/null || true
iptables -t nat -D POSTROUTING -d {inputs.sandbox_ip} -p tcp --dport {inputs.openclaw_port} \\
    -j MASQUERADE 2>/dev/null || true

# Remove DNS MASQUERADE
iptables -t nat -D POSTROUTING -s 10.200.0.0/24 -p udp --dport 53 -j MASQUERADE 2>/dev/null || true

# Restore route_localnet
sysctl -w net.ipv4.conf.all.route_localnet=0 >/dev/null 2>&1 || true
"""

    cleanup_sandbox = f"""#!/bin/bash
{cleanup_iptables}
for ns in $(ip netns list 2>/dev/null | grep -E 'sandbox|openshell' | awk '{{print $1}}'); do
    ip netns delete "$ns" 2>/dev/null && echo "Cleaned orphan namespace: $ns"
done

for veth in $(ip link show 2>/dev/null | grep -oP 'veth-h-\\S+(?=@)'); do
    ip link delete "$veth" 2>/dev/null && echo "Cleaned stale veth: $veth"
done
"""

    if inputs.host_networking:
        dns_wait = """\

# Wait for DNS — iptables rules are injected by post-sandbox.sh after
# the network namespace is created, so DNS may not work immediately.
for i in $(seq 1 30); do
    python3 -c "import socket; socket.getaddrinfo('api.telegram.org', 443)" 2>/dev/null && break
    sleep 1
done
"""
    else:
        dns_wait = ""

    start_openclaw = f"""#!/bin/bash
set -euo pipefail

export HTTPS_PROXY=http://{q_host_ip}:3128
export HTTP_PROXY=http://{q_host_ip}:3128
export NO_PROXY={q_host_ip}"${{NO_PROXY:+,$NO_PROXY}}"
{dns_wait}
exec {q_openclaw_bin} gateway run
"""

    return (
        {
            "pre-sandbox.sh": pre_sandbox,
            "start-sandbox.sh": start_sandbox,
            "post-sandbox.sh": post_sandbox,
            "cleanup-sandbox.sh": cleanup_sandbox,
        },
        start_openclaw,
    )


def render_qcontrol_launcher_scripts(
    inputs: SandboxBackendInputs,
) -> tuple[dict[str, str], str]:
    """Return qcontrol-based launcher scripts plus the OpenClaw entrypoint."""

    q_sandbox_home = shlex.quote(inputs.sandbox_home)
    q_policy_rego = shlex.quote(inputs.policy.rego_path)
    q_policy_data = shlex.quote(inputs.policy.data_path)
    q_backend_binary = shlex.quote(inputs.backend_binary)
    q_openclaw_bin = shlex.quote(inputs.openclaw_binary)

    pre_sandbox = f"""#!/bin/bash
set -euo pipefail

SANDBOX_HOME={q_sandbox_home}

find "$SANDBOX_HOME/.openclaw/agents/" -name "*.lock" -delete 2>/dev/null || true

if [ -f "$SANDBOX_HOME/.openclaw/gateway.pid" ]; then
    pid=$(cat "$SANDBOX_HOME/.openclaw/gateway.pid")
    if ! kill -0 "$pid" 2>/dev/null; then
        rm -f "$SANDBOX_HOME/.openclaw/gateway.pid"
        echo "Cleaned stale PID file (pid=$pid)"
    fi
fi
"""

    start_sandbox = f"""#!/bin/bash
set -euo pipefail

SANDBOX_HOME={q_sandbox_home}
OPENCLAW_STATE_ROOT="$SANDBOX_HOME/.openclaw"

mkdir -p \
    "$OPENCLAW_STATE_ROOT" \
    "$OPENCLAW_STATE_ROOT/agents" \
    "$OPENCLAW_STATE_ROOT/devices" \
    "$OPENCLAW_STATE_ROOT/extensions"

export OPENSHELL_POLICY_RULES={q_policy_rego}
export OPENSHELL_POLICY_DATA={q_policy_data}
export HOME="$SANDBOX_HOME"
export OPENCLAW_HOME="$SANDBOX_HOME"
export OPENCLAW_STATE_DIR="$OPENCLAW_STATE_ROOT"
export OPENCLAW_CONFIG_PATH="$OPENCLAW_STATE_ROOT/openclaw.json"

exec {q_backend_binary} run --plugins openshell --adapter openclaw -- {q_openclaw_bin} gateway run
"""

    noop = """#!/bin/bash
exit 0
"""

    start_openclaw = f"""#!/bin/bash
set -euo pipefail

SANDBOX_HOME={q_sandbox_home}
OPENCLAW_STATE_ROOT="$SANDBOX_HOME/.openclaw"

mkdir -p \
    "$OPENCLAW_STATE_ROOT" \
    "$OPENCLAW_STATE_ROOT/agents" \
    "$OPENCLAW_STATE_ROOT/devices" \
    "$OPENCLAW_STATE_ROOT/extensions"

export HOME="$SANDBOX_HOME"
export OPENCLAW_HOME="$SANDBOX_HOME"
export OPENCLAW_STATE_DIR="$OPENCLAW_STATE_ROOT"
export OPENCLAW_CONFIG_PATH="$OPENCLAW_STATE_ROOT/openclaw.json"

exec {q_openclaw_bin} gateway run
"""

    return (
        {
            "pre-sandbox.sh": pre_sandbox,
            "start-sandbox.sh": start_sandbox,
            "post-sandbox.sh": noop,
            "cleanup-sandbox.sh": noop,
        },
        start_openclaw,
    )


def render_launcher_scripts(
    inputs: SandboxBackendInputs,
) -> tuple[dict[str, str], str]:
    """Render launcher scripts for the selected sandbox backend."""

    if inputs.backend == "qcontrol":
        return render_qcontrol_launcher_scripts(inputs)
    return render_native_launcher_scripts(inputs)


def render_run_sandbox_script(
    inputs: SandboxBackendInputs,
    *,
    gateway_bin: str,
    api_bind: str,
) -> str:
    """Render the standalone run-sandbox.sh for the selected backend."""

    q_gateway_bin = shlex.quote(gateway_bin)
    q_api_bind = shlex.quote(api_bind)
    runtime_label = "qcontrol" if inputs.backend == "qcontrol" else "openshell-sandbox"
    runtime_pattern = shlex.quote(inputs.backend_binary)

    stop_cleanup = ""
    start_wait = ""
    post_start = ""
    acl_fixer = ""

    if inputs.backend == "qcontrol":
        stop_cleanup = """\
    # 4. Backend cleanup hook
    "$SCRIPTS_DIR/cleanup-sandbox.sh" 2>/dev/null || true

    # 5. Reap any remaining background jobs
    wait 2>/dev/null || true
"""
        start_wait = """\
# 3. Wait for qcontrol to stay alive long enough to spawn the agent
echo "==> Waiting for qcontrol runtime..."
sleep 2
if ! kill -0 "$SANDBOX_PID" 2>/dev/null; then
    echo "ERROR: qcontrol exited prematurely" >&2
    wait "$SANDBOX_PID" 2>/dev/null
    exit 1
fi
echo "  qcontrol runtime ready"
"""
        post_start = """\
# 4. Post-start hook
echo "==> Running post-start hook..."
"$SCRIPTS_DIR/post-sandbox.sh"

# 5. Start defenseclaw-gateway
"""
        root_guard = ""
    else:
        stop_cleanup = """\
    # 4. Clean up network namespace and veth pairs
    "$SCRIPTS_DIR/cleanup-sandbox.sh" 2>/dev/null || true

    # 5. Reap any remaining background jobs (ACL fixer, etc.)
    wait 2>/dev/null || true
"""
        start_wait = """\
# 3. Wait for sandbox namespace to appear
echo "==> Waiting for sandbox namespace..."
for i in $(seq 1 30); do
    if ! kill -0 "$SANDBOX_PID" 2>/dev/null; then
        echo "ERROR: openshell-sandbox exited prematurely" >&2
        wait "$SANDBOX_PID" 2>/dev/null
        exit 1
    fi
    if ip netns list 2>/dev/null | grep -qE 'sandbox|openshell'; then
        break
    fi
    sleep 1
done

if ! ip netns list 2>/dev/null | grep -qE 'sandbox|openshell'; then
    echo "ERROR: sandbox namespace not created after 30s" >&2
    exit 1
fi
echo "  namespace ready"
"""
        post_start = """\
# 4. Inject iptables rules
echo "==> Injecting iptables rules..."
"$SCRIPTS_DIR/post-sandbox.sh"

# 5. Start defenseclaw-gateway
"""
        acl_fixer = """
# 7. Background ACL fixer — OpenClaw uses atomic writes (write-to-temp then
# rename) which bypass POSIX default ACLs, and explicit open(path, 0600)
# resets the ACL mask to ---.  This loop periodically re-applies correct ACLs
# so the sandbox user can always read/write OpenClaw config and extensions.
_fix_sandbox_acls() {
    while kill -0 "$SANDBOX_PID" 2>/dev/null; do
        sleep 5
        for d in /root/.openclaw /home/sandbox/.openclaw; do
            [ -d "$d" ] || continue
            setfacl -R -m u:sandbox:rwX "$d" 2>/dev/null || true
            setfacl -R -m m::rwx "$d" 2>/dev/null || true
        done
    done
}
_fix_sandbox_acls &
ACL_FIXER_PID=$!
"""
        root_guard = """
if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: run-sandbox.sh requires root" >&2
    exit 1
fi
"""

    return f"""#!/bin/bash
set -euo pipefail

SCRIPTS_DIR="$(cd "$(dirname "$0")" && pwd)"
DATA_DIR="$(dirname "$SCRIPTS_DIR")"
PIDFILE="$DATA_DIR/sandbox.pids"
STOPFILE="$DATA_DIR/sandbox.stopping"
ACL_FIXER_PID=""
STOPPING=""

# ---------------------------------------------------------------------------
# kill_tree PID — recursively kill a process and all its descendants.
# Walks children depth-first so leaves die before parents, preventing zombies
# from being reparented to PID 1.
# ---------------------------------------------------------------------------
kill_tree() {{
    local pid=$1 sig=${{2:-TERM}}
    local children
    children=$(ps -o pid= --ppid "$pid" 2>/dev/null || true)
    for child in $children; do
        kill_tree "$child" "$sig"
    done
    kill -"$sig" "$pid" 2>/dev/null || true
}}

track_pid() {{
    local pid="$1" name="$2"
    if [ -f "$STOPFILE" ]; then
        return 0
    fi
    printf '%s %s\n' "$pid" "$name" >> "$PIDFILE" 2>/dev/null || true
}}

stop_sandbox() {{
    if [ -f "$STOPFILE" ] && [ ! -f "$PIDFILE" ]; then
        return 0
    fi
    if [ "$STOPPING" = "1" ]; then
        return 0
    fi
    STOPPING="1"
    : > "$STOPFILE"
    trap - EXIT INT TERM

    echo "Stopping sandbox processes..."

    # 1. Kill the ACL fixer first (lightweight, no children)
    if [ -n "$ACL_FIXER_PID" ] && kill -0 "$ACL_FIXER_PID" 2>/dev/null; then
        kill "$ACL_FIXER_PID" 2>/dev/null || true
        wait "$ACL_FIXER_PID" 2>/dev/null || true
        echo "  stopped acl-fixer (pid $ACL_FIXER_PID)"
    fi

    # 2. Kill tracked processes and their entire process trees
    if [ -f "$PIDFILE" ]; then
        local pid_snapshot
        pid_snapshot="$(mktemp "$DATA_DIR/sandbox.pids.XXXXXX")"
        cp "$PIDFILE" "$pid_snapshot" 2>/dev/null || true

        while read -r pid name; do
            if kill -0 "$pid" 2>/dev/null; then
                kill_tree "$pid" TERM
                echo "  sent SIGTERM to $name tree (pid $pid)"
            fi
        done < "$pid_snapshot"

        sleep 3

        while read -r pid name; do
            if kill -0 "$pid" 2>/dev/null; then
                kill_tree "$pid" KILL
                echo "  sent SIGKILL to $name tree (pid $pid)"
            fi
        done < "$pid_snapshot"

        while read -r pid name; do
            wait "$pid" 2>/dev/null || true
        done < "$pid_snapshot"

        rm -f "$pid_snapshot"
        rm -f "$PIDFILE"
    fi

    # 3. Kill any orphaned sandbox-related processes not tracked in the PID file.
    _kill_strays() {{
        local pat="$1"
        local pids
        pids=$(pgrep -f "$pat" 2>/dev/null || true)
        for p in $pids; do
            [ "$p" = "$$" ] && continue
            [ "$p" = "$PPID" ] && continue
            kill "$p" 2>/dev/null && echo "  killed stray $pat (pid $p)"
        done
    }}
    _kill_strays {runtime_pattern}
    _kill_strays defenseclaw-gateway
    _kill_strays "openclaw$"
    _kill_strays openclaw-gateway
    _kill_strays "dmesg --follow"

{stop_cleanup}
    echo "Sandbox stopped."
}}

if [ "${{1:-}}" = "stop" ]; then
    stop_sandbox
    exit 0
fi

{root_guard}

trap 'stop_sandbox; exit 0' EXIT INT TERM

rm -f "$PIDFILE" "$STOPFILE"

# 1. Clean stale state
echo "==> Cleaning stale state..."
"$SCRIPTS_DIR/pre-sandbox.sh"

# 2. Start sandbox runtime in background
echo "==> Starting {runtime_label}..."
"$SCRIPTS_DIR/start-sandbox.sh" &
SANDBOX_PID=$!
track_pid "$SANDBOX_PID" "{runtime_label}"
echo "  {runtime_label} started (pid $SANDBOX_PID)"

{start_wait}
{post_start}
echo "==> Starting defenseclaw-gateway..."
{q_gateway_bin} &
GATEWAY_PID=$!
track_pid "$GATEWAY_PID" defenseclaw-gateway
echo "  defenseclaw-gateway started (pid $GATEWAY_PID)"

sleep 2

# 6. Health check
if curl -sf "http://{q_api_bind}:{inputs.api_port}/health" -o /dev/null 2>/dev/null; then
    echo ""
    echo "==> Sandbox is running"
    echo "    sidecar health: http://{q_api_bind}:{inputs.api_port}/health"
    echo "    stop with:      $SCRIPTS_DIR/run-sandbox.sh stop"
    echo ""
else
    echo "WARNING: sidecar health check failed (http://{q_api_bind}:{inputs.api_port}/health)" >&2
fi
{acl_fixer}

# Keep running until signalled
wait
"""
