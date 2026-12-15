from __future__ import annotations

import argparse
from collections import deque
import errno
import fcntl
import getpass
import ipaddress
import json
import os
from contextlib import contextmanager, nullcontext
from pathlib import Path
import pty
import re
import select
import stat
import subprocess
import sys
import termios
import time
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from endpoint_vpn import __version__


DEFAULT_ENV_FILE = Path.home() / ".config/mini-vpn-kit/vpn.env"
DEFAULT_TRAC = Path("/Library/Application Support/Checkpoint/Endpoint Connect/trac")
DEFAULT_HELPDESK_LOG = Path(
    "/Library/Application Support/Checkpoint/Endpoint Connect/helpdesk.log"
)
SAFE_RAW_COMMANDS = {"help", "info", "ver", "list", "get_cross_gws_intersections"}
CONNECTED_STATES = {"connected"}
CONNECTING_STATES = {"connecting", "reconnecting"}
TERMINAL_FAILURES = {
    "bad_credentials",
    "authentication_expired",
    "otp_expired",
    "otp_rejected",
    "site_unreachable",
    "cancelled",
}
OTP_PROMPT = re.compile(r"Challenge\s+([^\r\n]{1,200}?):\s*$", re.I)
INTERACTIVE_PROGRESS = (
    ("connecting", re.compile(r"Connecting to site", re.I), "Connecting to VPN site..."),
    (
        "authenticated",
        re.compile(r"Authentication done|User .+ authenticated", re.I),
        "Authentication accepted.",
    ),
    (
        "compliance",
        re.compile(r"Loading compliance verification policy", re.I),
        "Checking compliance policy...",
    ),
    (
        "adapter",
        re.compile(r"Loading virtual network adapter", re.I),
        "Starting VPN adapter...",
    ),
    (
        "connected",
        re.compile(r"Connection was successfully established", re.I),
        "VPN connection established.",
    ),
)
KNOWN_TUN_CLIENTS = (
    ("clash_verge", "Clash Verge / Mihomo", re.compile(r"clash[ -]?verge|mihomo", re.I)),
    ("shadowrocket", "Shadowrocket", re.compile(r"shadowrocket", re.I)),
    ("surge", "Surge", re.compile(r"(?:^|/)surge(?:$|[ .])", re.I)),
    ("stash", "Stash", re.compile(r"(?:^|/)stash(?:$|[ .])", re.I)),
    ("sing_box", "sing-box", re.compile(r"sing[-_ ]?box", re.I)),
    ("v2ray", "V2Ray client", re.compile(r"v2rayu|v2rayx|qv2ray", re.I)),
    ("tailscale", "Tailscale", re.compile(r"tailscale", re.I)),
    ("wireguard", "WireGuard", re.compile(r"wireguard", re.I)),
    ("globalprotect", "GlobalProtect", re.compile(r"globalprotect|pangps|pangpa", re.I)),
    ("cisco_secure", "Cisco Secure Client", re.compile(r"anyconnect|cisco secure", re.I)),
    ("forticlient", "FortiClient", re.compile(r"forticlient|fortitray", re.I)),
)
TUN_INTERFACE_PREFIXES = ("utun", "tun", "tap")
CONNECT_LOCK_ENV = "MINI_VPN_CONNECT_LOCK"


class CliError(Exception):
    def __init__(self, code: str, message: str, data: Optional[dict] = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data or {}


def connect_lock_path() -> Path:
    configured = os.environ.get(CONNECT_LOCK_ENV)
    return (
        Path(configured)
        if configured
        else Path.home() / ".config/mini-vpn-kit/connect.lock"
    )


@contextmanager
def connect_lock():
    """Serialize connect attempts across the CLI and the webhook worker."""
    path = connect_lock_path()
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        parent = path.parent.lstat()
        if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.getuid() or parent.st_mode & 0o077:
            raise PermissionError("Unsafe lock directory")
        descriptor = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    except OSError as exc:
        raise CliError(
            "connect_lock_unavailable",
            "Could not prepare the VPN connection lock.",
        ) from exc
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in {errno.EACCES, errno.EAGAIN}:
                raise CliError(
                    "connect_busy",
                    "Another VPN connection attempt is already running.",
                ) from exc
            raise CliError(
                "connect_lock_unavailable",
                "Could not acquire the VPN connection lock.",
            ) from exc
        try:
            yield
        finally:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
    finally:
        os.close(descriptor)


def parse_env_file(path: Path) -> Dict[str, str]:
    values: Dict[str, str] = {}
    if not path.exists():
        return values
    for number, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        if "=" not in line:
            raise CliError("invalid_env", f"Invalid .env line {number}.")
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            raise CliError("invalid_env", f"Invalid .env key on line {number}.")
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        values[key] = value
    return values


def load_config(env_file: Path = DEFAULT_ENV_FILE) -> dict:
    parent = env_file.parent.lstat()
    info = env_file.lstat()
    if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.getuid()
            or parent.st_mode & 0o077 or not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600):
        raise CliError("unsafe_env", "Use an owner-only directory and a regular 0600 VPN file.")
    file_values = parse_env_file(env_file)

    def setting(name: str, default: str = "") -> str:
        return os.environ.get(name, file_values.get(name, default))

    gateways = [
        value.strip()
        for value in setting(
            "ENDPOINT_VPN_GATEWAYS", ""
        ).split(",")
        if value.strip()
    ]
    try:
        if not gateways:
            raise ValueError
        for address in gateways:
            ipaddress.IPv4Address(address)
    except ValueError as exc:
        raise CliError("invalid_env", "Configure the VPN gateway IPv4 addresses.") from exc
    probe_port_text = setting("ENDPOINT_VPN_PROBE_PORT", "443") or "443"
    try:
        probe_port = int(probe_port_text)
    except ValueError as exc:
        raise CliError(
            "invalid_env", "ENDPOINT_VPN_PROBE_PORT must be an integer."
        ) from exc
    if not 1 <= probe_port <= 65535:
        raise CliError(
            "invalid_env", "ENDPOINT_VPN_PROBE_PORT must be between 1 and 65535."
        )
    return {
        "env_file": env_file,
        "site": setting("ENDPOINT_VPN_SITE", ""),
        "username": setting("ENDPOINT_VPN_USERNAME", ""),
        "password": setting("ENDPOINT_VPN_PASSWORD"),
        "gateways": gateways,
        "trac": Path(setting("ENDPOINT_VPN_TRAC", str(DEFAULT_TRAC))),
        "helpdesk_log": Path(
            setting("ENDPOINT_VPN_HELPDESK_LOG", str(DEFAULT_HELPDESK_LOG))
        ),
        "probe_host": setting("ENDPOINT_VPN_PROBE_HOST", ""),
        "probe_port": probe_port,
    }


def redact(text: str, secrets: Iterable[str]) -> str:
    redacted = text
    for secret in secrets:
        if secret:
            redacted = redacted.replace(secret, "[REDACTED]")
    return redacted


def run_command(
    args: Sequence[str],
    *,
    timeout: int = 30,
    secrets: Iterable[str] = (),
) -> subprocess.CompletedProcess:
    try:
        result = subprocess.run(
            list(args),
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise CliError("command_timeout", "The Endpoint command timed out.") from exc
    result.stdout = redact(result.stdout, secrets)
    result.stderr = redact(result.stderr, secrets)
    return result


def run_trac(
    config: dict,
    arguments: Sequence[str],
    *,
    timeout: int = 30,
) -> subprocess.CompletedProcess:
    trac = config["trac"]
    if not trac.is_file():
        raise CliError("trac_missing", f"Check Point trac was not found at {trac}.")
    secrets = [config["password"]]
    result = run_command([str(trac), *arguments], timeout=timeout, secrets=secrets)
    if result.returncode != 0:
        message = result.stderr.strip() or result.stdout.strip() or "trac failed."
        raise CliError(
            "trac_failed",
            message[-800:],
            {"exit_code": result.returncode},
        )
    return result


def progress_events(output: str) -> List[Tuple[str, str]]:
    return [
        (key, message)
        for key, pattern, message in INTERACTIVE_PROGRESS
        if pattern.search(output)
    ]


def _stop_child(process: subprocess.Popen) -> None:
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=2)


def run_interactive_trac(
    config: dict,
    timeout: int,
    *,
    otp_reader: Optional[Callable[[str], str]] = None,
    progress: Optional[Callable[[str], None]] = None,
    on_started: Optional[Callable[[], None]] = None,
) -> dict:
    """Run trac in a private PTY, prompt for OTP, and suppress native debug noise."""
    trac = config["trac"]
    if not trac.is_file():
        raise CliError("trac_missing", f"Check Point trac was not found at {trac}.")
    if progress is None:
        progress = lambda message: print(message, file=sys.stderr, flush=True)
    requires_terminal = otp_reader is None
    if otp_reader is None:
        otp_reader = getpass.getpass

    arguments = [
        str(trac),
        "connect",
        "-s",
        config["site"],
        "-u",
        config["username"],
        "-p",
        config["password"],
    ]
    master_fd, slave_fd = pty.openpty()
    terminal_settings = termios.tcgetattr(slave_fd)
    terminal_settings[3] &= ~(termios.ECHO | termios.ECHONL)
    termios.tcsetattr(slave_fd, termios.TCSANOW, terminal_settings)
    try:
        process = subprocess.Popen(
            arguments,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            close_fds=True,
            start_new_session=True,
        )
    except Exception:
        os.close(master_fd)
        os.close(slave_fd)
        raise
    os.close(slave_fd)
    if on_started is not None:
        on_started()

    deadline = time.monotonic() + timeout
    transcript = ""
    seen_events = set()
    otp_requested = False
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise CliError(
                    "command_timeout",
                    "Endpoint VPN did not finish connecting before the timeout.",
                )
            readable, _, _ = select.select([master_fd], [], [], min(0.5, remaining))
            if readable:
                try:
                    chunk = os.read(master_fd, 65536)
                except OSError as exc:
                    if exc.errno != errno.EIO:
                        raise
                    chunk = b""
                if chunk:
                    transcript = (transcript + chunk.decode("utf-8", errors="replace"))[-262144:]
                    safe_transcript = redact(transcript, [config["password"]])
                    for key, message in progress_events(safe_transcript):
                        if key not in seen_events:
                            seen_events.add(key)
                            progress(message)
                    if not otp_requested:
                        prompt_match = OTP_PROMPT.search(safe_transcript)
                        if prompt_match:
                            if requires_terminal and not sys.stdin.isatty():
                                raise CliError(
                                    "otp_tty_required",
                                    "An OTP is required. Run endpoint-vpn connect in a terminal.",
                                )
                            otp = otp_reader("OTP Code: ").strip()
                            if not otp:
                                raise CliError("otp_missing", "No OTP code was entered.")
                            os.write(master_fd, otp.encode("utf-8") + b"\n")
                            otp = ""
                            otp_requested = True
            if process.poll() is not None:
                break
        return_code = process.wait(timeout=2)
        safe_transcript = redact(transcript, [config["password"]])
        if return_code != 0:
            result = classify_log(safe_transcript.splitlines())
            message = (
                result["message"]
                if result["code"] != "unknown"
                else "Check Point ended the connection attempt before it completed."
            )
            raise CliError(
                result["code"] if result["code"] != "unknown" else "trac_failed",
                message,
                {"exit_code": return_code},
            )
        return {
            "result": "client_completed",
            "otp_requested": otp_requested,
            "events": [message for key, message in progress_events(safe_transcript)],
        }
    except KeyboardInterrupt as exc:
        raise CliError("cancelled", "Connection cancelled by user.") from exc
    finally:
        _stop_child(process)
        os.close(master_fd)


def parse_trac_info(output: str, preferred_site: str = "") -> dict:
    connections: List[dict] = []
    matches = list(re.finditer(r"(?m)^Conn (.+?):\s*$", output))
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(output)
        block = output[match.end() : end]

        def field(label: str) -> Optional[str]:
            found = re.search(rf"(?m)^\s*{re.escape(label)}:\s*(.*?)\s*$", block)
            return found.group(1) if found else None

        connections.append(
            {
                "site": match.group(1),
                "gateway": field("gw"),
                "status": field("status"),
                "active": field("active site") == "true",
                "last_successful_update": field("last successful update time"),
                "authentication_method": field("authentication method"),
            }
        )
    selected = next(
        (item for item in connections if item["site"] == preferred_site),
        next((item for item in connections if item["active"]), None),
    )
    return {"selected": selected, "connections": connections}


def trac_status(config: dict, *, timeout: float = 20) -> dict:
    result = run_trac(config, ["info", "-tr", "true"], timeout=timeout)
    parsed = parse_trac_info(result.stdout, config["site"])
    if not parsed["connections"]:
        raise CliError("status_parse_failed", "Could not parse trac info output.")
    if (parsed["selected"] or {}).get("site") != config["site"]:
        raise CliError("site_not_configured", "Configured VPN site was not found.")
    return parsed


def parse_route_field(output: str, label: str) -> Optional[str]:
    match = re.search(rf"(?m)^\s*{re.escape(label)}:\s*(\S+)", output)
    return match.group(1) if match else None


def parse_route_interface(output: str) -> Optional[str]:
    return parse_route_field(output, "interface")


def is_tun_interface(interface: Optional[str]) -> bool:
    return bool(interface and interface.lower().startswith(TUN_INTERFACE_PREFIXES))


def route_exclusions(gateways: Sequence[str]) -> List[str]:
    exclusions: List[str] = []
    for gateway in gateways:
        try:
            address = ipaddress.ip_address(gateway)
            exclusions.append(f"{address}/{address.max_prefixlen}")
        except ValueError:
            exclusions.append(gateway)
    return exclusions


def detect_tun_clients(
    routes: Sequence[dict], process_output: Optional[str] = None
) -> List[dict]:
    if not any(route.get("route_type") == "tun" for route in routes):
        return []
    if process_output is None:
        process_result = run_command(["/bin/ps", "-axo", "comm="], timeout=5)
        process_output = process_result.stdout if process_result.returncode == 0 else ""

    clients = [
        {"id": client_id, "name": name, "confidence": "process_match"}
        for client_id, name, pattern in KNOWN_TUN_CLIENTS
        if pattern.search(process_output)
    ]
    fake_ip_network = ipaddress.ip_network("198.18.0.0/15")
    mihomo_route_signature = False
    for route in routes:
        try:
            if ipaddress.ip_address(route.get("route_gateway") or "") in fake_ip_network:
                mihomo_route_signature = True
                break
        except ValueError:
            continue
    if mihomo_route_signature:
        clash_client = next(
            (client for client in clients if client["id"] == "clash_verge"), None
        )
        if clash_client:
            return [
                {
                    **clash_client,
                    "confidence": "route_and_process_match",
                }
            ]
        return [
            {
                "id": "mihomo_compatible",
                "name": "Mihomo/Clash-compatible TUN client",
                "confidence": "route_signature",
            }
        ]
    if clients:
        return clients
    return [
        {
            "id": "unknown_tun",
            "name": "Unknown TUN/VPN client",
            "confidence": "route_only",
        }
    ]


def gateway_routes(config: dict) -> List[dict]:
    routes: List[dict] = []
    for gateway in config["gateways"]:
        result = run_command(["/sbin/route", "-n", "get", gateway], timeout=10)
        interface = parse_route_interface(result.stdout)
        available = result.returncode == 0 and interface is not None
        route_type = (
            "tun"
            if is_tun_interface(interface)
            else "physical"
            if available
            else "unknown"
        )
        error = None
        if result.returncode != 0:
            detail = result.stderr.strip() or result.stdout.strip()
            error = detail[-400:] if detail else f"route exited with status {result.returncode}"
        elif interface is None:
            error = "route output did not include an interface"
        routes.append(
            {
                "gateway": gateway,
                "interface": interface,
                "route_type": route_type,
                "route_destination": parse_route_field(result.stdout, "destination"),
                "route_gateway": parse_route_field(result.stdout, "gateway"),
                "bypasses_tun": available and route_type != "tun",
                "available": available,
                "error": error,
            }
        )
    return routes


def read_log_tail(path: Path, max_lines: int = 160) -> List[str]:
    if not path.is_file():
        return []
    with path.open(encoding="utf-8", errors="replace") as handle:
        return list(deque(handle, maxlen=max_lines))


def log_offset(path: Path) -> int:
    return path.stat().st_size if path.is_file() else 0


def read_log_from_offset(path: Path, offset: int) -> List[str]:
    if not path.is_file():
        return []
    size = path.stat().st_size
    if size < offset:
        offset = 0
    with path.open("rb") as handle:
        handle.seek(offset)
        content = handle.read()
    return content.decode("utf-8", errors="replace").splitlines()


def classify_log(lines: Sequence[str]) -> dict:
    rules: List[Tuple[str, re.Pattern, str]] = [
        (
            "connected",
            re.compile(r"Connection was successfully established", re.I),
            "Connection was successfully established.",
        ),
        (
            "otp_expired",
            re.compile(r"(?:OTP|one[- ]time (?:password|code)) (?:has |is )?expired", re.I),
            "The verification code expired.",
        ),
        (
            "otp_rejected",
            re.compile(r"(?:invalid|incorrect|wrong) (?:OTP|one[- ]time (?:password|code))|OTP (?:was )?rejected", re.I),
            "The verification code was rejected.",
        ),
        (
            "bad_credentials",
            re.compile(r"Access denied|wrong user name or password", re.I),
            "Authentication was rejected.",
        ),
        (
            "authentication_expired",
            re.compile(r"Authentication expired", re.I),
            "The authentication session expired.",
        ),
        (
            "site_unreachable",
            re.compile(r"Site is not responding|error code=-997", re.I),
            "The VPN site is not responding.",
        ),
        (
            "cancelled",
            re.compile(r"User cancelled|Disconnect initiated by user", re.I),
            "The connection attempt was cancelled.",
        ),
    ]
    for line in reversed(lines):
        for code, pattern, message in rules:
            if pattern.search(line):
                return {"code": code, "message": message}
    return {"code": "unknown", "message": "No recognized result in recent logs."}


def env_permissions(path: Path) -> dict:
    if not path.exists():
        return {"exists": False, "mode": None, "secure": False}
    mode = stat.S_IMODE(path.stat().st_mode)
    return {"exists": True, "mode": f"{mode:03o}", "secure": mode == 0o600}


def doctor(config: dict) -> dict:
    permissions = env_permissions(config["env_file"])
    routes = gateway_routes(config)
    tun_clients = detect_tun_clients(routes)
    service_reachable = False
    client_version = None
    service_error = None
    try:
        version_result = run_trac(config, ["ver"], timeout=20)
        service_reachable = True
        version_match = re.search(r"(?m)^Endpoint Security version\s+(.+)$", version_result.stdout)
        client_version = version_match.group(1).strip() if version_match else None
    except CliError as exc:
        service_error = exc.code
    checks = {
        "trac_exists": config["trac"].is_file(),
        "trac_executable": os.access(config["trac"], os.X_OK),
        "service_reachable": service_reachable,
        "service_error": service_error,
        "client_version": client_version,
        "env_file": str(config["env_file"]),
        "env_exists": permissions["exists"],
        "env_mode": permissions["mode"],
        "env_secure": permissions["secure"],
        "site_configured": bool(config["site"]),
        "username_configured": bool(config["username"]),
        "password_configured": bool(config["password"]),
        "gateways_configured": bool(config["gateways"]),
        "probe_host_configured": bool(config.get("probe_host")),
        "probe_port_configured": 1 <= int(config.get("probe_port", 0)) <= 65535,
        "helpdesk_log_exists": config["helpdesk_log"].is_file(),
        "routes": routes,
        "tun_owner_candidates": tun_clients,
        "required_route_exclusions": route_exclusions(config["gateways"]),
        "routes_bypass_tun": bool(routes) and all(
            route["bypasses_tun"] for route in routes
        ),
        "password_argv_risk": True,
    }
    checks["ready"] = all(
        [
            checks["trac_exists"],
            checks["trac_executable"],
            checks["service_reachable"],
            checks["env_exists"],
            checks["env_secure"],
            checks["site_configured"],
            checks["username_configured"],
            checks["password_configured"],
            checks["gateways_configured"],
            checks["probe_host_configured"],
            checks["probe_port_configured"],
            checks["routes_bypass_tun"],
        ]
    )
    return checks


def wait_for_result(
    config: dict,
    timeout: int,
    interval: float = 3.0,
    new_log_offset: Optional[int] = None,
) -> dict:
    deadline = time.monotonic() + timeout
    last_status: Optional[dict] = None
    while time.monotonic() <= deadline:
        last_status = trac_status(config)
        selected = last_status.get("selected") or {}
        state = (selected.get("status") or "").lower()
        if state in CONNECTED_STATES:
            return {
                "result": "connected",
                "status": last_status,
                "log_result": classify_log(
                    read_log_from_offset(config["helpdesk_log"], new_log_offset)
                    if new_log_offset is not None
                    else read_log_tail(config["helpdesk_log"])
                ),
            }
        log_lines = (
            read_log_from_offset(config["helpdesk_log"], new_log_offset)
            if new_log_offset is not None
            else read_log_tail(config["helpdesk_log"])
        )
        log_result = classify_log(log_lines)
        if log_result["code"] in TERMINAL_FAILURES:
            return {"result": log_result["code"], "status": last_status, "log_result": log_result}
        time.sleep(interval)
    return {
        "result": "timeout",
        "status": last_status,
        "log_result": classify_log(
            read_log_from_offset(config["helpdesk_log"], new_log_offset)
            if new_log_offset is not None
            else read_log_tail(config["helpdesk_log"])
        ),
    }


def wait_until_not_connecting(
    config: dict,
    timeout: float = 30,
    interval: float = 1.0,
) -> dict:
    deadline = time.monotonic() + timeout
    last_status: Optional[dict] = None
    while True:
        last_status = trac_status(config)
        selected = last_status.get("selected") or {}
        state = (selected.get("status") or "").lower()
        if state not in CONNECTING_STATES and state != "disconnecting":
            return last_status
        if time.monotonic() >= deadline:
            raise CliError(
                "restart_timeout",
                "Endpoint did not stop the previous connection attempt before the timeout.",
                {"status": last_status},
            )
        time.sleep(interval)


def _cleanup_failed_connecting(config: dict, attempt_started: bool) -> None:
    """Best-effort cleanup for a failed attempt owned by this process."""
    if not attempt_started:
        return
    try:
        current = trac_status(config)
    except CliError:
        return
    selected = current.get("selected") or {}
    if (selected.get("status") or "").lower() not in CONNECTING_STATES:
        return
    try:
        run_trac(config, ["disconnect"], timeout=15)
    except CliError:
        pass


def _connect_unlocked(
    config: dict,
    timeout: int,
    dry_run: bool,
    *,
    otp_reader: Optional[Callable[[str], str]] = None,
    progress: Optional[Callable[[str], None]] = None,
    on_started: Optional[Callable[[], None]] = None,
    recover_connecting: bool = True,
    total_deadline: Optional[float] = None,
) -> dict:
    routes = gateway_routes(config)
    unavailable = [route for route in routes if not route["available"]]
    if unavailable:
        gateways = ", ".join(route["gateway"] for route in unavailable)
        raise CliError(
            "route_check_unavailable",
            f"Could not determine the system route for {gateways}. "
            "Run endpoint-vpn from a regular Terminal with permission to query routes. "
            "Connection was not attempted.",
            {"routes": routes},
        )
    blocked = [route for route in routes if route["route_type"] == "tun"]
    if blocked:
        tun_clients = detect_tun_clients(routes)
        exclusions = route_exclusions(config["gateways"])
        interfaces = ", ".join(
            sorted({route.get("interface") or "unknown" for route in blocked})
        )
        owners = ", ".join(client["name"] for client in tun_clients)
        raise CliError(
            "route_through_tun",
            f"Endpoint gateway traffic is routed through {interfaces}. "
            f"Add {', '.join(exclusions)} to the active TUN/VPN client's route exclusions. "
            f"Possible owner: {owners}.",
            {
                "routes": routes,
                "tun_owner_candidates": tun_clients,
                "required_route_exclusions": exclusions,
            },
        )
    current = trac_status(config)
    selected = current.get("selected") or {}
    state = (selected.get("status") or "").lower()
    if state in CONNECTED_STATES:
        return {"result": "already_connected", "status": current, "routes": routes}
    recovered_from_connecting = False
    if not config["username"]:
        raise CliError("username_missing", "ENDPOINT_VPN_USERNAME is not configured.")
    if not config["password"]:
        raise CliError("password_missing", "ENDPOINT_VPN_PASSWORD is not configured.")
    operation_deadline = None
    if total_deadline is not None:
        operation_deadline = min(total_deadline, time.monotonic() + timeout)

    def recovery_timeout() -> float:
        if operation_deadline is None:
            return 30
        remaining = operation_deadline - time.monotonic()
        if remaining <= 0:
            raise CliError("restart_timeout", "VPN recovery timed out.")
        return min(30, remaining)

    if not dry_run and (state in CONNECTING_STATES or state == "disconnecting"):
        if state in CONNECTING_STATES:
            if not recover_connecting:
                raise CliError(
                    "vpn_connecting",
                    "VPN connection is already in progress; no disconnect was attempted.",
                    {"status": current},
                )
            try:
                run_trac(config, ["disconnect"], timeout=recovery_timeout())
            except CliError as exc:
                if exc.code != "command_timeout":
                    raise
                raise CliError("restart_timeout", "VPN recovery timed out.") from exc
            recovered_from_connecting = True
        current = wait_until_not_connecting(config, timeout=recovery_timeout())
        selected = current.get("selected") or {}
        if (selected.get("status") or "").lower() in CONNECTED_STATES:
            return {"result": "already_connected", "status": current, "routes": routes}
    if dry_run:
        return {
            "result": "dry_run",
            "site": config["site"],
            "username_configured": True,
            "password_configured": True,
            "routes": routes,
            "would_recover_from_connecting": state in CONNECTING_STATES,
            "warning": "The live command would expose the password in process arguments throughout authentication.",
        }
    if (selected.get("status") or "").lower() not in {"idle", "disconnected"}:
        raise CliError("status_unavailable", "VPN is not in a recognized disconnected state.")
    starting_log_offset = log_offset(config["helpdesk_log"])
    attempt_did_start = False
    interaction_timeout = timeout
    if operation_deadline is not None:
        interaction_timeout = operation_deadline - time.monotonic()
        if interaction_timeout <= 0:
            raise CliError(
                "command_timeout",
                "Endpoint VPN did not finish connecting before the timeout.",
            )

    def read_status_in_budget() -> dict:
        if operation_deadline is None:
            return trac_status(config)
        budget = min(20, operation_deadline - time.monotonic())
        if budget <= 0:
            raise CliError("command_timeout", "No time left to confirm VPN status.")
        return trac_status(config, timeout=budget)

    def mark_started() -> None:
        nonlocal attempt_did_start
        attempt_did_start = True
        if on_started is not None:
            on_started()

    try:
        interaction = run_interactive_trac(
            config, interaction_timeout, otp_reader=otp_reader,
            progress=progress, on_started=mark_started,
        )
        status = read_status_in_budget()
        selected = status.get("selected") or {}
        if (selected.get("status") or "").lower() not in CONNECTED_STATES:
            log_result = classify_log(
                read_log_from_offset(config["helpdesk_log"], starting_log_offset)
            )
            if log_result["code"] in TERMINAL_FAILURES:
                raise CliError(log_result["code"], log_result["message"], {"status": status})
            if log_result["code"] == "connected":
                # The client can log success just before the reported state catches up.
                for _ in range(3):
                    if operation_deadline is not None and time.monotonic() + 0.5 >= operation_deadline:
                        break
                    time.sleep(0.5)
                    status = read_status_in_budget()
                    if ((status.get("selected") or {}).get("status") or "").lower() in CONNECTED_STATES:
                        break
            if ((status.get("selected") or {}).get("status") or "").lower() not in CONNECTED_STATES:
                raise CliError("connection_incomplete", "VPN status has not confirmed connection.", {"status": status})
    except CliError:
        _cleanup_failed_connecting(config, attempt_did_start)
        raise
    return {
        "result": "connected",
        "status": status,
        "routes": routes,
        "otp_requested": interaction["otp_requested"],
        "recovered_from_connecting": recovered_from_connecting,
    }


def connect(
    config: dict,
    timeout: int,
    dry_run: bool,
    *,
    otp_reader: Optional[Callable[[str], str]] = None,
    progress: Optional[Callable[[str], None]] = None,
    on_started: Optional[Callable[[], None]] = None,
    recover_connecting: bool = True,
    total_deadline: Optional[float] = None,
    lock_held: bool = False,
) -> dict:
    with nullcontext() if lock_held else connect_lock():
        return _connect_unlocked(
            config,
            timeout,
            dry_run,
            otp_reader=otp_reader,
            progress=progress,
            on_started=on_started,
            recover_connecting=recover_connecting,
            total_deadline=total_deadline,
        )


def disconnect(config: dict) -> dict:
    before = trac_status(config)
    selected = before.get("selected") or {}
    if (selected.get("status") or "").lower() == "idle":
        return {"result": "already_disconnected", "status": before}
    run_trac(config, ["disconnect"], timeout=30)
    return {"result": "disconnect_requested", "status": trac_status(config)}


def diagnose(config: dict) -> dict:
    lines = read_log_tail(config["helpdesk_log"])
    return {
        "status": trac_status(config),
        "routes": gateway_routes(config),
        "latest_result": classify_log(lines),
        "log_path": str(config["helpdesk_log"]),
    }


def raw(config: dict, arguments: Sequence[str]) -> dict:
    if not arguments:
        raise CliError("raw_command_missing", "A read-only trac command is required.")
    if arguments[0].lower() not in SAFE_RAW_COMMANDS:
        raise CliError(
            "raw_command_blocked",
            "Only read-only trac commands are allowed through raw.",
            {"allowed": sorted(SAFE_RAW_COMMANDS)},
        )
    result = run_trac(config, arguments, timeout=30)
    return {"arguments": list(arguments), "stdout": result.stdout.strip()}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="endpoint-vpn",
        description="Reusable Check Point Endpoint Security VPN control for macOS.",
    )
    parser.add_argument("--json", action="store_true", help="Emit stable JSON.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--env-file",
        type=Path,
        default=DEFAULT_ENV_FILE,
        help="Path to the local .env file.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("doctor", help="Check CLI, secrets, routes, and logs.")
    subparsers.add_parser("status", help="Read the current Check Point site status.")
    subparsers.add_parser("diagnose", help="Classify the latest connection result.")
    connect_parser = subparsers.add_parser(
        "connect", help="Connect using .env credentials and prompt for OTP."
    )
    connect_parser.add_argument("--timeout", type=int, default=120)
    connect_parser.add_argument("--dry-run", action="store_true")
    interactive_parser = subparsers.add_parser(
        "connect-interactive",
        help="Compatibility alias for connect.",
    )
    interactive_parser.add_argument("--timeout", type=int, default=120)
    interactive_parser.add_argument("--dry-run", action="store_true")
    subparsers.add_parser("disconnect", help="Disconnect the active VPN site.")
    wait_parser = subparsers.add_parser("wait", help="Wait for a terminal connection result.")
    wait_parser.add_argument("--timeout", type=int, default=120)
    raw_parser = subparsers.add_parser("raw", help="Run an allowlisted read-only trac command.")
    raw_parser.add_argument("arguments", nargs=argparse.REMAINDER)
    return parser


def human_output(command: str, data: dict) -> str:
    if command == "status":
        selected = data.get("selected") or {}
        return f"{selected.get('site', 'unknown')}: {selected.get('status', 'unknown')}"
    if command == "doctor":
        return "ready" if data.get("ready") else "setup required"
    if command == "diagnose":
        result = data.get("latest_result") or {}
        return f"{result.get('code', 'unknown')}: {result.get('message', '')}"
    return str(data.get("result", data))


def emit(payload: dict, as_json: bool) -> None:
    if as_json:
        print(json.dumps(payload, ensure_ascii=False, separators=(",", ":")))
    elif payload["ok"]:
        print(human_output(payload["command"], payload.get("data") or {}))
    else:
        print(payload["error"]["message"], file=sys.stderr)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    argument_list = list(argv) if argv is not None else sys.argv[1:]
    args = parser.parse_args(argument_list)
    command = args.command
    try:
        config = load_config(args.env_file)
        if command == "doctor":
            data = doctor(config)
        elif command == "status":
            data = trac_status(config)
        elif command == "diagnose":
            data = diagnose(config)
        elif command in {"connect", "connect-interactive"}:
            data = connect(config, max(args.timeout, 1), args.dry_run)
        elif command == "disconnect":
            data = disconnect(config)
        elif command == "wait":
            data = wait_for_result(
                config,
                max(args.timeout, 1),
                new_log_offset=log_offset(config["helpdesk_log"]),
            )
        elif command == "raw":
            data = raw(config, args.arguments)
        else:
            raise CliError("unknown_command", f"Unknown command: {command}")
        payload = {"ok": True, "command": command, "data": data}
        emit(payload, args.json)
        return 0
    except CliError as exc:
        payload = {
            "ok": False,
            "command": command,
            "error": {"code": exc.code, "message": exc.message},
            "data": exc.data,
        }
        emit(payload, args.json)
        return 2
    except Exception as exc:  # defensive CLI boundary
        payload = {
            "ok": False,
            "command": command,
            "error": {"code": "internal_error", "message": str(exc)},
            "data": {},
        }
        emit(payload, args.json)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
