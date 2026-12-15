"""Authenticated, loopback-only HTTP control for a configured VPN site."""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import hmac
import http.server
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import threading
import time
from typing import Callable, Dict, Optional, Tuple
from urllib.parse import urlsplit

from endpoint_vpn.cli import CliError, connect, connect_lock, load_config, trac_status


DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 43819
DEFAULT_TOKEN_PATH = Path.home() / ".config/mini-vpn-kit/token"
MAX_BODY_BYTES = 4096
JOB_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
OTP_PATTERN = re.compile(r"^[0-9]{6}$")
SAFE_ERROR_CODES = {
    "bad_credentials",
    "authentication_expired",
    "cancelled",
    "command_timeout",
    "connect_busy",
    "connection_incomplete",
    "otp_missing",
    "otp_timeout",
    "restart_timeout",
    "site_not_configured",
    "route_check_unavailable",
    "route_through_tun",
    "site_unreachable",
    "trac_failed",
    "trac_missing",
    "vpn_connecting",
    "dns_unavailable",
    "non_private_address",
    "internal_unreachable",
    "probe_not_configured",
    "probe_failed",
    "status_unavailable",
    "otp_expired",
    "otp_rejected",
    "invalid_ticket",
}
RETRYABLE_CONNECT_ERRORS = {"connection_incomplete", "command_timeout"}
MAX_CONNECT_ATTEMPTS = 2
FIRST_ATTEMPT_TIMEOUT = 30.0
V2_OTP_WINDOW = 30.0
V2_OTP_MIN_REMAINING = 8.0
V2_PROBE_HOST = "intranet.example.invalid"
V2_PROBE_PORT = 443
V2_PROBE_TIMEOUT = 1.5
V2_PROBE_RETRIES = 2
V2_PHASES = {
    "checking",
    "recovering",
    "connecting",
    "retrying",
    "waiting_otp",
    "verifying",
    "connected",
    "failed",
}


class WebhookError(Exception):
    def __init__(self, code: str, message: str, status: int):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


def probe_private_internal_service(
    host: str = V2_PROBE_HOST,
    port: int = V2_PROBE_PORT,
    *,
    timeout: float = V2_PROBE_TIMEOUT,
    retries: int = V2_PROBE_RETRIES,
) -> dict:
    """Check the fixed internal HTTPS endpoint without sending application data.

    DNS answers are accepted only when every address selected for a connection
    is RFC1918 IPv4.  This prevents the probe from silently becoming an
    internet reachability check if split DNS changes.
    """
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    except OSError:
        return {"ok": False, "code": "dns_unavailable", "message": "VPN 已连接，但 OA 内网地址解析失败。"}
    addresses = []
    for _family, _type, _proto, _canonname, sockaddr in infos:
        address = sockaddr[0]
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            continue
        if ip.version == 4 and ip.is_private and (
            ip in ipaddress.ip_network("10.0.0.0/8")
            or ip in ipaddress.ip_network("172.16.0.0/12")
            or ip in ipaddress.ip_network("192.168.0.0/16")
        ):
            if address not in addresses:
                addresses.append(address)
    if not addresses:
        return {"ok": False, "code": "non_private_address", "message": "VPN 已连接，但 OA 未解析到公司私网。"}
    for _attempt in range(max(1, int(retries))):
        for address in addresses:
            try:
                with socket.create_connection((address, port), timeout=timeout):
                    return {"ok": True, "address": address, "host": host, "port": port}
            except OSError:
                pass
    return {
        "ok": False,
        "code": "internal_unreachable",
        "message": "VPN 已连接，但公司内网服务未响应。",
        "address": addresses[0],
    }


def _json_object(raw: bytes) -> dict:
    def reject_duplicates(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate object key")
            result[key] = value
        return result

    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=reject_duplicates)
    except (UnicodeDecodeError, ValueError) as exc:
        raise WebhookError("invalid_json", "Request body must be a JSON object.", 400) from exc
    if not isinstance(value, dict):
        raise WebhookError("invalid_json", "Request body must be a JSON object.", 400)
    return value


def ensure_token(path: Path = DEFAULT_TOKEN_PATH) -> str:
    """Create a token once, without returning it from a service response."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    parent = path.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.getuid() or parent.st_mode & 0o077:
        raise RuntimeError("Unsafe token directory.")
    if path.exists():
        return read_token(path)
    token = secrets.token_urlsafe(32)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(descriptor, (token + "\n").encode("ascii"))
        os.fchmod(descriptor, 0o600)
    finally:
        os.close(descriptor)
    return token


def read_token(path: Path = DEFAULT_TOKEN_PATH) -> str:
    try:
        path_mode = path.stat().st_mode & 0o777
        value = path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeError) as exc:
        raise RuntimeError("Webhook bearer token is unavailable.") from exc
    if path_mode != 0o600 or not value or any(char.isspace() for char in value):
        raise RuntimeError("Webhook bearer token has unsafe permissions or contents.")
    if len(value) < 32:
        raise RuntimeError("Webhook bearer token is too short.")
    return value


@dataclass
class Job:
    job_id: str
    state: str
    message: str
    created_at: float
    deadline: float
    updated_at: float
    error_code: Optional[str] = None
    otp: Optional[str] = field(default=None, repr=False)
    otp_consumed: bool = field(default=False, repr=False)
    attempt_started: bool = field(default=False, repr=False)
    attempt_deadline: float = field(default=0.0, repr=False)
    condition: threading.Condition = field(
        default_factory=threading.Condition, repr=False
    )
    thread: Optional[threading.Thread] = field(default=None, repr=False)
    phase: str = field(default="connecting")
    api_version: int = field(default=1, repr=False)
    otp_ticket: Optional[str] = field(default=None, repr=False)
    otp_expires_at: float = field(default=0.0, repr=False)
    otp_window: Optional[int] = field(default=None, repr=False)
    submitted_window: Optional[int] = field(default=None, repr=False)
    cleanup_performed: bool = field(default=False, repr=False)


class WebhookManager:
    """Owns one short-lived connect job and exposes only safe job summaries."""

    def __init__(
        self,
        config: dict,
        *,
        status_reader: Callable[[dict], dict] = trac_status,
        connect_runner: Callable[..., dict] = connect,
        timeout: float = 180,
        clock: Callable[[], float] = time.monotonic,
        id_factory: Callable[[], str] = lambda: secrets.token_urlsafe(18),
        connectivity_checker: Optional[Callable[[], dict]] = None,
    ):
        if not config.get("site"):
            raise ValueError("A VPN site must be configured.")
        self.config = config
        self.status_reader = status_reader
        self.connect_runner = connect_runner
        self.timeout = max(0.01, float(timeout))
        self.clock = clock
        self.id_factory = id_factory
        self.connectivity_checker = connectivity_checker
        self._lock = threading.RLock()
        self._jobs: Dict[str, Job] = {}
        self._active: Optional[Job] = None

    def _selected_status(self, status: dict) -> dict:
        selected = status.get("selected") or {}
        return {
            "site": selected.get("site") or self.config.get("site"),
            "gateway": selected.get("gateway"),
            "status": selected.get("status"),
            "active": bool(selected.get("active")),
        }

    def status(self) -> dict:
        try:
            status = self.status_reader(self.config)
        except Exception as exc:
            raise WebhookError(
                "status_unavailable", "VPN status is temporarily unavailable.", 503
            ) from exc
        return self._selected_status(status)

    def _safe_error_code(self, code: Optional[str]) -> str:
        return code if code in SAFE_ERROR_CODES else "connection_failed"

    def _view(self, job: Job) -> dict:
        with self._lock:
            view = {
                "job_id": job.job_id,
                "state": job.state,
                "message": job.message,
            }
            if job.state == "failed":
                view["error_code"] = self._safe_error_code(job.error_code)
            return view

    def _set_state(
        self,
        job: Job,
        state: str,
        message: str,
        error_code: Optional[str] = None,
    ) -> None:
        with self._lock:
            job.state = state
            job.message = message
            job.error_code = error_code
            if state == "connected":
                job.phase = "connected"
            elif state == "failed":
                job.phase = "failed"
            elif state == "waiting_otp":
                job.phase = "waiting_otp"
            elif job.phase not in {"recovering", "retrying", "verifying"}:
                job.phase = "connecting"
            job.updated_at = self.clock()
            with job.condition:
                job.condition.notify_all()

    def _lookup(self, job_id: str) -> Job:
        if not JOB_ID_PATTERN.fullmatch(job_id):
            raise WebhookError("job_not_found", "Job was not found.", 404)
        with self._lock:
            job = self._jobs.get(job_id)
        if job is None:
            raise WebhookError("job_not_found", "Job was not found.", 404)
        return job

    def job(self, job_id: str) -> dict:
        job = self._lookup(job_id)
        if job.api_version != 1:
            raise WebhookError("job_not_found", "Job was not found.", 404)
        return self._view(job)

    def job_v2(self, job_id: str, wait_timeout: float = 1.5) -> dict:
        job = self._lookup(job_id)
        if job.api_version != 2:
            raise WebhookError("job_not_found", "任务不存在。", 404)
        with job.condition:
            view = self._v2_view(job)
            if view["state"] == "connecting" and wait_timeout > 0:
                before = job.updated_at
                job.condition.wait_for(lambda: job.updated_at != before, min(wait_timeout, 1.5))
            return self._v2_view(job)

    def _v2_view(self, job: Job) -> dict:
        """Return the intentionally small, stable response for shortcut clients."""
        with self._lock:
            state = str(job.state)
            phase = str(job.phase if job.phase in V2_PHASES else "connecting")
            message = str(job.message)
            view = {
                "job_id": str(job.job_id),
                "state": state,
                "phase": phase,
                "message": message,
            }
            if state == "waiting_otp" and job.otp_ticket:
                remaining = job.otp_expires_at - time.time()
                if remaining >= V2_OTP_MIN_REMAINING and self.clock() < job.attempt_deadline:
                    view["ticket"] = job.otp_ticket
            if state == "waiting_otp" and "ticket" not in view:
                # Do not make the shortcut open Authenticator without a usable
                # ticket.  The worker will rotate to the next Unix window.
                view["state"] = "connecting"
                view["phase"] = "retrying"
                view["message"] = "正在等待下一组可用验证码。"
            if state == "failed":
                view["error_code"] = self._safe_error_code(job.error_code)
            return view

    def _v2_probe(self) -> dict:
        try:
            if self.connectivity_checker is None:
                host = self.config.get("probe_host")
                if not host:
                    return {
                        "ok": False,
                        "code": "probe_not_configured",
                        "message": "VPN 已连接，但内部服务探测未配置。",
                    }
                result = probe_private_internal_service(
                    host=host,
                    port=int(self.config.get("probe_port") or V2_PROBE_PORT),
                )
            else:
                result = self.connectivity_checker()
        except Exception:
            return {"ok": False, "code": "probe_failed", "message": "VPN 已连接，但内部服务未验证。"}
        if isinstance(result, bool):
            return {"ok": result, "message": "内部服务验证通过。" if result else "VPN 已连接，但内部服务未验证。"}
        return dict(result or {"ok": False, "message": "VPN 已连接，但内部服务未验证。"})

    def _new_job(self, state: str, message: str, *, api_version: int = 1) -> Job:
        now = self.clock()
        job = Job(
            job_id=self.id_factory(),
            state=state,
            message=message,
            created_at=now,
            deadline=now + self.timeout,
            updated_at=now,
            api_version=api_version,
            condition=threading.Condition(self._lock),
        )
        if not JOB_ID_PATTERN.fullmatch(job.job_id):
            raise RuntimeError("Job ID factory returned an invalid ID.")
        for key, old in list(self._jobs.items()):
            if old.state in {"connected", "failed"} and now - old.updated_at > 600:
                del self._jobs[key]
        self._jobs[job.job_id] = job
        self._active = job
        return job

    def start_connect(self) -> Tuple[dict, int]:
        with self._lock:
            if self._active is not None:
                active = self._active
                if active.state in {"connecting", "waiting_otp"}:
                    if active.api_version != 1:
                        raise WebhookError("connect_busy", "Another VPN task is running.", 409)
                    return self._view(active), 200
                if active.api_version == 1 and active.state == "connected":
                    try:
                        current = self.status_reader(self.config)
                    except Exception as exc:
                        raise WebhookError(
                            "status_unavailable",
                            "VPN status is temporarily unavailable.",
                            503,
                        ) from exc
                    current_state = (current.get("selected") or {}).get("status") or ""
                    if str(current_state).lower() == "connected":
                        return self._view(active), 200
                    self._active = None

            try:
                current = self.status_reader(self.config)
            except Exception as exc:
                raise WebhookError(
                    "status_unavailable", "VPN status is temporarily unavailable.", 503
                ) from exc
            selected = current.get("selected") or {}
            state = (selected.get("status") or "").lower()
            if state == "connected":
                job = self._new_job("connected", "VPN is already connected.")
                return self._view(job), 200
            job = self._new_job("connecting", "Connection attempt started.")
            worker = threading.Thread(
                target=self._run_job,
                args=(job,),
                name="endpoint-vpn-webhook-connect",
                daemon=True,
            )
            job.thread = worker
            worker.start()
            return self._view(job), 202

    def start_connect_v2(self) -> Tuple[dict, int]:
        with self._lock:
            active = self._active
            if active and active.state in {"connecting", "waiting_otp"}:
                if active.api_version != 2:
                    raise WebhookError("connect_busy", "另一项 VPN 连接任务正在执行。", 409)
                return self._v2_view(active), 200
            job = self._new_job("connecting", "正在检查 VPN 状态。", api_version=2)
            job.phase = "checking"
            job.thread = threading.Thread(target=self._run_job, args=(job,),
                                          name="endpoint-vpn-webhook-connect", daemon=True)
            job.thread.start()
            return self._v2_view(job), 202

    def submit_otp_v2(self, job_id: str, otp: str, ticket: str) -> dict:
        if not isinstance(otp, str):
            raise WebhookError("invalid_otp", "验证码必须是六位数字。", 400)
        if not isinstance(ticket, str) or not ticket.isascii() or not ticket or len(ticket) > 128:
            raise WebhookError("invalid_ticket", "验证码凭据无效。", 400)
        job = self._lookup(job_id)
        with self._lock:
            if job.api_version != 2 or job.state != "waiting_otp":
                raise WebhookError("otp_not_expected", "当前任务未等待验证码。", 409)
            if not job.otp_ticket or not hmac.compare_digest(job.otp_ticket, ticket):
                raise WebhookError("invalid_ticket", "验证码凭据已失效。", 409)
            now_wall = time.time()
            current_window_remaining = V2_OTP_WINDOW - (now_wall % V2_OTP_WINDOW)
            if (
                int(now_wall // V2_OTP_WINDOW) != job.otp_window
                or now_wall >= job.otp_expires_at
                or self.clock() >= job.attempt_deadline
                or current_window_remaining < V2_OTP_MIN_REMAINING
            ):
                job.otp_ticket = None
                raise WebhookError("otp_expired", "验证码窗口已过期，请等待下一次验证码。", 409)
            if not OTP_PATTERN.fullmatch(otp):
                raise WebhookError("invalid_otp", "验证码必须是六位数字。", 400)
            job.submitted_window = job.otp_window
            job.otp_ticket = None
            job.otp_expires_at = 0.0
            job.otp_window = None
            job.otp_consumed = True
            job.otp = otp
            job.state = "connecting"
            job.phase = "verifying"
            job.message = "验证码已提交，正在验证 VPN。"
            job.updated_at = self.clock()
            with job.condition:
                job.condition.notify_all()
            return self._v2_view(job)

    def submit_otp(self, job_id: str, otp: str) -> dict:
        job = self._lookup(job_id)
        with self._lock:
            if job.api_version != 1 or job.state != "waiting_otp" or job.otp is not None or job.otp_consumed:
                raise WebhookError(
                    "otp_not_expected",
                    "This job is not waiting for an OTP.",
                    409,
                )
            attempt_deadline = job.attempt_deadline or job.deadline
            if self.clock() >= attempt_deadline:
                raise WebhookError("job_expired", "This job has expired.", 409)
            with job.condition:
                job.otp = otp
                job.updated_at = self.clock()
                job.condition.notify_all()
            job.state = "connecting"
            job.message = "OTP accepted; continuing."
            return self._view(job)

    def _otp_reader(self, job: Job, _prompt: str) -> str:
        self._set_state(job, "waiting_otp", "OTP required.")
        attempt_deadline = job.attempt_deadline or job.deadline
        with job.condition:
            while job.otp is None:
                remaining = attempt_deadline - self.clock()
                if remaining <= 0:
                    raise CliError("otp_timeout", "OTP request timed out.")
                job.condition.wait(timeout=min(remaining, 0.5))
            if self.clock() >= attempt_deadline:
                job.otp = None
                raise CliError("otp_timeout", "OTP request timed out.")
            otp = job.otp
            job.otp = None
            job.otp_consumed = True
        self._set_state(job, "connecting", "OTP accepted; continuing.")
        return otp or ""

    def _otp_reader_v2(self, job: Job, _prompt: str) -> str:
        # The condition shares the manager's RLock, so checking, publishing
        # and consuming a ticket are atomic with respect to phone requests.
        with job.condition:
            while True:
                now = time.time()
                budget = job.attempt_deadline - self.clock()
                if budget <= 0:
                    raise CliError("otp_timeout", "验证码等待已超时。")
                window = int(now // V2_OTP_WINDOW)
                available = min((window + 1) * V2_OTP_WINDOW - now, budget)
                if available < V2_OTP_MIN_REMAINING or window == job.submitted_window:
                    job.phase = "retrying"
                    self._set_state(job, "connecting", "正在等待下一组验证码。")
                    job.condition.wait(timeout=available)
                    continue
                job.otp_ticket = secrets.token_urlsafe(24)
                job.otp_expires_at = now + available
                job.otp_window = window
                job.otp_consumed = False
                self._set_state(job, "waiting_otp", "请解锁验证码应用，保持配置的验证码账户可见。")
                accepted = job.condition.wait_for(lambda: job.otp is not None, available)
                job.otp_ticket = None
                job.otp_window = None
                if accepted:
                    otp, job.otp = job.otp, None
                    return otp

    @staticmethod
    def _v2_error_message(exc: CliError) -> str:
        messages = {
            "bad_credentials": "VPN 验证未通过，请检查账号、密码或验证码。已停止自动重试。",
            "connect_busy": "另一项 VPN 连接任务正在执行，请稍后再试。",
            "connection_incomplete": "验证已结束，但 VPN 未能建立连接。",
            "site_not_configured": "未找到配置的 VPN 站点。",
            "cancelled": "VPN 连接已取消。",
            "authentication_expired": "VPN 认证已过期，请重新提交验证码。",
            "otp_timeout": "验证码等待超时，请重试。",
            "otp_expired": "验证码已过期，请重新运行。",
            "otp_rejected": "验证码被拒绝，请检查验证码账户，稍后重试。",
            "site_unreachable": "VPN 站点暂时无法连接。",
            "route_through_tun": "VPN 网关被其他代理接管，请检查网络路由。",
            "restart_timeout": "旧 VPN 连接未能及时清理。",
            "command_timeout": "VPN 连接超时。",
        }
        return messages.get(exc.code, "VPN 连接失败，请稍后重试。")

    def _v2_finish_connected(self, job: Job) -> bool:
        with self._lock:
            job.phase = "verifying"
            job.state = "connecting"
            job.message = "VPN 已连接，正在验证内部服务。"
            job.updated_at = self.clock()
        result = self._v2_probe()
        if not result.get("ok"):
            self._set_state(
                job,
                "failed",
                str(result.get("message") or "VPN 已连接，但公司内网未验证。"),
                str(result.get("code") or "internal_unreachable"),
            )
            return False
        elapsed = max(0, self.clock() - job.created_at)
        cleaned = "已清理旧连接，" if job.cleanup_performed else ""
        self._set_state(job, "connected", f"VPN 已连接，内部服务验证通过。{cleaned}耗时 {elapsed:.1f} 秒。")
        return True

    def _finish_connected(self, job: Job, message: str) -> None:
        if job.api_version == 2:
            self._v2_finish_connected(job)
        else:
            self._set_state(job, "connected", message)

    def _progress(self, job: Job, _message: str) -> None:
        with self._lock:
            if job.state == "connecting":
                job.updated_at = self.clock()

    def _mark_attempt_started(self, job: Job) -> None:
        with self._lock:
            if job.api_version == 2 and job.phase == "recovering":
                job.phase = "connecting"
                job.message = "旧连接已结束，正在重新连接。"
            job.attempt_started = True
            job.updated_at = self.clock()

    def _is_connected(self) -> bool:
        try:
            status = self.status_reader(self.config)
        except Exception:
            return False
        selected = status.get("selected") or {}
        return (selected.get("status") or "").lower() == "connected"

    def _prepare_attempt(
        self, job: Job, attempt_deadline: float, retry: bool
    ) -> None:
        with self._lock:
            job.otp = None
            job.otp_consumed = False
            job.attempt_started = False
            job.attempt_deadline = attempt_deadline
            job.state = "connecting"
            job.message = (
                "Retrying connection attempt."
                if retry
                else "Connection attempt started."
            )
            job.error_code = None
            job.updated_at = self.clock()

    def _run_job(self, job: Job) -> None:
        v2 = job.api_version == 2
        otp_reader = self._otp_reader_v2 if v2 else self._otp_reader
        first_cap = 2 * V2_OTP_WINDOW if v2 else FIRST_ATTEMPT_TIMEOUT
        try:
            with connect_lock():
                for attempt in range(MAX_CONNECT_ATTEMPTS):
                    if v2 and attempt == 0:
                        try:
                            current = self.status_reader(self.config)
                        except Exception:
                            self._set_state(job, "failed", "mini 的 VPN 状态暂时不可用。", "status_unavailable")
                            return
                        state = str((current.get("selected") or {}).get("status") or "").lower()
                        if state in {"connecting", "reconnecting", "disconnecting"}:
                            with self._lock:
                                job.phase = "recovering"
                                job.message = "正在等待旧连接断开。" if state == "disconnecting" else "正在清理旧连接。"
                        connected = state == "connected"
                    else:
                        connected = self._is_connected()
                    if connected:
                        self._finish_connected(job, "VPN is already connected.")
                        return
                    remaining = job.deadline - self.clock()
                    if remaining <= 0:
                        raise CliError("command_timeout", "Connection attempt timed out.")
                    attempt_timeout = remaining
                    if attempt == 0:
                        attempt_timeout = min(remaining, self.timeout / 2, first_cap)
                    attempt_deadline = min(
                        job.deadline, self.clock() + attempt_timeout
                    )
                    with self._lock:
                        previous = job.message
                        self._prepare_attempt(job, attempt_deadline, retry=attempt > 0)
                        if v2:
                            if attempt:
                                job.phase, job.message = "retrying", "正在重试 VPN 连接。"
                            elif job.phase == "recovering":
                                job.message = previous
                            else:
                                job.phase, job.message = "connecting", "正在连接 VPN。"
                    try:
                        result = self.connect_runner(
                            self.config,
                            attempt_timeout,
                            False,
                            otp_reader=lambda prompt: otp_reader(job, prompt),
                            progress=lambda message: self._progress(job, message),
                            on_started=lambda: self._mark_attempt_started(job),
                            recover_connecting=True,
                            cleanup_on_error=True,
                            total_deadline=attempt_deadline,
                            lock_held=True,
                        )
                    except CliError as exc:
                        with self._lock:
                            attempt_started = job.attempt_started
                        # Recovery can time out before the new login starts.
                        if exc.code == "restart_timeout" or (v2 and exc.code in {"authentication_expired", "otp_expired"}) or (
                            attempt_started and exc.code in RETRYABLE_CONNECT_ERRORS
                        ):
                            if self._is_connected():
                                self._finish_connected(job, "VPN is already connected.")
                                return
                            if attempt == 0:
                                continue
                        raise
                    if result.get("result") in {"connected", "already_connected"}:
                        job.cleanup_performed = bool(result.get("recovered_from_connecting"))
                        self._finish_connected(job, "VPN connected.")
                        return
                    if self._is_connected():
                        self._finish_connected(job, "VPN is already connected.")
                        return
                    if self.clock() >= job.deadline:
                        raise CliError("command_timeout", "Connection attempt timed out.")
                    raise CliError(
                        "connection_incomplete",
                        "Authentication finished, but the VPN tunnel is not connected.",
                    )
        except CliError as exc:
            with self._lock:
                job.otp = None
            self._set_state(job, "failed", self._v2_error_message(exc) if v2 else "Connection attempt failed.", exc.code)
        except Exception:
            with self._lock:
                job.otp = None
            self._set_state(job, "failed", "mini VPN 服务内部错误。" if v2 else "Connection attempt failed.", "internal_error")


class WebhookHTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address, manager: WebhookManager, token: str):
        self.manager = manager
        self.token = token
        super().__init__(server_address, WebhookRequestHandler)


class WebhookRequestHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    server_version = "endpoint-vpn-webhook"
    sys_version = ""

    def log_message(self, _format: str, *_args) -> None:
        return

    @property
    def manager(self) -> WebhookManager:
        return self.server.manager  # type: ignore[attr-defined]

    def _send(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode(
            "utf-8"
        )
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _error(self, error: WebhookError) -> None:
        self._send(
            error.status,
            {"error": {"code": error.code, "message": error.message}},
        )

    def _authenticate(self) -> bool:
        supplied = self.headers.get("Authorization", "")
        expected = "Bearer " + self.server.token  # type: ignore[attr-defined]
        if not hmac.compare_digest(supplied, expected):
            self._error(WebhookError("unauthorized", "Authentication required.", 401))
            return False
        return True

    def _read_body(self) -> bytes:
        value = self.headers.get("Content-Length")
        if value is None:
            raise WebhookError("invalid_body", "Content-Length is required.", 400)
        try:
            length = int(value)
        except ValueError as exc:
            raise WebhookError("invalid_body", "Content-Length is invalid.", 400) from exc
        if length < 0:
            raise WebhookError("invalid_body", "Content-Length is invalid.", 400)
        if length > MAX_BODY_BYTES:
            self.close_connection = True
            raise WebhookError("body_too_large", "Request body is too large.", 413)
        body = self.rfile.read(length)
        if len(body) != length:
            raise WebhookError("invalid_body", "Request body is incomplete.", 400)
        return body

    def _route(self) -> Tuple[str, str]:
        parsed = urlsplit(self.path)
        if parsed.query:
            raise WebhookError("query_not_allowed", "Query parameters are not allowed.", 400)
        return parsed.path, parsed.fragment

    def do_GET(self) -> None:
        if not self._authenticate():
            return
        try:
            path, _ = self._route()
            if self.headers.get("Content-Length", "0") != "0":
                raise WebhookError("invalid_body", "GET requests must not have a body.", 400)
            if path == "/v1/status":
                self._send(200, {"status": self.manager.status()})
                return
            match = re.fullmatch(r"/v2/jobs/([^/]+)", path)
            if match:
                wait_header = self.headers.get("X-Webhook-Wait-Ms", "1500")
                try:
                    wait_ms = max(0.0, min(1500.0, float(wait_header)))
                except ValueError as exc:
                    raise WebhookError("invalid_wait", "等待时间无效。", 400) from exc
                self._send(200, self.manager.job_v2(match.group(1), wait_ms / 1000.0))
                return
            match = re.fullmatch(r"/v1/jobs/([^/]+)", path)
            if match:
                self._send(200, self.manager.job(match.group(1)))
                return
            raise WebhookError("not_found", "Route was not found.", 404)
        except WebhookError as exc:
            self._error(exc)
        except Exception:
            self._error(WebhookError("internal_error", "Request could not be completed.", 500))

    def do_POST(self) -> None:
        if not self._authenticate():
            return
        try:
            path, _ = self._route()
            if path == "/v1/connect":
                body = _json_object(self._read_body())
                if body:
                    raise WebhookError(
                        "invalid_request", "Connect request must be an empty object.", 400
                    )
                payload, status = self.manager.start_connect()
                self._send(status, payload)
                return
            if path == "/v2/connect":
                body = _json_object(self._read_body())
                if body:
                    raise WebhookError("invalid_request", "连接请求必须是空对象。", 400)
                payload, status = self.manager.start_connect_v2()
                self._send(status, payload)
                return
            match = re.fullmatch(r"/v2/jobs/([^/]+)/otp", path)
            if match:
                body = _json_object(self._read_body())
                if set(body) != {"otp", "ticket"} or not isinstance(body.get("otp"), str) or not isinstance(body.get("ticket"), str):
                    raise WebhookError("invalid_otp", "验证码或凭据无效。", 400)
                if not OTP_PATTERN.fullmatch(body["otp"]):
                    raise WebhookError("invalid_otp", "验证码必须是六位数字。", 400)
                try:
                    result = self.manager.submit_otp_v2(match.group(1), body["otp"], body["ticket"])
                except WebhookError as exc:
                    if exc.code not in {"otp_expired", "invalid_ticket", "otp_not_expected"}:
                        raise
                    result = self.manager.job_v2(match.group(1), 0)
                self._send(202, result)
                return
            match = re.fullmatch(r"/v1/jobs/([^/]+)/otp", path)
            if match:
                body = _json_object(self._read_body())
                if set(body) != {"otp"} or not isinstance(body["otp"], str):
                    raise WebhookError(
                        "invalid_otp", "OTP must be a six-digit string.", 400
                    )
                otp = body["otp"]
                if not OTP_PATTERN.fullmatch(otp):
                    raise WebhookError(
                        "invalid_otp", "OTP must be a six-digit string.", 400
                    )
                self._send(202, self.manager.submit_otp(match.group(1), otp))
                return
            raise WebhookError("not_found", "Route was not found.", 404)
        except WebhookError as exc:
            self._error(exc)
        except Exception:
            self._error(WebhookError("internal_error", "Request could not be completed.", 500))


def serve(
    *,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    token_path: Path = DEFAULT_TOKEN_PATH,
) -> None:
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("Webhook service must bind to loopback.")
    config = load_config()
    token = read_token(token_path)
    manager = WebhookManager(config)
    server = WebhookHTTPServer((host, port), manager, token)
    try:
        server.serve_forever()
    finally:
        server.server_close()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="endpoint-vpn-webhook")
    parser.add_argument("--serve", action="store_true")
    parser.add_argument("--generate-token", action="store_true")
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--token-path", type=Path, default=DEFAULT_TOKEN_PATH)
    args = parser.parse_args(argv)
    if args.generate_token:
        ensure_token(args.token_path)
        return 0
    if not args.serve:
        parser.error("one of --serve or --generate-token is required")
    serve(host=args.host, port=args.port, token_path=args.token_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
