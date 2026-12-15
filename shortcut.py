#!/usr/bin/env python3
"""Build a shareable iPhone Shortcut for the mini VPN Webhook.

The generated file contains a conspicuous token placeholder.  A real webhook
token is deliberately never read by this program and must be entered in the
first Text action after the shortcut is imported on the phone.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import plistlib
import re
import urllib.parse
import uuid


DEFAULT_TOKEN_PLACEHOLDER = "__SET_WEBHOOK_TOKEN__"
DEFAULT_LABEL = "VPN OTP"
DEFAULT_OUTPUT = "mini-vpn-webhook.shortcut"
MAX_LABEL_LENGTH = 120


def uid() -> str:
    return str(uuid.uuid4()).upper()


def ref(output_uuid: str, name: str = "Result") -> dict:
    return {"OutputUUID": output_uuid, "Type": "ActionOutput", "OutputName": name}


def attachment(output_uuid: str, name: str = "Result") -> dict:
    return {"Value": ref(output_uuid, name), "WFSerializationType": "WFTextTokenAttachment"}


def text_value(*parts: object) -> dict:
    """Return a Shortcuts text token, correctly accounting for UTF-16 ranges."""
    text = ""
    references: dict[str, dict] = {}
    for part in parts:
        if isinstance(part, dict):
            start = len(text.encode("utf-16-le")) // 2
            references[f"{{{start}, 1}}"] = part
            text += "\ufffc"
        else:
            text += str(part)
    value: dict = {"string": text}
    if references:
        value["attachmentsByRange"] = references
    return {"Value": value, "WFSerializationType": "WFTextTokenString"}


def dictionary(values: dict[str, object]) -> dict:
    items = []
    for key, value in values.items():
        items.append(
            {
                "WFKey": text_value(key),
                "WFItemType": 0,
                "WFValue": value if isinstance(value, dict) else text_value(value),
            }
        )
    return {
        "Value": {"WFDictionaryFieldValueItems": items},
        "WFSerializationType": "WFDictionaryFieldValue",
    }


def _walk(value):
    if isinstance(value, dict):
        yield value
        for item in value.values():
            yield from _walk(item)
    elif isinstance(value, list):
        for item in value:
            yield from _walk(item)


def validate(workflow: dict) -> None:
    """Validate UUIDs, action references, and balanced If/Repeat blocks."""
    actions = workflow.get("WFWorkflowActions")
    if not isinstance(actions, list) or not actions:
        raise ValueError("workflow has no actions")

    ids = [a.get("WFWorkflowActionParameters", {}).get("UUID") for a in actions]
    ids = [item for item in ids if item]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate action UUID")

    seen: set[str] = set()
    groups: list[str] = []
    for action in actions:
        params = action.get("WFWorkflowActionParameters", {})
        for value in _walk(params):
            if value.get("Type") == "ActionOutput" and value.get("OutputUUID") not in seen:
                raise ValueError("forward or missing action reference")
        mode = params.get("WFControlFlowMode")
        if mode == 0:
            groups.append(params.get("GroupingIdentifier", ""))
        elif mode in (1, 2):
            if not groups or groups[-1] != params.get("GroupingIdentifier"):
                raise ValueError("unbalanced control-flow group")
            if mode == 2:
                groups.pop()
        if params.get("UUID"):
            seen.add(params["UUID"])
    if groups:
        raise ValueError("unclosed control-flow group")


def _validate_label(value: str, option: str) -> str:
    value = value.strip()
    if not value or len(value) > MAX_LABEL_LENGTH or "\n" in value or "\r" in value:
        raise argparse.ArgumentTypeError(
            f"{option} must be a non-empty single line of at most {MAX_LABEL_LENGTH} characters"
        )
    return value


def _validate_placeholder(value: str) -> str:
    if not re.fullmatch(r"__[A-Z0-9_]{3,60}__", value):
        raise argparse.ArgumentTypeError(
            "--token-placeholder must look like __SET_WEBHOOK_TOKEN__"
        )
    return value


def validate_base_url(value: str) -> str:
    """Accept only an HTTPS origin that can be a Tailscale Serve endpoint."""
    raw = value.strip()
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise argparse.ArgumentTypeError("--url must be an HTTPS URL")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise argparse.ArgumentTypeError("--url cannot contain credentials, query, or fragment")
    if parsed.path not in ("", "/"):
        raise argparse.ArgumentTypeError("--url must be an origin, without a path")
    try:
        port = parsed.port
    except ValueError as exc:
        raise argparse.ArgumentTypeError("--url has an invalid port") from exc
    if port is not None and not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("--url port is out of range")
    host = parsed.hostname
    if not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){2}ts\.net", host, re.ASCII):
        raise argparse.ArgumentTypeError("--url must be a Tailscale machine name under ts.net")
    return "https://" + host + (f":{port}" if port else "")


def _heading(label: str) -> str:
    return r"(?im)^[ \t]*" + re.escape(label) + r"[ \t]*\r?$"


def _label_pattern(label: str, hint: str | None) -> str:
    # Never search across the next account heading if a tile has no code.
    digits = r"(?<![0-9])[0-9]{3}[^\S\r\n]*[0-9]{3}(?![0-9])"
    countdown = r"(?:[0-9]{1,2}\s+)?"
    middle = r"\s*" + countdown
    if hint:
        middle += re.escape(hint) + r"\s*" + countdown
    # Require a whole code line and reject a second numeric candidate beneath it.
    return _heading(label) + middle + digits + r"[ \t]*\r?$(?!\s+" + countdown + digits + r")"


def build(
    *,
    base_url: str,
    label: str = DEFAULT_LABEL,
    account_hint: str | None = None,
    token_placeholder: str = DEFAULT_TOKEN_PLACEHOLDER,
    name: str | None = None,
) -> dict:
    """Build the workflow dictionary without reading any local credentials."""
    base_url = validate_base_url(base_url)
    label = _validate_label(label, "--label")
    if account_hint is not None:
        account_hint = _validate_label(account_hint, "--account-hint")
    token_placeholder = _validate_placeholder(token_placeholder)

    actions: list[dict] = []

    def act(kind: str, **params) -> str:
        params.setdefault("UUID", uid())
        actions.append(
            {
                "WFWorkflowActionIdentifier": "is.workflow.actions." + kind,
                "WFWorkflowActionParameters": params,
            }
        )
        return params["UUID"]

    def start(value: str, pattern: object | None = None) -> str:
        grouping = uid()
        params: dict = {
            "GroupingIdentifier": grouping,
            "WFControlFlowMode": 0,
            "WFInput": {"Type": "Variable", "Variable": attachment(value)},
            "WFCondition": 100,
        }
        if pattern is not None:
            params["WFCondition"] = 4
            key = "WFNumberValue" if isinstance(pattern, int) else "WFConditionalActionString"
            params[key] = pattern
        act("conditional", **params)
        return grouping

    def branch(grouping: str, mode: int = 2) -> str:
        return act("conditional", GroupingIdentifier=grouping, WFControlFlowMode=mode)

    def notify(message: object) -> str:
        return act(
            "notification",
            WFNotificationActionTitle="Mini VPN",
            WFNotificationActionBody=message,
            WFNotificationActionSound=False,
        )

    def fail(message: object) -> None:
        act(
            "alert",
            WFAlertActionTitle="Mini VPN",
            WFAlertActionMessage=message,
            WFAlertActionCancelButtonShown=False,
        )
        act("exit")

    def key(source: str, key_name: str) -> str:
        result = act(
            "getvalueforkey",
            WFInput=attachment(source),
            WFGetDictionaryValueType="Value",
            WFDictionaryKey=key_name,
        )
        return act("gettext", WFTextActionText=text_value(ref(result)))

    def match(source: str, pattern: str) -> str:
        return act("text.match", text=text_value(ref(source)), WFMatchTextPattern=pattern)

    def count(source: str) -> str:
        return act("count", Input=attachment(source))

    def extract_otp(source: str) -> str:
        label_count = start(count(match(source, _heading(label))), 1)
        matches = match(source, _label_pattern(label, account_hint))
        one = start(count(matches), 1)
        item = act("getitemfromlist", WFInput=attachment(matches))
        digits = match(item, r"[0-9]{3}[^\S\r\n]*[0-9]{3}\s*$")
        cleaned = act(
            "text.replace",
            WFInput=text_value(ref(digits)),
            WFReplaceTextRegularExpression=True,
            WFReplaceTextFind=r"\s+",
        )
        act("text.match", text=text_value(ref(cleaned)), WFMatchTextPattern=r"^[0-9]{6}$")
        branch(one, 1)
        act("nothing")
        branch(one)
        branch(label_count, 1)
        act("nothing")
        return branch(label_count)

    def progress(phase: str, message: str) -> None:
        previous = {"Type": "Variable", "VariableName": "LastMiniVPNPhase"}
        same = start(phase, text_value(previous))
        act("nothing")
        branch(same, 1)
        notify(text_value(ref(message)))
        act("setvariable", WFVariableName="LastMiniVPNPhase", WFInput=attachment(phase))
        branch(same)

    raw_token = act("gettext", WFTextActionText=text_value(token_placeholder))
    token = act("text.replace", WFInput=text_value(ref(raw_token)),
                WFReplaceTextRegularExpression=True, WFReplaceTextFind=r"\s+")
    act(
        "comment",
        WFCommentActionText=(
            "仅控制自己的 VPN。导入后请替换首个文本动作中的令牌占位符。"
            "账号标签为 " + label + "。填入令牌后请勿分享。"
        ),
    )
    checking = act("gettext", WFTextActionText="checking")
    act("setvariable", WFVariableName="LastMiniVPNPhase", WFInput=attachment(checking))
    notify("正在检查 mini。若请求超时，请先检查手机私网连接和 Mac 在线状态。")

    def http(method: str, url: object, body: dict | None = None) -> str:
        params = {
            "WFURL": url,
            "WFHTTPMethod": method,
            "ShowHeaders": True,
            "WFHTTPHeaders": dictionary(
                {"Authorization": text_value("Bearer ", ref(token, "Webhook token"))}
            ),
        }
        if method == "POST":
            params.update(
                {
                    "WFHTTPBodyType": "JSON",
                    "WFJSONValues": dictionary(body or {}),
                }
            )
        return act("downloadurl", **params)

    created = http("POST", base_url + "/v2/connect")
    job = key(created, "job_id")
    started = start(job)

    initial = key(created, "phase")
    recovering = start(initial, "recovering")
    progress(initial, key(created, "message"))
    branch(recovering)

    loop = uid()
    act("repeat.count", WFRepeatCount=140, GroupingIdentifier=loop, WFControlFlowMode=0)
    status = http("GET", text_value(base_url + "/v2/jobs/", ref(job)))
    state = key(status, "state")
    message = key(status, "message")

    connected = start(state, "connected")
    act("returntohomescreen")
    notify(text_value(ref(message)))
    act("exit")
    branch(connected)

    failed = start(state, "failed")
    fail(text_value(ref(message)))
    branch(failed)

    phase = key(status, "phase")
    reportable = start(phase)
    progress(phase, message)
    branch(reportable, 1)
    fail("未收到任务进度，请检查服务和令牌。")
    branch(reportable)

    waiting = start(state, "waiting_otp")
    ticket = key(status, "ticket")
    valid_ticket = start(ticket)
    act("openurl", WFInput="msauth://")
    act("delay", WFDelayTime=2)
    def read_code():
        screenshot = act("takescreenshot")
        ocr = act("extracttextfromimage", WFImage=attachment(screenshot, "截屏"))
        return extract_otp(ocr)

    first = read_code()
    quick = start(first)
    act("gettext", WFTextActionText=text_value(ref(first)))
    branch(quick, 1)
    act("delay", WFDelayTime=2)
    read_code()
    code = branch(quick)
    cleaned = match(code, r"^[0-9]{6}$")
    found = start(cleaned)
    http(
        "POST",
        text_value(base_url + "/v2/jobs/", ref(job), "/otp"),
        {"otp": text_value(ref(cleaned)), "ticket": text_value(ref(ticket))},
    )
    branch(found, 1)
    fail("未识别到唯一的验证码，请解锁 Authenticator 并保持目标账号可见。")
    branch(found)
    branch(valid_ticket, 1)
    fail("验证码请求失效，请重新运行。")
    branch(valid_ticket)
    branch(waiting)
    act("nothing")
    act("repeat.count", GroupingIdentifier=loop, WFControlFlowMode=2)

    fail("等待 mini 超时，请检查手机的 Tailscale 连接。")
    branch(started, 1)
    fail("未收到连接任务，请检查服务和令牌。")
    branch(started)

    workflow = {
        "WFWorkflowActions": actions,
        "WFWorkflowActionCount": len(actions),
        "WFWorkflowClientVersion": "5037.111",
        "WFWorkflowHasOutputFallback": False,
        "WFWorkflowHasShortcutInputVariables": False,
        "WFWorkflowIcon": {"WFWorkflowIconGlyphNumber": 59517, "WFWorkflowIconStartColor": 4282601983},
        "WFWorkflowImportQuestions": [],
        "WFWorkflowInputContentItemClasses": ["WFStringContentItem", "WFURLContentItem"],
        "WFWorkflowMinimumClientVersion": 900,
        "WFWorkflowMinimumClientVersionString": "900",
        "WFWorkflowName": name or "Mini VPN Webhook",
        "WFWorkflowOutputContentItemClasses": [],
        "WFWorkflowTypes": ["WFWorkflowTypeShowInSearch"],
    }
    validate(workflow)
    return workflow


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", required=True, type=validate_base_url, help="Tailscale HTTPS origin")
    parser.add_argument("--label", default=DEFAULT_LABEL, help="Unique OTP account label")
    parser.add_argument("--account-hint", help="Optional text that must occur before the OTP")
    parser.add_argument(
        "--token-placeholder",
        default=DEFAULT_TOKEN_PLACEHOLDER,
        type=_validate_placeholder,
        help="Placeholder kept in the first Text action",
    )
    parser.add_argument("--name", help="Shortcut display name")
    parser.add_argument("--output", default=DEFAULT_OUTPUT, help="Output .shortcut path")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    workflow = build(
        base_url=args.url,
        label=args.label,
        account_hint=args.account_hint,
        token_placeholder=args.token_placeholder,
        name=args.name,
    )
    output = Path(args.output)
    if output.suffix.lower() != ".shortcut":
        output = output.with_suffix(".shortcut")
    output.parent.mkdir(parents=True, exist_ok=True)
    os.umask(0o077)
    with output.open("xb") as out:
        plistlib.dump(workflow, out, fmt=plistlib.FMT_BINARY, sort_keys=False)
    print(f"wrote {output} ({len(workflow['WFWorkflowActions'])} actions)")
    print("Replace the token placeholder in the first Text action before using it.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
