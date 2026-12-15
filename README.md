# mini-vpn-kit

用 iPhone 一键连接自己 Mac mini 上的 Check Point VPN。需要验证码时，快捷指令打开 Microsoft Authenticator，本人完成 Face ID。连接成功后还会检查指定的内网服务能否访问。可选的 SOCKS5 让获准设备经 Mac 访问指定内网服务。

仓库只提供源码、配置示例和说明。每位用户在自己的 Mac 上部署，使用自己的 VPN 账号和 Tailscale 私网。

## 一键连接 VPN 的实现原理

**iPhone 发起任务并处理二次验证，Mac mini 负责连接 VPN。** 用户点一次快捷指令后，手机通过 Tailscale Serve 的私网 HTTPS 入口（端口 `9443`）访问 [Webhook](src/endpoint_vpn/webhook.py)。Serve 把请求转发到 Mac 本机的 `127.0.0.1:43819`。Webhook 校验 Bearer 令牌，再由 [VPN 控制程序](src/endpoint_vpn/cli.py) 调用 Check Point 客户端。

```mermaid
flowchart TD
    A["用户点击 mini VPN Webhook"] --> B["通过 Tailscale 创建连接任务"]
    B --> C{"Mac 上的 VPN 当前状态"}
    C -->|Connected| V["检查指定的内网服务"]
    C -->|Connecting / Reconnecting| D["断开当前尝试"]
    C -->|Disconnecting| E["等待断开并重新检查状态"]
    D --> E
    E -->|已连接| V
    E -->|已断开| F["Mac 使用本地账号和密码登录"]
    C -->|Idle / Disconnected| F
    F --> G{"需要动态验证码吗"}
    G -->|需要| H["iPhone 打开 Authenticator，用户完成 Face ID"]
    H --> I["手机识别目标账号的六位验证码，连同一次性票据提交"]
    I --> J["Mac 确认 VPN 已连接"]
    G -->|无需验证码| J
    J --> V
    V -->|可达| K["iPhone 通知连接成功"]
    V -->|不可达| L["提示 VPN 已连接，但内网验证失败"]
```

1. **创建任务。** 快捷指令调用 `POST /v2/connect`，取得任务 ID。已有同一版本的连接任务进行时，重复点击会复用该任务。
2. **跟踪进度。** 手机轮询 `GET /v2/jobs/{id}`。仅当任务进入 `waiting_otp` 时，手机才打开 Authenticator，在本机识别验证码，并通过 `POST /v2/jobs/{id}/otp` 提交验证码和一次性票据。截图留在手机端，VPN 密码留在 Mac 端。
3. **确认结果。** Mac 确认 VPN 状态为 `Connected` 后，再检查指定内网域名解析出的私有 IPv4 地址及 TCP 端口。只有探测通过，快捷指令才报告成功。认证失败、状态异常或内网不可达时，手机显示对应提示。内网服务可达不代表用户已登录业务应用。

**使用提醒**　对于 Webhook 任务之外的 `Connecting` 或 `Reconnecting` 会话，快捷指令会先断开再重连，可能中断手动登录。请避免同时操作。可选的 [SOCKS5 代理](docs/relay.md) 负责转发获准的内网访问请求，一键登录 VPN 本身不依赖它。

## 复制给 Agent

> 请在我的常开 Mac 上按 https://github.com/guanglinhuang99/mini-vpn-kit 的 README.md 和 AGENTS.md 部署。先告诉我还缺哪些先决条件。配置 Webhook、Tailscale Serve 和 iPhone 快捷指令模板。只有我明确需要时才配置 SOCKS5，并且只放行我指定的来源设备、内网地址和端口。密码、令牌、验证码和 Face ID 由我在本机处理，不要让我发到聊天里。保留现有服务和路由，不开放公网。最后告诉我手机上还需完成哪些操作。

仓库所有者需先为用户的 GitHub 账号开通读取权限。用户随后可以让 Agent 用本机已登录的 GitHub 账号克隆仓库。

## 准备清单

| 设备 | 先决条件 |
| --- | --- |
| 常开 Mac | macOS、Python 3.10+、公司提供的 Check Point Endpoint Security VPN，已配置站点并能手动登录。客户端须支持命令行密码加六位 OTP 挑战 |
| 私网 | Mac 与 iPhone 在同一获准的 Tailscale 网络。Mac 可运行 tailscale CLI，已启用 MagicDNS 和 HTTPS 证书，管理员只允许获准设备访问 TCP 9443 |
| iPhone | 快捷指令、Microsoft Authenticator、可用的 Tailscale 通路。目标账号显示名称唯一，允许屏幕识别 |
| 可选代理 | Mac 安装 sing-box。客户端支持带认证的 SOCKS5，管理员按需放行 TCP 1088 |

向 IT 确认 VPN 站点名称、实际网关 IPv4、可用作探测的内网域名和端口，以及是否允许远程控制、保存凭据和自动识别验证码。密码以明文保存在本人专属文件，且在认证子进程运行期间（包括等待验证码和重试）可能出现在进程参数中。不能接受这些限制时请勿部署。

## 组件与使用顺序

1. [Mac 端部署说明](AGENTS.md) — Python Webhook 只监听本机，Tailscale Serve 提供私网 HTTPS 地址。
2. [iPhone 快捷指令](docs/shortcut.md) — 可以在本机生成模板，也可以从 [GitHub Release](https://github.com/guanglinhuang99/mini-vpn-kit/releases/tag/iphone-v1) 下载完整动作源码。请由用户在自己的 Mac 上签名，导入 iPhone 后再填写令牌。
3. [可选 SOCKS5](docs/relay.md) — 按域名、固定 IP 和端口限制可达目标。只需要远程连接 VPN 时可以跳过。

## 手机提示请求超时怎么办

如果手机提示“请求超时”，先在手机浏览器打开同一私网地址下的 `/v1/status`。出现 `unauthorized` 表示能到达服务。若仍超时，先检查 Mac 唤醒状态、手机私网、DNS、证书、访问权限和分流。请求尚未到达 Mac 时，服务端的重连逻辑无法生效。
