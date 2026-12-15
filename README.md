# mini-vpn-kit

用 iPhone 一键连接自己 Mac mini 上的 Check Point VPN。需要验证码时，快捷指令打开 Microsoft Authenticator，本人完成 Face ID。连接成功后还会检查指定的内网服务能否访问。可选的 SOCKS5 让获准设备经 Mac 访问指定内网服务。

仓库只提供源码、配置示例和说明。每位同事在自己的 Mac 上部署，使用自己的 VPN 账号和 Tailscale 私网。

## 复制给 Agent

> 请在我的常开 Mac 上按 https://github.com/guanglinhuang99/mini-vpn-kit 的 README.md 和 AGENTS.md 部署。先告诉我还缺哪些先决条件。配置 Webhook、Tailscale Serve 和 iPhone 快捷指令模板。只有我明确需要时才配置 SOCKS5，并且只放行我指定的来源设备、内网地址和端口。密码、令牌、验证码和 Face ID 由我在本机处理，不要让我发到聊天里。保留现有服务和路由，不开放公网。最后告诉我手机上还需完成哪些操作。

私有仓库需要先给同事的 GitHub 账号开通读取权限。同事可以让 Agent 使用本机已登录的 GitHub 账号克隆。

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
2. [iPhone 快捷指令](docs/shortcut.md) — 根据本人的主机名和账号标签生成模板，签名导入后本人填入令牌。
3. [可选 SOCKS5](docs/relay.md) — 按域名、固定 IP 和端口限制可达目标。只需要远程连接 VPN 时可以跳过。

每次点击都先检查状态。已连接时直接检查内网，处于 Connecting 或 Reconnecting 时立即断开再重新连接（也会中断正在进行的手动登录，请勿同时操作），正在断开时等待结束，未连接时发起登录。手机通过 `/v2/connect` 创建任务，轮询 `/v2/jobs/{id}`，只在需要时把一次性票据和验证码发到 `/v2/jobs/{id}/otp`。内网检查验证的是私有 IPv4 的 TCP 连通性，应用本身可能仍要求登录。

如果手机提示“请求超时”，先在手机浏览器打开同一私网地址下的 `/v1/status`。出现 `unauthorized` 表示能到达服务。若仍超时，先检查 Mac 唤醒状态、手机私网、DNS、证书、访问权限和分流。请求尚未到达 Mac 时，服务端的重连逻辑无法生效。
