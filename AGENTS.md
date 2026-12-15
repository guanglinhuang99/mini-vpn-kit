# 给 Agent 的 Mac 端部署说明

按用户授权在指定 Mac 上操作。当前仓库只有代码与配置示例，由你根据实际环境完成部署。仓库审查只做静态阅读，不在发布阶段执行测试、模拟或设备操作。

## 1. 核对环境

读 [README](README.md) 的准备清单。确认这台 Mac 和手机属于同一获准私网，已获得 IT 许可。确认用户接受密码文件和进程参数暴露风险。不要接管、停止或替换已有 VPN 自动化、Serve 规则和代理。端口冲突时先说明冲突。不要自动断开已有连接、改变系统路由或开启 Funnel。

在普通登录用户的终端使用 Python 3.10+。服务端只依赖标准库。建议克隆到 `~/Developer/mini-vpn-kit` 并保持目录稳定，已有工作副本可直接用。

```bash
mkdir -p ~/Developer
git clone https://github.com/guanglinhuang99/mini-vpn-kit.git ~/Developer/mini-vpn-kit
cd ~/Developer/mini-vpn-kit
python3 --version
command -v tailscale
command -v shortcuts
tailscale serve status
```

## 2. 准备本机配置

仓库根目录执行以下命令。不要覆盖已有文件。个人配置目录应由本人所有，权限 0700。若目录已存在但权限不符，先让本人核对。

```bash
umask 077
mkdir -p ~/.config/mini-vpn-kit
cp -n vpn.env.example ~/.config/mini-vpn-kit/vpn.env
```

让本人用本机编辑器打开 `~/.config/mini-vpn-kit/vpn.env`，参考 [配置示例](vpn.env.example) 填写。文件权限须为 0600，不要 source。不要读取配置内容或索取密码、动态码、令牌、截图、进程参数、原始日志。

| 字段后缀 | 含义 |
| --- | --- |
| SITE | Check Point 客户端内已配置的准确站点名 |
| GATEWAYS | 实际 VPN 网关 IPv4，多个用英文逗号隔开，检查是否被其他隧道接管 |
| USERNAME、PASSWORD | 本人的 VPN 登录账号和密码 |
| PROBE_HOST、PROBE_PORT | 登录成功后应解析到 RFC1918 私网 IPv4 的内网主机，及实际 TCP 服务端口 |
| TRAC | 可选。只有 IT 提供的客户端安装位置不同才填写其可执行文件绝对路径 |

## 3. 运行 Webhook

以下命令均从仓库根目录执行。`doctor` 应返回 ready，`status` 应能识别指定站点。这里只读状态，不要求 VPN 已连接。路由异常时联系管理员，不修改系统设置。令牌由服务端在本机生成，已有令牌会复用。

```bash
export PYTHONPATH="$PWD/src"
python3 -m endpoint_vpn.cli doctor
python3 -m endpoint_vpn.cli status
python3 -m endpoint_vpn.webhook --generate-token
python3 -m endpoint_vpn.webhook --serve
```

最后一条在前台运行。要长期使用，由 Agent 将同一个进程配置为用户级 LaunchAgent。只运行一个实例。可用 `~/Library/LaunchAgents/local.mini-vpn-kit.webhook.plist`，先确认标签未被占用。按下表用实际绝对路径生成 plist，launchd 不展开 ~ 或 shell 变量。

| 键 | 值 |
| --- | --- |
| Label | local.mini-vpn-kit.webhook |
| WorkingDirectory | 仓库内 src 目录的绝对路径 |
| ProgramArguments | 数组，依次为 Python 绝对路径、`-E`、`-s`、`-m`、`endpoint_vpn.webhook`、`--serve` |
| RunAtLoad、KeepAlive | 均为布尔值 true |
| ThrottleInterval | 整数 15 |

用 `launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/local.mini-vpn-kit.webhook.plist` 加载。用户需保持登录并让 Mac 保持唤醒。修改配置后须重启本项目进程才会生效，避免用旧密码重试。

## 4. 接入手机

确认本机 43819 是本项目的 Webhook，私网 TCP 9443 未被其他转发或 Funnel 占用，访问策略已限制为获准设备。在另一个终端按 [Tailscale Serve 文档](https://tailscale.com/docs/reference/tailscale-cli/serve) 设置转发。私网 HTTPS 证书的主机名可能出现在公开证书透明度日志中。

```bash
tailscale serve --bg --https=9443 http://127.0.0.1:43819
```

将 Serve 输出的实际 HTTPS 地址交给 [快捷指令生成器](docs/shortcut.md)。只签名和传输令牌为空占位符的模板。本人导入后在可信设备上粘贴令牌，清空剪贴板并留意 iCloud 同步。不要分享填入令牌的快捷指令。

如用户需要并获准，再按 [代理说明](docs/relay.md) 配置 sing-box。交付时说明已完成内容、手机上的人工步骤和未验证项。未经用户要求不主动发起登录或断开重连。
