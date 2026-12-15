# 可选 SOCKS5 通道

让获准设备通过自己的 Mac 访问指定的内网 TCP 服务。此功能独立于 VPN 登录，先确认公司允许转发。只需要一键登录时跳过。

## Mac 端

使用 sing-box 1.14.x。参考 [SOCKS 入站](https://sing-box.sagernet.org/configuration/inbound/socks/) 和 [路由规则](https://sing-box.sagernet.org/configuration/route/rule/)。将 [示例](../relay.example.json) 复制到用户私有目录，保留拒绝所有其他流量的最后一条规则。

```bash
umask 077
mkdir -p ~/.config/mini-vpn-kit
cp -n relay.example.json ~/.config/mini-vpn-kit/sing-box.json
```

由 Agent 按下表替换示例中的非敏感值，再由本人在本机填入独立的随机强密码。文件权限 0600。不要直接运行示例，不用 VPN 密码或 Webhook 令牌，不将个人配置提交到 Git。

| 示例 | 替换为 |
| --- | --- |
| 100.64.0.1 | Mac 自己的 Tailscale IPv4，不允许 0.0.0.0 |
| 100.64.0.10/32 | 两条规则都使用同一台获准客户端的 Tailscale IPv4，加 /32 |
| portal.example.invalid | 获准的完整内网域名 |
| 192.168.42.10 | 该域名的固定私有 IPv4，同时替换 override_address 和 /32 规则 |
| 443 | 该目标允许的 TCP 端口，两条规则保持相同 |
| __REPLACE_LOCALLY__ | 本人用密码管理器生成并保存的独立密码 |

按每个额外目标复制一对规则，放在最终 reject 之前。域名通过服务端映射到固定 IP，第二条允许直接使用该 IP。共享同一 IP 和端口的虚拟主机无法靠此规则区分。代理不检测 VPN 状态，请确认断网时目标地址不会指向家庭网络内其他设备。管理员应将私网 TCP 1088 限定为获准客户端。

本人填完后，使用以下命令检查配置和前台运行。如需常驻，参照 [Webhook 的 LaunchAgent 说明](../AGENTS.md)，采用独立标签，参数依次为 sing-box 绝对路径、run、-c、个人配置文件绝对路径。

```bash
sing-box check -c ~/.config/mini-vpn-kit/sing-box.json
sing-box run -c ~/.config/mini-vpn-kit/sing-box.json
```

## iPhone 或其他客户端

新建 SOCKS5 节点，服务器填 Mac 的 Tailscale IPv4，端口 1088，用户名 vpn-client，密码由本人填写。支持 SOCKS5h 时优先使用远端域名解析。SOCKS5 认证本身不提供传输加密，只走 Tailscale 私网。

使用 Shadowrocket 时，让私网控制地址和代理服务器地址走现有的 Tailscale 通路，只将获准内网域名和精确 IP 分流到这个 SOCKS5 节点。不要把所有流量发往本代理。若使用独立的 Tailscale App，则由支持 SOCKS5 的应用显式指定代理。
