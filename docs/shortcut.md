# iPhone 快捷指令

`shortcut.py` 生成一个不带真实凭据的 Apple Shortcuts 文件。快捷指令通过
Tailscale 的 HTTPS Serve 地址调用 mini 上的 `/v2/connect` 和 `/v2/jobs`，并在服务端
需要 OTP 时打开 Authenticator，通过屏幕识别唯一的账号标签和六位验证码。服务端负责
处理已经处于 `Connecting` 的 VPN 会话，因此手机端不需要直接操作 VPN 状态。

## 先决条件

请先准备以下内容。

1. mini 已登录与 iPhone 相同的 Tailscale tailnet。
2. mini 上的 Webhook 只监听 loopback，并通过 Tailscale Serve 暴露 HTTPS。推荐只在
   tailnet 内可访问，不要使用 Funnel 或公网反向代理。
3. Webhook 已在 mini 上创建 Bearer token，并能通过 `/v2/connect` 接受请求。
4. iPhone 安装快捷指令和 Microsoft Authenticator，并接入同一 tailnet。
5. Authenticator 中的目标条目有一个唯一的显示名称。该名称需要在屏幕识别结果中独占一行，建议使用简单的拉丁字母、数字和空格。

## 生成

从项目根目录执行以下命令。

```bash
python3 shortcut.py \
  --url https://mini.example.ts.net:9443 \
  --label "Example OTP" \
  --output ./mini-vpn-webhook.shortcut
```

`--url` 必须是 HTTPS origin，不能带用户名、密码、查询参数或路径。`--account-hint`
用于指定账号标签和验证码之间的账号行。若有这行文字，需按屏幕显示准确填写。示例如下。

```bash
python3 shortcut.py \
  --url https://mini.example.ts.net:9443 \
  --label "Example OTP" \
  --account-hint "Work account"
```

脚本只写入指定的 `.shortcut` 文件。它不会读取环境变量、钥匙串、Webhook token 或
任何已有的快捷指令备份。

## 签名和导入边界

[Apple 签名过程](https://support.apple.com/guide/shortcuts-mac/run-shortcuts-from-the-command-line-apd455c82f02/mac)会把模板发送给 Apple 验证。请先确认允许提交其中的私网主机名、账号标签和提示文字。签名只针对仍然包含 `__SET_WEBHOOK_TOKEN__` 的空占位符模板。macOS 的 Shortcuts 命令
可按组织的签名流程执行以下命令。

```bash
shortcuts sign --mode anyone \
  --input ./mini-vpn-webhook.shortcut \
  --output ./mini-vpn-webhook-signed.shortcut
```

把这个空模板导入个人设备后，再在 iPhone 的 Shortcuts 编辑器里将第一项 **Text**
动作中的占位符替换为本人 mini 的 token。替换后的快捷指令只留在个人设备和受控的
tailnet 中，禁止提交、签名后再分发或发给同事。每位同事都应使用自己的 mini、token
和 Authenticator 标签生成并导入一份模板。若组织的签名工具或 MDM 有不同的参数，以
组织流程为准，并在签名前检查文件中仍只有占位符。

## 导入并设置 token

把签名后的 mini-vpn-webhook-signed.shortcut 文件通过 AirDrop、iCloud Drive 或本地文件共享到 iPhone，点按文件后选择在
Shortcuts 中打开。导入后在快捷指令编辑器中找到最上面的 **Text** 动作，把
`__SET_WEBHOOK_TOKEN__` 替换成 mini 上生成的 Bearer token。这个 token 只应保存在
个人设备和受控的 tailnet 中，不要把修改后的 `.shortcut` 文件提交到 GitHub 或发给
同事。

本人在可信 Mac 终端运行 `tr -d '\r\n' < ~/.config/mini-vpn-kit/token | pbcopy`，使用本人设备的通用剪贴板粘贴到首个文本动作，仅填令牌本身，不加 Bearer 前缀。随后运行 `pbcopy < /dev/null`，注意清理剪贴板历史。运行前确认手机的 Tailscale 已连接。运行流程如下。

1. 创建一个连接任务并显示进度。
2. 如果服务端进入 `waiting_otp`，打开 Authenticator。Face ID、设备解锁和任何需要
   用户确认的操作由用户完成。
3. 识别且只接受一个与 `--label` 匹配的六位验证码。
4. 等待服务端报告 `connected` 或显示安全的错误消息。
