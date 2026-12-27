# Poly · v0.1.0

个人服务器的协议配置面板。每个节点独立保存凭据，按需启动 Xray 和 sing-box。单管理员，无订阅、用户中心和插件系统。

## 一键安装

适用 Debian / Ubuntu、systemd、AMD64 或 ARM64。在服务器的 root Bash 执行以下命令。

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/CIXMEDTECH/Poly/main/install.sh)
```

指定版本时在末尾加 `v0.1.0`。命令行主菜单为 `poly`。面板和内核按发布清单下载并核对 SHA-256，下载失败不会替换当前版本。首次安装会创建独立的 poly 系统账户，打印管理员 admin 的随机密码。

默认只监听服务器的 `127.0.0.1:20530`。在自己的电脑上执行以下命令，将服务器地址换成实际地址，保持终端开启。

```bash
ssh -N -L 20530:127.0.0.1:20530 root@服务器地址
```

在电脑浏览器打开 [本机面板](http://127.0.0.1:20530)。
## 自动配置面板 HTTPS

将域名解析到服务器。请确保所有 A 和 AAAA 记录都指向本机，公网可访问 TCP 80 和面板端口，且没有其他服务占用 80。Poly 不修改防火墙。在服务器输入 `poly`，选择 4 并填写域名，或执行以下命令。

```bash
poly https panel.example.com
```

此操作会按需安装 Certbot，同意 [Let's Encrypt 服务条款](https://letsencrypt.org/repository/)，通过 HTTP-01 申请证书。签发成功后，默认本机监听会改为公网 IPv4 监听，保留面板端口。使用命令输出的 HTTPS 地址登录。已有自定义非回环监听地址会保留。

`poly-renew.timer` 每天检查两次。请一直保留 TCP 80 用于续期。证书变更后会重启运行中的面板和内核。用 `journalctl -u poly-renew.service` 查看记录。自动签发仅适用于面板，节点证书单独管理。

## 常用命令

| 命令 | 作用 |
|---|---|
| `poly` | 中文交互菜单 |
| `poly info` | 查看版本、账号和监听地址 |
| `poly reset` | 生成并打印新的管理员密码 |
| `poly port 20531` | 修改面板端口 |
| `poly https panel.example.com` | 自动签发面板证书并启用续期 |
| `poly renew` | 立即检查是否需要续期 |
| `poly https /path/fullchain.pem /path/privkey.pem` | 导入面板证书与私钥 |
| `poly bind 0.0.0.0` | 在配置 HTTPS 后监听所有 IPv4 接口 |
| `poly local` | 恢复仅本机 HTTP，保留当前端口 |
| `poly start` / `poly stop` / `poly restart` | 管理面板及其子进程 |
| `poly status` / `poly logs` | 查看 systemd 状态或最近 80 行日志 |
| `poly update` / `poly update v0.1.0` | 安装最新或指定版本 |
| `poly uninstall` | 选择保留数据或彻底卸载，回车取消 |

修改面板设置会重启服务并中断现有连接。切换到手动导入或本机 HTTP 将停用自动续期。手动导入的证书是文件快照，外部续签后需要重新导入。

彻底卸载需输入 `DELETE Poly` 二次确认，会删除 `/var/lib/poly`、`/etc/poly-acme` 和服务账户。保留数据卸载后，重装会恢复原有自动续期设置。两种模式都保留系统 Certbot 和外部证书。

## 配置节点

1. 打开「网络」设置默认地址和监听 IP。Shadowsocks 使用默认地址导出。TLS 节点使用证书页填写的具体域名。
2. 使用 TLS 时，在「证书」导入完整 PEM 证书链和匹配的未加密 PEM 私钥。后台检查配对、有效期和域名。使用通配符证书时填写实际子域名。
3. 在「节点」选择协议，确认名称、端口和证书。留空会自动生成凭据，编辑同一协议时留空将保留旧凭据。未准备好的节点可先停用保存。
4. 启用时执行配置检查和端口预检。受影响的内核重启失败时尝试恢复原配置。成功后可单独复制链接或打开二维码。停用节点导出的参数需在节点启用后才可使用。

| 实现 | 表单支持 | 输出 |
|---|---|---|
| Xray | VLESS、VMess、Trojan，TCP 或 WebSocket，TLS | 单节点 URI、二维码 |
| sing-box | Shadowsocks AES-128-GCM、SS 2022 BLAKE3 AES-128-GCM | 单节点 URI、二维码 |
| sing-box | Hysteria2、TUIC v5、AnyTLS，TLS | 单节点 URI、二维码 |
| sing-box | SOCKS5、HTTP、Mixed，仅监听 127.0.0.1 | 本机连接参数 |

各客户端对 URI 的支持可能不同，目前未逐客户端实测。v0.1.0 不含节点证书自动签发、REALITY、XHTTP、复杂 DNS 或路由编辑。监控使用 Linux 系统计数器，图表展示面板打开期间的采样。操作记录为最近 100 条，重启清空。

## 文件与维护

- 程序位于 `/usr/local/lib/poly`，管理命令位于 `/usr/local/bin/poly`。
- 服务定义位于 `/etc/systemd/system/poly.service`。
- `/var/lib/poly/admin.json` 保存密码哈希和面板参数，`poly.db` 保存节点与证书。启用内核时同目录包含生成的原生配置，直接修改会被覆盖。
- 认证密钥及证书私钥保存在受服务账户权限保护的文件中。备份前停止服务，复制整个数据目录并保留权限，随后重新启动。
- 配置更新时只重启相关内核；同一内核下其他节点会短暂重连。异常退出可在设置页尝试重新启动。面板重启时会尝试恢复已启用的节点。
