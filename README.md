# Poly · v0.1.1

个人服务器的协议配置面板。每个节点独立保存凭据，按需启动 Xray 和 sing-box。单管理员，无订阅、用户中心和插件系统。

## 一键安装

适用 Debian / Ubuntu、systemd、AMD64 或 ARM64。在服务器的 root Bash 执行以下命令。

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/CIXMEDTECH/Poly/main/install.sh)
```

指定版本时在末尾加 `v0.1.1`。命令行主菜单为 `poly`。面板和内核按发布清单下载并核对 SHA-256，下载失败不会替换当前版本。首次安装会创建独立的 poly 系统账户，打印管理员 admin 的随机密码。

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
| `poly update` / `poly update v0.1.1` | 安装最新或指定版本 |
| `poly uninstall` | 选择保留数据或彻底卸载，回车取消 |

修改面板设置会重启服务并中断现有连接。切换到手动导入或本机 HTTP 将停用自动续期。手动导入的证书是文件快照，外部续签后需要重新导入。

彻底卸载需输入 `DELETE Poly` 二次确认，会删除 `/var/lib/poly`、`/etc/poly-acme` 和服务账户。保留数据卸载后，重装会恢复原有自动续期设置。两种模式都保留系统 Certbot 和外部证书。

## 配置节点

1. 在「网络 → 基础配置」填写服务器域名或 IP 和默认监听地址。单个节点可以覆盖连接地址和监听 IP，本机代理始终监听 127.0.0.1。
2. 在「节点」选择协议。TLS 模式需要导入匹配的证书和未加密 PEM 私钥。使用通配符证书时填写实际子域名。节点 TLS 与面板 HTTPS 分开管理。
3. 新节点留空会自动生成凭据。编辑同一协议时，密码留空保留原值。更换 SS 2022 算法时留空会生成新密钥。
4. 保存并启用后可复制链接或打开二维码。面板先检查配置和端口，启动失败时尝试恢复旧配置。停用节点也能导出，启用后才能连接。

| 内核 | 入站协议 | 可配置项 |
|---|---|---|
| Xray | VLESS、VMess、Trojan | TCP、WebSocket、HTTPUpgrade、gRPC、XHTTP。TLS、REALITY 或无传输加密 |
| Xray | WireGuard | 客户端 IPv4、双方密钥、MTU。导出单客户端配置 |
| sing-box | Shadowsocks、SS 2022 | AES-GCM、ChaCha20 等 8 种算法 |
| sing-box | Hysteria、Hysteria2 | 上下行速率，Hysteria2 支持 Salamander |
| sing-box | TUIC v5、AnyTLS、Naive | TLS 参数、TUIC UUID 和拥塞控制、Naive 用户名 |
| sing-box | SOCKS5、HTTP、Mixed | 本机用户名和密码 |

### 不导入证书创建 REALITY 节点

选择 VLESS 和 TCP，再把安全层切到 REALITY，Flow 默认选中 `xtls-rprx-vision`。客户端连接地址填写自己的服务器 IP 或域名。SNI 填写与目标站证书匹配的域名，目标地址留空时使用第一个 SNI 的 443 端口。可填写多组 SNI 和 Short ID，导出使用各自的第一项。密钥和 Short ID 可由服务器自动生成。更换服务端密钥后需重新导入客户端配置。

REALITY 可搭配 TCP、gRPC 或 XHTTP。Vision 仅适用于 VLESS TCP 的 TLS 或 REALITY 模式。无传输加密的节点应部署在受保护的内网或 TLS 反向代理后方。客户端对分享格式的支持有差异，尤其是 VMess REALITY 和 XHTTP，尚未逐客户端验证。

## 网络配置

在网络页切换 Xray 和 sing-box。两个内核共用服务器地址和默认监听 IP，分别保存路由、出站与 DNS。点击保存会一起提交两个内核的草稿。没有启用节点的内核保持待机。

### Xray

- **基础配置**设置直连与路由解析策略、流量统计、日志、协议嗅探和基础阻断。私网 IP 与 BitTorrent 规则先于自定义规则生效。AsIs 不会为 IP 匹配主动解析域名。可在本页重置网络草稿。
- **路由规则**按顺序匹配来源、协议、网络、目标、入站及端口。可上移、下移或停用。多值用逗号分隔，IP 支持 CIDR 和内置的 `geoip:private` 简写，使用 `geoip:cn` 和 `geosite:cn` 前需下载数据库。无匹配时走 direct。
- **出站规则**支持 SOCKS、HTTP、Shadowsocks、Trojan TLS、VLESS TCP（TLS 或 REALITY）及 WireGuard。可导入已有的单对端 WireGuard 文件，不会执行文件中的脚本。修改标签、地址、端口或用户名时需重新输入凭据，并同步检查相关路由与均衡组。
- **负载均衡**支持随机、轮询和最低延迟。最低延迟和备用出站都依赖基础配置中的 HTTPS 测试 URL。选择均衡组后需在路由规则中引用才会分流。
- **DNS**支持服务器、域名匹配、期望 IP、查询策略、缓存、回退和 Hosts 映射。
- **高级配置**设置握手和空闲超时，查看隐藏密码的网络草稿。

启用统计或测试 URL 后，Xray 在本机回环端口（默认 39109）提供指标。同一主机的其他进程也可读取。流量计数随内核重启清零。填写测试 URL 后，内核会定时通过各出站访问该地址。闪电按钮单独测试已保存的出站。启用访问日志后，可用 `poly logs` 查看。

### sing-box

- 按顺序匹配入站、源地址、目标地址、端口、网络、协议、域名和规则集。可调整顺序、停用规则、阻断私网，或将匹配流量发往指定出站或策略组。未匹配流量走默认出站，初始为 direct。
- 出站支持 SOCKS、HTTP、Shadowsocks、Trojan TLS、VLESS TCP（TLS 或 REALITY）。Selector 默认使用列表第一项，URLTest 每三分钟通过指定的 HTTPS 地址测速。
- DNS 可使用本机解析或指定 UDP 服务器 IP，支持选择 IPv4 / IPv6 策略和接管 DNS 请求。启用协议匹配或接管 DNS 时会自动开启协议嗅探。

## 设置 → 版本与更新

### GeoIP 和 GeoSite

1. 在「GeoIP / GeoSite」填写要下载的 sing-box 规则集，例如 `geoip-cn, geosite-cn`。只用 Xray 时可留空。点击「下载数据库」。
2. Xray 使用 [Loyalsoldier 数据库](https://github.com/Loyalsoldier/v2ray-rules-dat) 的两个 DAT 文件。将 `geoip:cn` 填入目标 IP 或将 `geosite:cn` 填入域名。sing-box 使用 SagerNet 的 [GeoIP](https://github.com/SagerNet/sing-geoip/tree/rule-set) 和 [GeoSite](https://github.com/SagerNet/sing-geosite/tree/rule-set) 二进制规则集。在路由的规则集栏填写 `geoip-cn` 或 `geosite-cn`，省略文件后缀。
3. 自动更新默认关闭。勾选后设定间隔并保存计划，默认 24 小时，可选 1–168 小时。计划沿用已安装的规则集，修改列表后需先手动更新数据库。下载或校验失败时保留旧数据，一小时后重试。

### 内核与面板

- Xray 和 sing-box 可分别检查稳定版，选择或输入版本号安装，留空则使用最新稳定版。安装时校验 GitHub 发布文件的 SHA-256、程序版本和当前配置。切换会短暂中断该内核的连接，可回退至上一个版本。
- 从 v0.1.0 升级时，需要先通过安装包更新到带有 `poly-server supervise` 的 systemd 服务。单独运行 `poly-server serve` 时无法通过网页升级面板。
- 面板 OTA 更新 Poly 服务程序和内嵌网页，保留已选内核、命令行脚本和 systemd 服务文件。切换时会重启面板与节点，需要重新登录。试启动前备份数据库到 `/var/lib/poly/poly.db.before-ota`。新版启动失败或无法恢复已启用的节点时，守护进程尝试恢复旧程序和数据库。手动回退程序会沿用当前数据。

## 文件与维护

- 程序位于 `/usr/local/lib/poly`，管理命令位于 `/usr/local/bin/poly`。
- 数据目录下的 `packages/` 存放下载的程序和数据库，`managed.json` 和 `panel.json` 记录版本选择与更新状态。
- 服务定义位于 `/etc/systemd/system/poly.service`。
- `/var/lib/poly/admin.json` 保存密码哈希和面板参数，`poly.db` 保存节点与证书。启用内核时同目录包含生成的原生配置，直接修改会被覆盖。
- 认证密钥及证书私钥保存在受服务账户权限保护的文件中。备份前停止服务，复制整个数据目录并保留权限，随后重新启动。
- 配置更新时只重启相关内核；同一内核下其他节点会短暂重连。异常退出可在设置页尝试重新启动。面板重启时会尝试恢复已启用的节点。
