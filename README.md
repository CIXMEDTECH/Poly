# Poly · v0.1.4

个人服务器的协议配置面板。每个节点独立保存凭据，按需启动 Xray 和 sing-box。单管理员，无订阅、用户中心和插件系统。

## 一键安装

从旧版升级到 0.1.4 时，请用 `poly update v0.1.4` 完整安装一次，更新命令行和续期脚本。网页 OTA 只更新服务程序和内嵌网页。完整安装后，启动器会跳过不支持网页开关的旧服务版本，并清除早于 0.1.3 的待切换和回退记录。

适用 Debian / Ubuntu、systemd、AMD64 或 ARM64。在服务器的 root Bash 执行以下命令。

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/CIXMEDTECH/Poly/main/install.sh)
```

指定版本时在末尾加 `v0.1.4`。命令行主菜单为 `poly`。面板和内核按发布清单下载并核对 SHA-256，下载失败不会替换当前版本。首次安装会创建独立的 poly 系统账户，打印管理员 admin 的随机密码。

### 纯命令行模式

首次交互安装时，回答 `n` 可关闭网页。无人值守安装默认开启本机网页，也可在安装命令末尾加 `--cli-only`，首次启动就不监听网页端口。后续更新会保留网页开关。

已安装的服务器可执行 `poly web off`。这会关闭网页及其 API、使登录会话失效，保留节点、证书和自动续期。Poly 后台服务仍需运行。命令行通过服务账户的本地套接字管理配置，无需打开管理端口。用 `poly web status` 检查状态，`poly web on` 按已有的绑定地址和 HTTPS 设置重新开启。

运行 `poly`，选 14 管理节点，选 15 切换网页，选 16 直接查看或切换协议内核。也可直接运行 `poly nodes`。按回车接受默认值，输入 `q` 取消，输入 `-` 清空可选项，端口输入 `r` 可重新随机。新节点确认保存后立即启用。编辑时保留原协议，客户端凭据留空沿用，输入 `*` 重新生成。导出会在终端显示客户端凭据，请注意终端记录。

### 本机网页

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

此操作会按需安装 Certbot，同意 [Let's Encrypt 服务条款](https://letsencrypt.org/repository/)，通过 HTTP-01 申请证书。签发成功后，默认绑定地址会改为公网 IPv4，保留面板端口及网页开关状态。使用命令输出的 HTTPS 地址登录。已有自定义非回环监听地址会保留。

`poly-renew.timer` 每天检查两次。请一直保留 TCP 80 用于续期。证书变更后会重启运行中的面板和内核。用 `journalctl -u poly-renew.service` 查看记录。命令行签发或导入的证书会显示在「证书」中，TLS 节点可直接选用。面板和节点引用同一张证书，续期后一起更新。

## 常用命令

| 命令 | 作用 |
|---|---|
| `poly` | 中文交互菜单 |
| `poly nodes` / `poly nodes list` | 打开交互菜单或列出节点 |
| `poly nodes add` / `poly nodes edit` | 新建或修改节点，TLS 协议可选择已导入的证书 |
| `poly nodes toggle` / `poly nodes delete` | 启停或删除节点 |
| `poly nodes export` | 导出分享链接、WireGuard 配置或本机代理参数 |
| `poly nodes cores` | 查看每种协议的当前内核、节点数及可切换的内核 |
| `poly nodes address` / `poly nodes assign` | 设置默认地址或协议所属内核 |
| `poly web on` / `poly web off` / `poly web status` | 开启、关闭或查看网页状态，不重启内核 |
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
| `poly update` / `poly update v0.1.4` | 安装最新或指定版本 |
| `poly uninstall` | 选择保留数据或彻底卸载，回车取消 |

修改面板端口、绑定地址、密码或 HTTPS 设置会重启服务并中断现有连接。纯命令行模式下配置 HTTPS 不会自动开启网页，后续执行 `poly web on` 将使用配置好的监听地址。更换面板域名或切换到本机 HTTP 时，原证书继续独立续期，请保留对应域名解析和 TCP 80。若不再需要，先解除面板和节点引用，再从证书库移除。移除会停止 Poly 对该域名的续期，保留 Certbot 签发记录。手动导入的证书是文件快照，外部续签后需要重新导入。

彻底卸载需输入 `DELETE Poly` 二次确认，会删除 `/var/lib/poly`、`/etc/poly-acme` 和服务账户。保留数据卸载后，重装会恢复原有自动续期设置。两种模式都保留系统 Certbot 和外部证书。

### 查看和切换协议内核

`poly nodes cores` 只读。运行 `poly nodes assign` 或在节点菜单选 7，输入协议名或编号，再选择目标内核。标有「固定」的协议只支持一种内核。确认前会列出原内核、目标内核和受影响的节点数。保存后命令行重新读取服务端配置，核对成功才提示「已保存并核实」。没有节点时也会保存选择，内核可保持待机，启用节点后才会运行。

## 配置节点

1. 在「节点」新建时，自动从 10000–59999 随机选取空闲端口。可点交叉箭头重新选择，也可手填。切换协议保留当前端口。TLS 节点直接选用证书库里的证书。使用通配符证书时填写实际子域名作为 SNI。
2. UUID、密码、REALITY 密钥、Short ID 和 WireGuard 密钥等可点输入框旁的刷新图标反复生成。取消不影响已保存凭据。编辑时保密字段留空保留原值，更换 SS 2022 算法时留空会生成新密钥。
3. 点击「保存」即启用新节点。编辑已停用节点时保留停用状态，可在列表切换开关。保存前检查配置、端口和内核兼容性，启动失败时尝试恢复旧配置。
4. 客户端连接地址用于生成分享链接和二维码。普通节点优先使用单节点覆盖地址和全局手动地址。TLS 节点默认沿用证书域名或 SNI，以免面板改域名影响已有连接。REALITY 等节点默认用面板域名和节点端口。通过反向代理访问面板时，可在「高级选项」单独指定节点地址。

没有默认域名时，Poly 先检查服务器网卡，再尝试向 [ipify](https://www.ipify.org/) 查询公网出口 IP。若处于 NAT 后，出口 IP 不一定能直接连接，请检查端口映射。取不到地址仍可启动节点，分享前需补填地址。本机代理始终使用回环地址。

### 协议分配

「设置 → 协议分配」统一管理每种入站协议。切换时同一协议的全部节点一起迁移，保留凭据与启停状态。出现不兼容的节点或规则时，面板阻止切换并提示冲突。切换入站不会改变同名协议的出站设置。

| 默认内核 | 入站协议 | 支持切换到 |
|---|---|---|
| Xray | VLESS、VMess、Trojan | sing-box，需兼容传输与 TLS 参数。XHTTP 保留在 Xray |
| Xray | Tunnel | sing-box |
| Xray | WireGuard | 仅 Xray |
| sing-box | Shadowsocks、SS 2022 | Xray，限共同支持的算法 |
| sing-box | SOCKS5、HTTP | Xray |
| sing-box | Hysteria、Hysteria2、TUIC v5、AnyTLS、Naive、Mixed | 仅 sing-box |

### Tunnel 端口中转

选择 Tunnel（dokodemo-door），填写监听端口、目标地址和目标起始端口，选择 TCP、UDP 或两者。监听结束端口留空即为单端口。比如监听 `10000–10100`、目标起始端口 `20000`，收到的 `10037` 流量会转至 `20037`。每条最多 512 个端口，按一个节点管理。端口冲突或检测到本机转发回环时整条拒绝。

中转无需客户端凭据，不生成分享链接。监听所有接口会开放无认证转发，请核对防火墙和目标服务权限。转发受全局路由和私网阻断设置约束。

### 不导入证书创建 REALITY 节点

选择 VLESS 和 TCP，再把安全层切到 REALITY，Flow 默认选中 `xtls-rprx-vision`。客户端连接地址可留空。SNI 填写与目标站证书匹配的域名，目标地址自动跟随第一个 SNI，默认目标端口为 443。手动修改目标后会保留自定义值。Xray 可填写多组 SNI 和 Short ID，导出使用各自的第一项。密钥和 Short ID 可由服务器自动生成。更换服务端密钥后需重新导入客户端配置。

REALITY 可搭配 TCP、gRPC 或 XHTTP。Vision 仅适用于 VLESS TCP 的 TLS 或 REALITY 模式。无传输加密的节点应部署在受保护的内网或 TLS 反向代理后方。客户端对分享格式的支持有差异，尤其是 VMess REALITY 和 XHTTP，尚未逐客户端验证。

## 网络配置

统一编辑规则、出站、均衡组和 DNS。新规则默认全局生效，可以指定单个入站、排除多个节点，或限定在某个内核。全局规则中，普通域名按完整域名匹配，`domain:` 表示后缀。GeoIP 与 GeoSite 条件分别创建规则，同时下载对应的 DAT 和 SRS 数据。全局自动测速组使用同一测试 URL，分别生成 Xray 最低延迟和 sing-box URLTest 配置。

从 0.1.1 升级保留原协议归属、规则范围与顺序，同名出站不会自动合并。修改出站适用范围时需要重新输入凭据。共享 DNS 输入框会同时替换两个内核的默认服务器，保留 Xray 分域规则。内核专用选项见各标签下的设置。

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

- 打开设置会自动获取可安装的稳定版本，在下拉框选择后确认安装。请求失败可重试。安装时校验 GitHub 发布文件的 SHA-256、程序版本和当前配置。切换会短暂中断该内核的连接，可回退至上一个版本。
- 从 v0.1.0 升级时，需要先通过安装包更新到带有 `poly-server supervise` 的 systemd 服务。单独运行 `poly-server serve` 时无法通过网页升级面板。
- 面板 OTA 更新 Poly 服务程序和内嵌网页，保留已选内核、命令行脚本和 systemd 服务文件。切换时会重启面板与节点，需要重新登录。试启动前备份数据库到 `/var/lib/poly/poly.db.before-ota`。新版启动失败或无法恢复已启用的节点时，守护进程尝试恢复旧程序和数据库。手动回退程序会沿用当前数据。

## 文件与维护

- 程序位于 `/usr/local/lib/poly`，管理命令位于 `/usr/local/bin/poly`。
- 数据目录下的 `packages/` 存放下载的程序和数据库，`managed.json` 和 `panel.json` 记录版本选择与更新状态。
- 服务定义位于 `/etc/systemd/system/poly.service`。
- `/var/lib/poly/admin.json` 保存密码哈希和面板参数，`poly.db` 保存节点和网页导入的证书，`certificates.json` 保存命令行证书及私钥。启用内核时同目录包含生成的原生配置，直接修改会被覆盖。
- 认证密钥及证书私钥保存在受服务账户权限保护的文件中。备份前停止服务，复制整个数据目录并保留权限，随后重新启动。
- 配置更新时只重启相关内核；同一内核下其他节点会短暂重连。异常退出可在设置页尝试重新启动。面板重启时会尝试恢复已启用的节点。
