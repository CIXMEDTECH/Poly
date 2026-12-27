import { core, local, tls, Node, State } from "./data";
export default function NodeOptions({
  node: n,
  patch,
  config: c,
}: {
  node: Node;
  patch: (v: Partial<Node>) => void;
  config: State["Config"];
}) {
  const p = n.Protocol,
    wg = p === "wireguard",
    x = core(p) === "xray" && !wg,
    sec = x ? n.Security || "tls" : "tls",
    reality = sec === "reality",
    transport = n.Transport,
    needs = tls(p) && sec === "tls";
  const keep = c.Nodes.find((v) => v.ID === n.ID && v.Protocol === p);
  const field = (
    key: keyof Node,
    title: string,
    hint = "",
    type = "text",
    required = false,
  ) => (
    <label>
      {title}
      <input
        type={type}
        required={required}
        autoComplete={type === "password" ? "new-password" : "off"}
        min={type === "number" ? 0 : undefined}
        value={String(n[key] || "")}
        placeholder={hint}
        onChange={(e) =>
          patch({ [key]: type === "number" ? +e.target.value : e.target.value })
        }
      />
    </label>
  );
  const choose = (
    key: keyof Node,
    title: string,
    items: string[],
    initial = items[0],
  ) => (
    <label>
      {title}
      <select
        value={String(n[key] || initial)}
        onChange={(e) => patch({ [key]: e.target.value })}
      >
        {items.map((v) => (
          <option key={v} value={v}>
            {v || "默认"}
          </option>
        ))}
      </select>
    </label>
  );
  const flag = (key: keyof Node, title: string) => (
    <label className="check">
      <input
        type="checkbox"
        checked={!!n[key]}
        onChange={(e) => patch({ [key]: e.target.checked })}
      />
      {title}
    </label>
  );
  return (
    <>
      {x && (
        <>
          <div className="fields">
            <label>
              传输方式
              <select
                value={transport}
                onChange={(e) =>
                  patch({
                    Transport: e.target.value,
                    Path: "",
                    Host: "",
                    Mode: "",
                    Flow: "",
                  })
                }
              >
                {Object.entries({
                  tcp: "TCP / RAW",
                  xhttp: "XHTTP",
                  grpc: "gRPC",
                  ws: "WebSocket",
                  httpupgrade: "HTTPUpgrade",
                }).map(([k, v]) => (
                  <option
                    disabled={reality && ["ws", "httpupgrade"].includes(k)}
                    value={k}
                    key={k}
                  >
                    {v}
                  </option>
                ))}
              </select>
            </label>
            <label>
              安全层
              <select
                value={sec}
                onChange={(e) => {
                  const r = e.target.value === "reality";
                  patch({
                    Security: e.target.value,
                    SNI: "",
                    Fingerprint: "",
                    Target: "",
                    ShortID: "",
                    PrivateKey: "",
                    Transport:
                      r && ["ws", "httpupgrade"].includes(transport)
                        ? "tcp"
                        : transport,
                    Flow:
                      r &&
                      p === "vless" &&
                      !["grpc", "xhttp"].includes(transport)
                        ? "xtls-rprx-vision"
                        : "",
                    Cert: e.target.value === "tls" ? c.Certs[0]?.ID || "" : "",
                    Enabled: !n.ID
                      ? r
                        ? true
                        : e.target.value === "tls" && !!c.Certs.length
                      : n.Enabled,
                    ALPN: "",
                  });
                }}
              >
                <option value="tls">TLS</option>
                <option value="reality">REALITY</option>
                <option value="none">无传输加密</option>
              </select>
            </label>
          </div>
          {sec === "none" && (
            <p className="error">
              传输层未加密，仅建议用于受保护的内网或 TLS 反向代理后端。
            </p>
          )}
          {transport !== "tcp" && (
            <div className="fields">
              {field(
                "Path",
                transport === "grpc" ? "服务名" : "路径",
                transport === "grpc" ? "poly" : "/",
              )}
              {field(
                "Host",
                transport === "grpc" ? "Authority" : "Host",
                "可选",
              )}
            </div>
          )}
          {transport === "xhttp" &&
            choose("Mode", "XHTTP 模式", [
              "auto",
              "packet-up",
              "stream-up",
              "stream-one",
            ])}
          {p === "vless" &&
            transport === "tcp" &&
            sec !== "none" &&
            choose("Flow", "Flow", ["", "xtls-rprx-vision"])}
        </>
      )}
      {!local(p) &&
        p !== "naive" &&
        field(
          "Address",
          "客户端连接地址",
          needs ? "默认使用证书域名" : c.Address || "服务器 IP 或域名",
          "text",
          !needs && !c.Address && n.Enabled,
        )}
      {reality && (
        <section className="subbox">
          <h3>REALITY</h3>
          <p>
            无需本地证书。SNI
            要匹配目标站证书，第一项用于导出。目标留空时使用首个 SNI 的 443
            端口。
          </p>
          {field(
            "SNI",
            "Server Names · SNI",
            "多个域名用逗号分隔",
            "text",
            true,
          )}
          {field("Target", "目标地址 · Target", "域名:443")}
          <div className="fields">
            {field("ShortID", "Short IDs", "自动生成，可填多个")}
            {choose("Fingerprint", "客户端指纹", [
              "chrome",
              "firefox",
              "safari",
              "ios",
              "android",
              "edge",
              "random",
              "randomized",
            ])}
          </div>
        </section>
      )}
      {(wg || reality) && (
        <>
          {field(
            "PrivateKey",
            "服务端私钥",
            n.Rotate
              ? "保存时生成新密钥"
              : keep?.PublicKey
                ? "留空保留原密钥"
                : "留空自动生成 X25519 密钥对",
            "password",
          )}
          {keep?.PublicKey && (
            <>
              <label>
                当前服务端公钥
                <input
                  readOnly
                  onFocus={(e) => e.target.select()}
                  value={keep.PublicKey}
                />
              </label>
              {flag("Rotate", "保存时更换密钥对，原链接将失效")}
            </>
          )}
        </>
      )}
      {wg && (
        <div className="fields">
          {field("PeerIP", "客户端 IPv4", "10.66.66.2")}
          {field("MTU", "MTU", "1420", "number")}
        </div>
      )}
      {needs && (
        <>
          <label>
            TLS 证书
            <select
              required={n.Enabled}
              value={n.Cert}
              onChange={(e) => patch({ Cert: e.target.value })}
            >
              <option value="">暂不选择</option>
              {c.Certs.map((t) => (
                <option key={t.ID} value={t.ID}>
                  {t.Domain} · {new Date(t.Expires).toLocaleDateString()}
                </option>
              ))}
            </select>
          </label>
          {!n.Cert && (
            <p className="hint">
              TLS 需要匹配域名的证书。
              {x ? "也可切换到 REALITY。" : "可先停用保存。"}
            </p>
          )}
          {field(
            "SNI",
            "TLS 服务器名称 · SNI",
            "默认使用证书域名，可填证书覆盖的其他域名",
          )}
          <details>
            <summary>TLS 版本与协商参数</summary>
            <div className="fields">
              {choose("TLSMin", "最低版本", ["", "1.2", "1.3"])}
              {choose("TLSMax", "最高版本", ["", "1.2", "1.3"])}
            </div>
            {field("ALPN", "ALPN", "留空使用协议默认值，多项用逗号分隔")}
            {x && flag("RejectUnknown", "拒绝无法匹配的 SNI")}
          </details>
        </>
      )}
      {local(p) && <p>仅监听 127.0.0.1</p>}
      {(local(p) || p === "naive") && field("Username", "用户名", "poly")}
      {p === "shadowsocks" &&
        choose("Method", "加密方式", [
          "aes-128-gcm",
          "aes-192-gcm",
          "aes-256-gcm",
          "chacha20-ietf-poly1305",
          "xchacha20-ietf-poly1305",
        ])}
      {p === "ss2022" && (
        <>
          {choose("Method", "加密方式", [
            "2022-blake3-aes-128-gcm",
            "2022-blake3-aes-256-gcm",
            "2022-blake3-chacha20-poly1305",
          ])}
          <p>更换算法时，密钥留空将生成新密钥。</p>
        </>
      )}
      {p === "tuic" && (
        <>
          {field("ClientID", "客户端 UUID", "自动生成")}
          {choose("Congestion", "拥塞控制", ["cubic", "bbr", "new_reno"])}
        </>
      )}
      {p.startsWith("hysteria") && (
        <div className="fields">
          {field(
            "Up",
            "上行 Mbps",
            p === "hysteria" ? "100" : "自动",
            "number",
          )}
          {field(
            "Down",
            "下行 Mbps",
            p === "hysteria" ? "100" : "自动",
            "number",
          )}
        </div>
      )}
      {p === "hysteria2" && (
        <>
          {field(
            "Obfs",
            "Salamander 混淆密码",
            keep?.HasObfs ? "留空保持不变" : "可选",
            "password",
          )}
          {keep?.HasObfs && flag("ClearObfs", "移除原混淆密码")}
        </>
      )}
      {field(
        "Secret",
        wg
          ? "客户端私钥"
          : ["vless", "vmess"].includes(p)
            ? "客户端 UUID"
            : "密码或密钥",
        keep ? "留空保持不变" : "留空自动生成",
        "password",
      )}
      {!local(p) && (
        <details>
          <summary>监听与连接选项</summary>
          {field("Listen", "单节点监听 IP", c.Listen)}
          {x && (
            <>
              {field("KeepAlive", "TCP 保活间隔 · 秒", "内核默认", "number")}
              {flag("FastOpen", "TCP Fast Open")}
              {flag("Sniff", "嗅探 HTTP、TLS 和 QUIC")}
              {n.Sniff && flag("RouteOnly", "仅用于路由，不改写目标")}
            </>
          )}
        </details>
      )}
    </>
  );
}
