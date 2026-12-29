import { useState, ReactNode } from "react";
import {
  Settings2,
  Route,
  Send,
  Network,
  Globe2,
  SlidersHorizontal,
  Plus,
  ArrowUp,
  ArrowDown,
  Trash2,
  Check,
  Zap,
} from "lucide-react";
import {
  api,
  parseWireGuard,
  State,
  NetworkConfig,
  BoxConfig,
  Rule,
  Outbound,
  Balancer,
  Resolver,
} from "./data";

const tabs = [
  "基础配置",
  "路由规则",
  "出站规则",
  "负载均衡",
  "DNS",
  "高级配置",
];
const icons = [Settings2, Route, Send, Network, Globe2, SlidersHorizontal];
const defaults = (): NetworkConfig => ({
  Rules: [],
  Outbounds: [],
  Balancers: [],
  DNS: [],
});
const dnsOptions = ["UseIP", "UseIPv4", "UseIPv6"];
function volume(n: number) {
  return n < 1024
    ? n + " B"
    : n < 1048576
      ? (n / 1024).toFixed(1) + " KB"
      : (n / 1048576).toFixed(1) + " MB";
}
function fields<T extends object>(v: T, update: (o: T) => void) {
  const set = (k: keyof T, x: unknown) => update({ ...v, [k]: x });
  return {
    text: (k: keyof T, label: string, hint = "", type = "text") => (
      <label>
        {label}
        <input
          type={type}
          min={type === "number" ? 0 : undefined}
          placeholder={hint}
          autoComplete={type === "password" ? "new-password" : "off"}
          value={String(v[k] || "")}
          onChange={(e) =>
            set(k, type === "number" ? +e.target.value : e.target.value)
          }
        />
      </label>
    ),
    select: (
      k: keyof T,
      label: string,
      options: string[] | Record<string, string>,
    ) => {
      const entries = Array.isArray(options)
        ? options.map((x) => [x, x || "全部"])
        : Object.entries(options);
      return (
        <label>
          {label}
          <select
            value={String(v[k] || entries[0]?.[0] || "")}
            onChange={(e) => set(k, e.target.value)}
          >
            {entries.map(([id, name]) => (
              <option key={id} value={id}>
                {name}
              </option>
            ))}
          </select>
        </label>
      );
    },
    flag: (k: keyof T, label: string) => (
      <label className="check">
        <input
          type="checkbox"
          checked={!!v[k]}
          onChange={(e) => set(k, e.target.checked)}
        />
        {label}
      </label>
    ),
  };
}
function Rows<T extends object>({
  items,
  set,
  empty,
  title,
  summary,
  action,
  render,
}: {
  items: T[];
  set: (items: T[]) => void;
  empty: T;
  title: string;
  action?: (item: T) => ReactNode;
  summary: (item: T) => ReactNode;
  render: (
    item: T,
    f: ReturnType<typeof fields<T>>,
    change: (item: T) => void,
  ) => ReactNode;
}) {
  const [expanded, show] = useState(-1);
  function move(i: number, j: number) {
    const a = [...items];
    a.splice(j, 0, ...a.splice(i, 1));
    set(a);
    show(j);
  }
  return (
    <>
      <button
        type="button"
        className="addnet"
        onClick={() => {
          show(items.length);
          set([...items, { ...empty }]);
        }}
      >
        <Plus />
        添加{title}
      </button>
      {items.map((item, i) => {
        const change = (v: T) =>
          set(items.map((old, j) => (i === j ? v : old)));
        return (
          <article key={i} className="netitem">
            <div className="netline">
              <button
                type="button"
                aria-expanded={expanded === i}
                className="nettitle"
                onClick={() => show(expanded === i ? -1 : i)}
              >
                <span className="seq">{i + 1}</span>
                {summary(item)}
              </button>
              <div className="actions">
                {action?.(item)}
                <button
                  type="button"
                  title="上移"
                  disabled={!i}
                  onClick={() => move(i, i - 1)}
                >
                  <ArrowUp />
                </button>
                <button
                  type="button"
                  title="下移"
                  disabled={i === items.length - 1}
                  onClick={() => move(i, i + 1)}
                >
                  <ArrowDown />
                </button>
                <button
                  type="button"
                  title="删除"
                  onClick={() => {
                    set(items.filter((_, j) => i !== j));
                    show(-1);
                  }}
                >
                  <Trash2 />
                </button>
              </div>
            </div>
            {expanded === i && (
              <div className="netgrid">
                {render(item, fields(item, change), change)}
              </div>
            )}
          </article>
        );
      })}
      {!items.length && <p className="hint">尚未添加{title}</p>}
    </>
  );
}
export default function NetworkEditor({
  tab,
  go,
  state,
  save,
  busy,
}: {
  tab: number;
  go: (n: number) => void;
  state: State;
  save: (body: object) => void;
  busy: boolean;
}) {
  const c = state.Config;

  const [address, addressSet] = useState({
    Address: c.Address,
    Listen: c.Listen,
  });
  const [w, set] = useState<NetworkConfig>(() => ({
    ...c.Network,
    Rules: c.Policy.Rules || [],
    Outbounds: c.Policy.Outbounds || [],
    Balancers: c.Policy.Groups || [],
    DNS: c.Network.DNS || [],
  }));
  const [box, setBox] = useState<BoxConfig>(() => ({
    ...c.Box,
    Rules: [],
    Outbounds: [],
    Groups: [],
  }));
  const scopes = { "": "全局", xray: "仅 Xray", "sing-box": "仅 sing-box" };
  const options = (scope = "") =>
    Object.fromEntries(
      Object.entries(scopes).filter(([v]) => !scope || scope === v),
    );
  const shared = (k: "Sniff" | "BlockPrivate", title: string) => (
    <label className="check">
      <input
        type="checkbox"
        ref={(el) => {
          if (el) el.indeterminate = !!w[k] !== !!box[k];
        }}
        checked={!!w[k] && !!box[k]}
        onChange={(e) => {
          set({ ...w, [k]: e.target.checked });
          setBox({ ...box, [k]: e.target.checked });
        }}
      />
      {title}
      {!!w[k] !== !!box[k] ? " · 目前仅 " + (w[k] ? "Xray" : "sing-box") : ""}
    </label>
  );
  const bf = fields(box, setBox);
  const f = fields(w, set),
    a = fields(address, addressSet);
  const outs = Array.from(
    new Set([
      "direct",
      "blocked",
      ...w.Outbounds.map((o) => o.Tag).filter(Boolean),
    ]),
  );
  const targets = Array.from(
    new Set([...outs, ...w.Balancers.map((b) => b.Tag).filter(Boolean)]),
  );
  const nodes = Object.fromEntries(c.Nodes.map((n) => [n.ID, n.Name]));
  const members = (r: Rule) =>
    c.Nodes.filter((n) => !r.Scope || r.Scope === c.Assignment[n.Protocol]);
  const [testing, probe] = useState("");
  const [results, record] = useState<Record<string, string>>({});
  const [issue, problem] = useState("");
  async function test(tag: string) {
    problem("");
    probe(tag);
    try {
      const v = await api("probe", { ID: tag, Revision: c.Revision });
      record((old) => ({
        ...old,
        [tag]: v.Alive ? v.Delay + " ms" : "不可达",
      }));
    } catch (e) {
      problem((e as Error).message);
    } finally {
      probe("");
    }
  }
  const lightning = (tag: string) => (
    <button
      type="button"
      className="zap"
      title="测试已保存的出站"
      disabled={
        !!testing ||
        busy ||
        !tag ||
        tag === "blocked" ||
        (tag !== "direct" && !c.Network.Outbounds?.some((o) => o.Tag === tag))
      }
      onClick={() => test(tag)}
    >
      {testing === tag ? "测试中…" : <Zap />}
    </button>
  );
  const traffic = (tag: string) => {
    const counts = state.Report?.Stats?.Outbound?.[tag],
      test = state.Report?.Observatory?.[tag];
    return (
      <span className="netstats">
        {counts && (
          <span>
            ↑ {volume(counts.Uplink)}　↓ {volume(counts.Downlink)}
          </span>
        )}
        {Object.hasOwn(results, tag) ? (
          <b>手动 · {results[tag]}</b>
        ) : (
          test && <b>{test.Alive ? test.Delay + " ms" : "不可达"}</b>
        )}
      </span>
    );
  };
  return (
    <form
      className="panel netpanel"
      onSubmit={(e) => {
        e.preventDefault();
        const { Rules, Outbounds, Balancers, ...Network } = w;
        save({
          ...address,
          Network,
          Box: box,
          Policy: { Rules, Outbounds, Groups: Balancers },
        });
      }}
    >
      <div className="nettabs">
        {tabs.map((t, i) => {
          const Icon = icons[i];
          return (
            <button
              type="button"
              key={i}
              aria-pressed={i === tab}
              onClick={() => go(i)}
            >
              <Icon />
              {t}
            </button>
          );
        })}
      </div>
      {tab === 0 && (
        <div className="tabcontent">
          <details open>
            <summary>全局设置</summary>
            <div className="netgrid">
              {a.text(
                "Address",
                "客户端连接地址 · 可选",
                state.AutoAddress || "自动使用面板域名或公网 IP",
              )}
              {a.text("Listen", "默认监听 IP", "0.0.0.0")}
            </div>
            {shared("Sniff", "嗅探连接协议与域名")}
            {shared("BlockPrivate", "阻断私网目标 IP")}
            <p>
              设置应用于全部内核。基础阻断先于路由规则生效。可在路由规则中单独指定或排除节点。
            </p>
          </details>
          <details>
            <summary>sing-box 专用设置</summary>
            {bf.select(
              "Final",
              "默认出站",
              targets.filter((t) => t !== "blocked"),
            )}
            {bf.select("Log", "日志等级", [
              "warn",
              "info",
              "debug",
              "trace",
              "error",
              "fatal",
            ])}
            {bf.flag("HijackDNS", "接管 DNS 请求")}
            {bf.flag("Sniff", "嗅探协议")}
            {bf.flag("BlockPrivate", "阻断私网目标 IP")}
          </details>
          <details>
            <summary>Xray · 解析与出站测试</summary>
            <div className="netgrid">
              {f.select("Freedom", "Freedom 出站解析策略", [
                "AsIs",
                "UseIP",
                "UseIPv4",
                "UseIPv6",
                "UseIPv4v6",
                "UseIPv6v4",
                "ForceIP",
                "ForceIPv4",
                "ForceIPv6",
              ])}
              {f.select("Strategy", "路由域名策略", [
                "AsIs",
                "IPIfNonMatch",
                "IPOnDemand",
              ])}
              {f.text(
                "ProbeURL",
                "出站测试 URL",
                "留空关闭，例如 https://example.com/",
              )}
              {f.text("Interval", "自动测试间隔 · 秒", "60", "number")}
            </div>
            <p>
              填写 HTTPS URL 后，运行中的 Xray
              会定时通过各出站访问该地址。结果显示在出站规则页。
            </p>
          </details>
          <details>
            <summary>Xray · 统计与探测</summary>
            {f.flag("Stats", "采集入站和出站流量")}
            {f.text("MetricsPort", "本机统计端口", "39109", "number")}
            <p>
              开启统计或探测会在 127.0.0.1 开放 Xray
              指标，本机其他进程也可读取。计数在内核重启时归零。
            </p>
          </details>
          <details>
            <summary>Xray · 日志</summary>
            {f.select("Log", "Xray 日志等级", [
              "warning",
              "error",
              "info",
              "debug",
              "none",
            ])}
            {f.flag("Access", "记录访问日志（可能包含目标地址）")}
            <p>通过 poly logs 查看 systemd 日志。</p>
          </details>
          <details>
            <summary>Xray · 基本路由</summary>
            {f.flag("BlockPrivate", "阻断私网、回环和链路本地目标 IP")}
            {f.flag("BlockBT", "阻断识别到的 BitTorrent 流量")}
            {f.flag("Sniff", "启用协议嗅探用于路由")}
            <p>
              基本路由先于自定义规则匹配。域名解析策略为 AsIs 时，IP
              规则不会主动解析域名。
            </p>
          </details>
          <details>
            <summary>重置为默认配置</summary>
            <button
              type="button"
              className="bad"
              onClick={() => {
                if (
                  window.confirm("清空所有网络规则并恢复默认地址？保存后生效。")
                ) {
                  set(defaults());
                  setBox({ Rules: [], Outbounds: [], Groups: [] });
                  addressSet({ Address: "", Listen: "0.0.0.0" });
                }
              }}
            >
              重置网络草稿
            </button>
          </details>
        </div>
      )}
      {tab === 1 && (
        <div className="tabcontent">
          <p>
            按顺序匹配。新规则默认对全部节点生效，多个值用逗号分隔。Xray
            默认直连，sing-box 默认走 {box.Final || "direct"}。
          </p>
          {(w.BlockPrivate || box.BlockPrivate) && (
            <p className="hint">
              私网 → blocked ·{" "}
              {[w.BlockPrivate && "Xray", box.BlockPrivate && "sing-box"]
                .filter(Boolean)
                .join(" / ")}
            </p>
          )}
          {w.BlockBT && <p className="hint">bittorrent → blocked · Xray</p>}
          <Rows<Rule>
            title="规则"
            items={w.Rules}
            set={(Rules) => set({ ...w, Rules })}
            empty={{ Target: "direct" }}
            summary={(r) => (
              <>
                <b>
                  {r.Disabled ? "已停用 · " : ""}
                  {r.Name || r.Source || "任意来源"}
                </b>
                <span>{r.Network || r.Protocol || "全部网络"}</span>
                <span>
                  {r.Domain || r.Sets || r.IP || r.Port || "任意目标"}
                </span>
                <span>
                  {nodes[r.Inbound || ""] ||
                    (r.Scope || "全局") +
                      (r.Exclude?.length
                        ? " · 排除 " + r.Exclude.length + " 个节点"
                        : "")}
                </span>
                <span className="tag">→ {r.Target}</span>
              </>
            )}
            render={(r, h, change) => (
              <>
                {h.text("Name", "备注")}
                {h.select("Network", "网络", ["", "tcp", "udp", "tcp,udp"])}
                {h.text("Source", "来源 IP / CIDR")}
                {h.text("SourcePort", "来源端口", "1024-65535")}
                {h.text(
                  "Domain",
                  "目标域名",
                  r.Scope === "sing-box"
                    ? "domain:example.org,full:a.test"
                    : "geosite:cn 或 domain:example.org",
                )}
                {h.text(
                  "IP",
                  "目标 IP / CIDR",
                  r.Scope === "sing-box"
                    ? "192.168.0.0/16"
                    : "geoip:cn 或 192.168.0.0/16",
                )}
                {h.text("Port", "目标端口", "80,443,8000-9000")}
                {h.text("Protocol", "嗅探协议", "http,tls,quic,bittorrent")}
                <label>
                  适用范围
                  <select
                    value={r.Scope || ""}
                    onChange={(e) =>
                      change({
                        ...r,
                        Scope: e.target.value,
                        Inbound: "",
                        Exclude: [],
                      })
                    }
                  >
                    {Object.entries(scopes).map(([id, title]) => (
                      <option key={id} value={id}>
                        {title}
                      </option>
                    ))}
                  </select>
                </label>
                {r.Scope === "sing-box" &&
                  h.text("Sets", "本地规则集", "geoip-cn,geosite-cn")}
                <label>
                  入站
                  <select
                    value={r.Inbound || ""}
                    onChange={(e) =>
                      change({ ...r, Inbound: e.target.value, Exclude: [] })
                    }
                  >
                    <option value="">全部入站</option>
                    {members(r).map((n) => (
                      <option key={n.ID} value={n.ID}>
                        {n.Name}
                      </option>
                    ))}
                  </select>
                </label>
                {!r.Inbound && members(r).length > 0 && (
                  <details>
                    <summary>排除节点 · {r.Exclude?.length || 0}</summary>
                    {members(r).map((n) => (
                      <label className="check" key={n.ID}>
                        <input
                          type="checkbox"
                          checked={r.Exclude?.includes(n.ID) || false}
                          onChange={(e) =>
                            change({
                              ...r,
                              Exclude: e.target.checked
                                ? [...(r.Exclude || []), n.ID]
                                : r.Exclude?.filter((x) => x !== n.ID),
                            })
                          }
                        />
                        {n.Name}
                      </label>
                    ))}
                  </details>
                )}
                <p>
                  全局规则可用 geoip:cn 或 geosite:cn。sing-box 已下载的规则集 ·{" "}
                  {state.Maintenance.geo.Sets?.join("、") || "无"}
                </p>
                {h.select("Target", "出站 / 均衡组", targets)}
                {h.flag("Disabled", "停用规则")}
              </>
            )}
          />
        </div>
      )}
      {tab === 2 && (
        <div className="tabcontent">
          {
            <>
              {" "}
              <p>
                点击条目编辑。闪电按钮通过 Xray
                测试已保存的出站，需先在基础配置保存测试 URL。
              </p>
              {issue && (
                <p role="alert" className="error">
                  {issue}
                </p>
              )}
              <details>
                <summary>导入 WireGuard · WARP / NordVPN 等</summary>
                <p>
                  使用自备的单对端 .conf 文件，仅提取地址、密钥及
                  Endpoint。分流由本页的路由规则控制，原 DNS、AllowedIPs
                  和脚本均不导入。
                </p>
                <input
                  type="file"
                  accept=".conf"
                  aria-label="导入 WireGuard 配置"
                  onChange={async (e) => {
                    const file = e.target.files?.[0];
                    e.target.value = "";
                    if (!file) return;
                    try {
                      if (file.size > 65536)
                        throw Error("配置文件不能超过 64 KB");
                      const out = parseWireGuard(
                        await file.text(),
                        file.name
                          .replace(/\.conf$/i, "")
                          .replace(/[^a-zA-Z0-9_-]/g, "-")
                          .slice(0, 64),
                      );
                      problem("");
                      set((prev) => ({
                        ...prev,
                        Outbounds: [
                          ...prev.Outbounds,
                          { ...out, Scope: "xray" },
                        ],
                      }));
                    } catch (err) {
                      problem((err as Error).message);
                    }
                  }}
                />
              </details>
            </>
          }
          {["direct", "blocked"].map((t, i) => (
            <div className="netline builtin" key={t}>
              <b>{t}</b>
              <span className="tag">
                {i ? "blackhole / reject" : "freedom / direct"}
              </span>
              {traffic(t)}
              {lightning(t)}
            </div>
          ))}
          <Rows<Outbound>
            title="出站"
            action={(o) => o.Scope !== "sing-box" && lightning(o.Tag)}
            items={w.Outbounds}
            set={(Outbounds) => set({ ...w, Outbounds })}
            empty={{ Tag: "", Protocol: "socks", Port: 1080 }}
            summary={(o) => (
              <>
                <b>{o.Tag || "新出站"}</b>
                <span className="tag">
                  {o.Protocol} · {o.Scope || "全局"}
                </span>
                <span>
                  {o.Address}:{o.Port}
                </span>
                {o.Scope !== "sing-box" && traffic(o.Tag)}
              </>
            )}
            render={(o, h, change) => (
              <>
                {h.select(
                  "Scope",
                  "适用范围",
                  options(o.Protocol === "wireguard" ? "xray" : ""),
                )}
                {h.text("Tag", "标签", "唯一标识，例如 relay-1")}
                <label>
                  出站协议
                  <select
                    value={o.Protocol}
                    onChange={(e) =>
                      change({
                        Tag: o.Tag,
                        Scope:
                          e.target.value === "wireguard" ? "xray" : o.Scope,
                        Protocol: e.target.value,
                        Method: "aes-128-gcm",
                      })
                    }
                  >
                    {[
                      "socks",
                      "vless",
                      "http",
                      "shadowsocks",
                      "trojan",
                      "wireguard",
                    ].map((x) => (
                      <option key={x}>{x}</option>
                    ))}
                  </select>
                </label>
                {h.text("Address", "服务器地址")}
                {h.text("Port", "端口", "", "number")}
                {["socks", "http"].includes(o.Protocol) &&
                  h.text("Username", "用户名", "匿名代理留空")}
                {o.Protocol === "shadowsocks" &&
                  h.select("Method", "加密方法", [
                    "aes-128-gcm",
                    "aes-256-gcm",
                    "chacha20-ietf-poly1305",
                  ])}
                {o.Protocol === "trojan" &&
                  h.text("SNI", "TLS SNI", "默认使用服务器地址")}
                {o.Protocol === "vless" && (
                  <>
                    {h.select("Security", "TCP 安全层", ["tls", "reality"])}
                    {h.text("SNI", "服务器名称 SNI")}
                    {h.select("Flow", "Flow", {
                      "": "默认",
                      "xtls-rprx-vision": "xtls-rprx-vision",
                    })}
                    {o.Security === "reality" && (
                      <>
                        {h.text("PublicKey", "服务端公钥")}
                        {h.text("ShortID", "Short ID")}
                        {h.select("Fingerprint", "指纹", [
                          "chrome",
                          "firefox",
                          "safari",
                          "ios",
                          "android",
                          "edge",
                        ])}
                      </>
                    )}
                  </>
                )}
                {o.Protocol === "wireguard" && (
                  <>
                    {h.text("PublicKey", "对端公钥")}
                    {h.text("LocalIP", "隧道地址", "10.0.0.2/32")}
                  </>
                )}
                {h.text(
                  "Password",
                  o.Protocol === "wireguard"
                    ? "本地私钥"
                    : o.Protocol === "vless"
                      ? "客户端 UUID"
                      : "密码",
                  "原出站留空保留",
                  "password",
                )}
                <p>
                  修改适用范围、标签、地址、端口或用户名后须重新输入凭据。重命名时请同步修改引用。
                </p>
              </>
            )}
          />
        </div>
      )}
      {tab === 3 && (
        <div className="tabcontent">
          <p>
            全局自动测速使用基础配置中的 Xray 测试 URL。请先填写 HTTPS
            地址，再选择两端都可用的成员。其他策略仅供标明的内核使用。
          </p>
          <Rows<Balancer>
            title="均衡组"
            items={w.Balancers}
            set={(Balancers) => set({ ...w, Balancers })}
            empty={{ Tag: "", Members: "", Strategy: "auto" }}
            summary={(b) => (
              <>
                <b>{b.Tag || "新均衡组"}</b>
                <span>{b.Members}</span>
                <span className="tag">{b.Strategy}</span>
              </>
            )}
            render={(b, h, change) => (
              <>
                {h.text("Tag", "标签")}
                {h.select("Strategy", "分配策略", {
                  auto: "全局 · 自动测速",
                  random: "Xray · 随机",
                  roundRobin: "Xray · 轮询",
                  leastPing: "Xray · 最低延迟",
                  selector: "sing-box · 首个成员优先",
                  urltest: "sing-box · 自动测速",
                })}
                {b.Strategy === "urltest" &&
                  h.text("Fallback", "测试 URL", "https://…")}
                {["random", "roundRobin", "leastPing"].includes(b.Strategy) &&
                  h.select("Fallback", "备用出站 · 需开启测试", {
                    "": "无",
                    ...Object.fromEntries(outs.map((x) => [x, x])),
                  })}
                <div>
                  <label>成员</label>
                  {outs
                    .filter((x) => x !== "blocked")
                    .map((x) => {
                      const list = b.Members.split(",").filter(Boolean);
                      return (
                        <label key={x} className="check">
                          <input
                            type="checkbox"
                            checked={list.includes(x)}
                            onChange={(e) =>
                              change({
                                ...b,
                                Members: (e.target.checked
                                  ? [...list, x]
                                  : list.filter((t) => t !== x)
                                ).join(","),
                              })
                            }
                          />
                          {x}
                        </label>
                      );
                    })}
                </div>
              </>
            )}
          />
        </div>
      )}
      {tab === 4 && (
        <div className="tabcontent">
          <h3>共享 DNS</h3>
          <p>
            修改后将同时更新 Xray 和 sing-box 的默认 DNS，保留 Xray
            分域规则。需要不同配置时，展开下方的内核专用设置。
          </p>
          <label>
            默认 DNS IP
            <input
              placeholder="留空使用系统解析"
              value={box.Resolver || ""}
              onChange={(e) => {
                const ip = e.target.value;
                setBox({ ...box, Resolver: ip });
                const extra = w.DNS.filter((d) => !!d.Domains);
                set({ ...w, DNS: ip ? [...extra, { Address: ip }] : extra });
              }}
            />
          </label>
          {(w.DNS.filter((d) => !d.Domains).length > 1 ||
            (w.DNS.find((d) => !d.Domains)?.Address || "") !==
              (box.Resolver || "")) && (
            <p className="hint">
              当前默认 DNS 不同。上方显示 sing-box
              的地址，修改会替换两侧的默认服务器列表。
            </p>
          )}
          <details>
            <summary>sing-box · DNS 策略</summary>
            <div className="netgrid">
              {bf.text("Resolver", "单独设置上游 IP", "留空使用系统解析")}
              {bf.select("DNSStrategy", "解析策略", {
                "": "默认",
                prefer_ipv4: "优先 IPv4",
                prefer_ipv6: "优先 IPv6",
                ipv4_only: "仅 IPv4",
                ipv6_only: "仅 IPv6",
              })}
            </div>
            <p>
              指定 IP 时使用 UDP 53。出站域名与接管的 DNS 请求共用此解析器。
            </p>
          </details>
          <details>
            <summary>Xray · DNS 服务器</summary>
            {f.select("DNSStrategy", "默认查询策略", dnsOptions)}
            {f.flag("DisableCache", "禁用 DNS 缓存")}
            {f.flag("DisableFallback", "关闭回退解析")}
            <label>
              Hosts · 每行一组映射
              <textarea
                value={w.Hosts || ""}
                placeholder="example.org=192.0.2.1"
                onChange={(e) => set({ ...w, Hosts: e.target.value })}
              />
            </label>
            <Rows<Resolver>
              title="DNS 服务器"
              items={w.DNS}
              set={(DNS) => set({ ...w, DNS })}
              empty={{ Address: "" }}
              summary={(d) => (
                <>
                  <b>{d.Address || "新服务器"}</b>
                  <span>{d.Domains || "所有域名"}</span>
                  <span>{d.Strategy || "继承默认"}</span>
                </>
              )}
              render={(d, h) => (
                <>
                  {h.text(
                    "Address",
                    "地址",
                    "IP、localhost 或 https://…/dns-query",
                  )}
                  {h.text("Port", "端口", "默认", "number")}
                  {h.text("Domains", "优先解析域名", "domain:example.org")}
                  {h.text("Expected", "期望 IP / CIDR")}
                  {h.select("Strategy", "查询策略", {
                    "": "继承默认",
                    UseIP: "UseIP",
                    UseIPv4: "UseIPv4",
                    UseIPv6: "UseIPv6",
                  })}
                  {h.flag("SkipFallback", "不参加回退解析")}
                </>
              )}
            />
            <p>
              需要主动解析域名时，请同时调整基础配置中的 Freedom 或路由策略。
            </p>
          </details>
        </div>
      )}
      {tab === 5 && (
        <div className="tabcontent">
          {
            <>
              <h3>连接策略</h3>
              <div className="netgrid">
                {f.text(
                  "Handshake",
                  "握手超时 · 秒",
                  "使用内核默认值",
                  "number",
                )}
                {f.text("Idle", "空闲超时 · 秒", "使用内核默认值", "number")}
              </div>
            </>
          }
          <details>
            <summary>查看网络草稿 · 凭据已隐藏</summary>
            <pre>
              {JSON.stringify(
                { ...address, Network: w, Box: box },
                (k, v) => (k === "Password" ? undefined : v),
                2,
              )}
            </pre>
          </details>
        </div>
      )}
      <footer>
        <button className="primary" disabled={busy}>
          <Check />
          {busy ? "正在校验…" : "保存网络配置"}
        </button>
      </footer>
    </form>
  );
}
