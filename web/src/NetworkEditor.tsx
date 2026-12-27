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
  core,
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
  boxMode,
  switchCore,
  state,
  save,
  busy,
}: {
  tab: number;
  boxMode: boolean;
  switchCore: (v: boolean) => void;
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
  const [xray, setXray] = useState<NetworkConfig>(() => ({
    ...c.Network,
    Rules: c.Network.Rules || [],
    DNS: c.Network.DNS || [],
    Outbounds: c.Network.Outbounds || [],
    Balancers: c.Network.Balancers || [],
  }));
  const [box, setBox] = useState<BoxConfig>(() => ({
    ...c.Box,
    Rules: c.Box.Rules || [],
    Outbounds: c.Box.Outbounds || [],
    Groups: c.Box.Groups || [],
  }));
  const w: NetworkConfig = boxMode
    ? {
        ...defaults(),
        Rules: box.Rules,
        Outbounds: box.Outbounds,
        Balancers: box.Groups,
      }
    : xray;
  const set = (
    next: NetworkConfig | ((old: NetworkConfig) => NetworkConfig),
  ) => {
    const v = typeof next === "function" ? next(w) : next;
    if (boxMode)
      setBox({
        ...box,
        Rules: v.Rules,
        Groups: v.Balancers,
        Outbounds: v.Outbounds,
      });
    else setXray(v);
  };
  const bf = fields(box, setBox);
  const f = fields(w, set),
    a = fields(address, addressSet);
  const outs = [
    "direct",
    "blocked",
    ...w.Outbounds.map((o) => o.Tag).filter(Boolean),
  ];
  const targets = [...outs, ...w.Balancers.map((b) => b.Tag).filter(Boolean)];
  const nodes = Object.fromEntries(
    c.Nodes.filter(
      (n) => core(n.Protocol) === (boxMode ? "sing-box" : "xray"),
    ).map((n) => [n.ID, n.Name]),
  );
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
        save({ ...address, Network: xray, Box: box });
      }}
    >
      <div className="coreswitch">
        {["Xray", "sing-box"].map((k, i) => (
          <button
            key={k}
            type="button"
            aria-pressed={boxMode === !!i}
            onClick={() => {
              switchCore(!!i);
              problem("");
            }}
          >
            {k}
          </button>
        ))}
      </div>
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
              {boxMode && i === 3 ? "策略组" : t}
            </button>
          );
        })}
      </div>
      <p>
        默认地址和监听 IP 由两个内核共用。其余设置只影响{" "}
        {boxMode ? "sing-box" : "Xray"}。切换内核保留草稿，保存时一起应用。
      </p>
      {tab === 0 && boxMode && (
        <>
          <details open>
            <summary>常规配置</summary>
            <div className="netgrid">
              {a.text("Address", "服务器地址", "客户端连接地址")}
              {a.text("Listen", "默认监听 IP", "0.0.0.0")}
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
            </div>
          </details>
          <details open>
            <summary>流量识别与阻断</summary>
            {bf.flag("Sniff", "嗅探连接协议与域名")}
            {bf.flag("BlockPrivate", "阻断私网目标 IP")}
            {bf.flag("HijackDNS", "将识别到的 DNS 请求交给内置解析器")}
            <p>
              需要协议匹配或 DNS 接管时自动启用嗅探，基础阻断优先于自定义规则。
            </p>
          </details>
        </>
      )}
      {tab === 0 && !boxMode && (
        <>
          <details open>
            <summary>常规配置</summary>
            <div className="netgrid">
              {a.text(
                "Address",
                "服务器地址",
                "用于 REALITY、WireGuard 和 Shadowsocks 等",
              )}
              {a.text("Listen", "默认监听 IP", "0.0.0.0")}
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
            <summary>统计与探测</summary>
            {f.flag("Stats", "采集入站和出站流量")}
            {f.text("MetricsPort", "本机统计端口", "39109", "number")}
            <p>
              开启统计或探测会在 127.0.0.1 开放 Xray
              指标，本机其他进程也可读取。计数在内核重启时归零。
            </p>
          </details>
          <details>
            <summary>日志</summary>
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
            <summary>基本路由</summary>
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
                  setXray(defaults());
                  addressSet({ Address: "", Listen: "0.0.0.0" });
                }
              }}
            >
              重置网络草稿
            </button>
          </details>
        </>
      )}
      {tab === 1 && (
        <>
          <p>
            自上而下匹配，第一条命中生效。多个值用逗号分隔。未匹配时使用{" "}
            {boxMode ? box.Final || "direct" : "direct"}。
          </p>
          {w.BlockPrivate && (
            <p className="hint">私网及本地 IP → blocked · 基本路由</p>
          )}
          {w.BlockBT && <p className="hint">bittorrent → blocked · 基本路由</p>}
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
                <span>{nodes[r.Inbound || ""] || "全部入站"}</span>
                <span className="tag">→ {r.Target}</span>
              </>
            )}
            render={(r, h) => (
              <>
                {h.text("Name", "备注")}
                {h.select(
                  "Network",
                  "网络",
                  boxMode ? ["", "tcp", "udp"] : ["", "tcp", "udp", "tcp,udp"],
                )}
                {h.text("Source", "来源 IP / CIDR")}
                {h.text("SourcePort", "来源端口", "1024-65535")}
                {h.text(
                  "Domain",
                  "目标域名",
                  boxMode
                    ? "domain:example.org,full:a.test"
                    : "geosite:cn 或 domain:example.org",
                )}
                {h.text(
                  "IP",
                  "目标 IP / CIDR",
                  boxMode ? "192.168.0.0/16" : "geoip:cn 或 192.168.0.0/16",
                )}
                {h.text("Port", "目标端口", "80,443,8000-9000")}
                {h.text("Protocol", "嗅探协议", "http,tls,quic,bittorrent")}
                {boxMode && (
                  <>
                    {h.text("Sets", "规则集 · 逗号分隔", "geoip-cn,geosite-cn")}
                    <p>
                      已下载：
                      {state.Maintenance.geo.Sets?.join("、") ||
                        "无，请先到设置下载"}
                    </p>
                  </>
                )}
                {h.select("Inbound", "入站", { "": "全部入站", ...nodes })}
                {h.select("Target", "出站 / 均衡组", targets)}
                {h.flag("Disabled", "停用规则")}
              </>
            )}
          />
        </>
      )}
      {tab === 2 && (
        <>
          {!boxMode && (
            <>
              {" "}
              <p>
                点击条目编辑。闪电按钮测试已保存的出站，需先在基础配置保存测试
                URL。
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
                        Outbounds: [...prev.Outbounds, out],
                      }));
                    } catch (err) {
                      problem((err as Error).message);
                    }
                  }}
                />
              </details>
            </>
          )}
          {["direct", "blocked"].map((t, i) => (
            <div className="netline builtin" key={t}>
              <b>{t}</b>
              <span className="tag">
                {boxMode
                  ? i
                    ? "reject"
                    : "direct"
                  : i
                    ? "blackhole"
                    : "freedom"}
              </span>
              {!boxMode && traffic(t)}
              {!boxMode && lightning(t)}
            </div>
          ))}
          <Rows<Outbound>
            title="出站"
            action={(o) => !boxMode && lightning(o.Tag)}
            items={w.Outbounds}
            set={(Outbounds) => set({ ...w, Outbounds })}
            empty={{ Tag: "", Protocol: "socks", Port: 1080 }}
            summary={(o) => (
              <>
                <b>{o.Tag || "新出站"}</b>
                <span className="tag">{o.Protocol}</span>
                <span>
                  {o.Address}:{o.Port}
                </span>
                {!boxMode && traffic(o.Tag)}
              </>
            )}
            render={(o, h, change) => (
              <>
                {h.text("Tag", "标签", "唯一标识，例如 relay-1")}
                <label>
                  出站协议
                  <select
                    value={o.Protocol}
                    onChange={(e) =>
                      change({
                        Tag: o.Tag,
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
                    ]
                      .filter((x) => !boxMode || x !== "wireguard")
                      .map((x) => (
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
                  修改标签、地址、端口或用户名后须重新输入凭据。重命名时请同步修改引用。
                </p>
              </>
            )}
          />
        </>
      )}
      {tab === 3 && boxMode && (
        <>
          <p>
            手动选择组默认使用首个成员。自动测速组每 3 分钟访问所填 HTTPS
            地址。添加后请在规则或默认出站中选择。
          </p>
          <Rows<Balancer>
            title="策略组"
            items={box.Groups}
            set={(Groups) => setBox({ ...box, Groups })}
            empty={{ Tag: "", Strategy: "selector", Members: "" }}
            summary={(g) => (
              <>
                <b>{g.Tag || "新策略组"}</b>
                <span className="tag">{g.Strategy}</span>
                {g.Members}
              </>
            )}
            render={(g, h, change) => (
              <>
                {h.text("Tag", "标签")}
                {h.select("Strategy", "策略", {
                  selector: "手动选择",
                  urltest: "自动测速",
                })}
                {g.Strategy === "urltest" &&
                  h.text("Fallback", "测试 URL", "https://…")}
                <div>
                  <label>成员 · 按勾选顺序</label>
                  {outs
                    .filter((x) => x !== "blocked")
                    .map((x) => {
                      const list = g.Members.split(",").filter(Boolean);
                      return (
                        <label className="check" key={x}>
                          <input
                            type="checkbox"
                            checked={list.includes(x)}
                            onChange={(e) =>
                              change({
                                ...g,
                                Members: (e.target.checked
                                  ? [...list, x]
                                  : list.filter((t) => t !== x)
                                ).join(","),
                              })
                            }
                          />
                          {x}
                          {list[0] === x && g.Strategy === "selector"
                            ? " · 默认"
                            : ""}
                        </label>
                      );
                    })}
                </div>
              </>
            )}
          />
        </>
      )}
      {tab === 3 && !boxMode && (
        <Rows<Balancer>
          title="均衡组"
          items={w.Balancers}
          set={(Balancers) => set({ ...w, Balancers })}
          empty={{ Tag: "", Members: "", Strategy: "random" }}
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
                random: "随机",
                roundRobin: "轮询",
                leastPing: "最低延迟 · 需开启测试",
              })}
              {h.select("Fallback", "备用出站 · 需开启测试", {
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
      )}
      {tab === 4 && boxMode && (
        <>
          <div className="netgrid">
            {bf.text("Resolver", "上游 DNS IP", "留空使用系统解析")}
            {bf.select("DNSStrategy", "解析策略", {
              "": "默认",
              prefer_ipv4: "优先 IPv4",
              prefer_ipv6: "优先 IPv6",
              ipv4_only: "仅 IPv4",
              ipv6_only: "仅 IPv6",
            })}
          </div>
          <p>指定 IP 时使用 UDP 53。出站域名与接管的 DNS 请求共用此解析器。</p>
        </>
      )}
      {tab === 4 && !boxMode && (
        <>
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
          <p>需要主动解析域名时，请同时调整基础配置中的 Freedom 或路由策略。</p>
        </>
      )}
      {tab === 5 && (
        <>
          {!boxMode && (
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
          )}
          {boxMode && (
            <button
              type="button"
              className="bad"
              onClick={() => {
                if (window.confirm("重置 sing-box 网络草稿？"))
                  setBox({ Rules: [], Groups: [], Outbounds: [] });
              }}
            >
              重置 sing-box 路由
            </button>
          )}
          <details>
            <summary>查看网络草稿 · 凭据已隐藏</summary>
            <pre>
              {JSON.stringify(
                { ...address, ...(boxMode ? box : w) },
                (k, v) => (k === "Password" ? undefined : v),
                2,
              )}
            </pre>
          </details>
        </>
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
