import { useState, useEffect, useRef, FormEvent } from "react";
import { createRoot } from "react-dom/client";
import {
  LayoutGrid,
  Boxes,
  Globe2,
  ShieldCheck,
  ScrollText,
  Settings,
  LogOut,
  Moon,
  Sun,
  Plus,
  ArrowRight,
  Menu,
  X,
  Search,
  Copy,
  Trash2,
  SquarePen,
  QrCode,
  ArrowDownLeft,
  ArrowUpRight,
  Cpu,
  MemoryStick,
  HardDrive,
  Activity,
  Server,
  ChevronRight,
  LockKeyhole,
  Eye,
  EyeOff,
  Check,
  RefreshCw,
  Shuffle,
  LoaderCircle,
  Terminal,
  Upload,
  Layers3,
  Network,
  Radio,
  Monitor,
} from "lucide-react";
import QR from "qrcode";
import {
  api,
  tls,
  udp,
  local,
  share,
  protocols,
  Node,
  Cert,
  Stats,
  State,
} from "./data";
import Updates from "./Updates";
import NetworkEditor from "./NetworkEditor";
import NodeOptions from "./NodeOptions";
import "./style.css";
const pages = ["概览", "节点", "网络", "证书", "日志", "设置"],
  icons = [LayoutGrid, Boxes, Globe2, ShieldCheck, ScrollText, Settings];
const subtitles = [
  "服务器状态与实时网络活动",
  "管理协议、端口与连接信息",
  "管理监听、路由、出站、负载均衡与 DNS",
  "统一管理面板与节点使用的 TLS 证书",
  "最近 100 条面板操作与运行事件",
  "面板信息与内核管理",
];
const blank: Node = {
  ID: "",
  Name: "",
  Protocol: "vless",
  Secret: "",
  Cert: "",
  Port: 0,
  Enabled: true,
  Transport: "tcp",
  Path: "/",
};
const emptyCert: Cert = { ID: "", Domain: "", PEM: "", Key: "", Expires: "" };
function Logo() {
  return (
    <div className="logo">
      <img src="/poly.svg" alt="" />
      Poly
    </div>
  );
}
function Login({ on }: { on: (s: State) => void }) {
  const [err, error] = useState(""),
    [show, toggle] = useState(false),
    [busy, wait] = useState(false);
  async function login(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    wait(true);
    try {
      on(await api("login", Object.fromEntries(new FormData(e.currentTarget))));
    } catch (e) {
      error(String((e as Error).message));
    } finally {
      wait(false);
    }
  }
  return (
    <div className="login">
      <form onSubmit={login} className="panel">
        <Logo />
        <h1>登录面板</h1>
        <p>使用服务器上的管理员凭据登录</p>
        <label>
          账号
          <input
            name="Username"
            defaultValue="admin"
            autoComplete="username"
            required
          />
        </label>
        <label>
          密码
          <div className="relative">
            <input
              autoFocus
              name="Password"
              type={show ? "text" : "password"}
              placeholder="输入管理员密码"
              autoComplete="current-password"
              required
            />
            <button
              type="button"
              aria-label="显示或隐藏密码"
              onClick={() => toggle(!show)}
            >
              {show ? <EyeOff /> : <Eye />}
            </button>
          </div>
        </label>
        {err && <p className="error">{err}</p>}
        <button disabled={busy} className="primary wide">
          {busy ? "正在验证" : "登录"} <ArrowRight />
        </button>
        <small>
          <LockKeyhole /> 单管理员 · Poly v0.1.4
        </small>
      </form>
    </div>
  );
}
function human(n?: number, rate = true) {
  if (n == null) return "—";
  let i = 0;
  while (n >= 1024 && i < 3) {
    n /= 1024;
    i++;
  }
  return (
    n.toFixed(i ? 1 : 0) + " " + ["B", "KB", "MB", "GB"][i] + (rate ? "/s" : "")
  );
}
function Chart({ samples }: { samples: Stats[] }) {
  const tail = samples.at(-1),
    max =
      Math.max(1024, ...samples.flatMap((s) => [s.Rx || 0, s.Tx || 0])) * 1.12;
  return (
    <section className="panel chart">
      <header>
        <h3>网络速率</h3>
        <small>
          <i className="dot" />每 3 秒刷新
        </small>
      </header>
      <div className="speeds">
        <span>
          <ArrowDownLeft />
          下载 <b>{human(tail?.Rx)}</b>
        </span>
        <span>
          <ArrowUpRight />
          上传 <b>{human(tail?.Tx)}</b>
        </span>
      </div>
      <div className="graph">
        {[1, 0.75, 0.5, 0.25, 0].map((x) => (
          <small key={x}>{human(x * max)}</small>
        ))}
        {tail?.Rx == null ? (
          <span className="center">
            {tail?.OS.startsWith("linux")
              ? "等待网络采样"
              : "网络采样仅在 Linux 服务器提供"}
          </span>
        ) : (
          <svg viewBox="0 0 600 150" preserveAspectRatio="none">
            {(["Rx", "Tx"] as const).map((k, i) => {
              const points = samples
                .map((s, j) =>
                  [
                    ((40 - samples.length + j) * 600) / 39,
                    150 - (146 * (s[k] || 0)) / max,
                  ].join(","),
                )
                .join(" ");
              const color = i ? "#14b8a6" : "#7460fc";
              return (
                <g key={k}>
                  <defs>
                    <linearGradient id={k} x1="0" x2="0" y1="0" y2="1">
                      <stop stopColor={color} stopOpacity=".23" />
                      <stop offset="1" stopColor={color} stopOpacity="0" />
                    </linearGradient>
                  </defs>
                  <polygon
                    points={
                      points +
                      " 600,150 " +
                      ((40 - samples.length) * 600) / 39 +
                      ",150"
                    }
                    fill={"url(#" + k + ")"}
                  />
                  <polyline
                    points={points}
                    stroke={color}
                    strokeWidth="2.5"
                    vectorEffect="non-scaling-stroke"
                    fill="none"
                    strokeLinejoin="round"
                  />
                </g>
              );
            })}
          </svg>
        )}
      </div>
      <div className="axis">
        <span>2 分钟前</span>
        <span>1 分钟前</span>
        <span>现在</span>
      </div>
    </section>
  );
}
function Kernels({ state }: { state: State }) {
  return (
    <section className="panel kernels">
      <h3>内核状态</h3>
      {Object.entries(state.Cores).map(([k, s]) => (
        <div className="row" key={k}>
          <div className={"badge " + (k === "xray" ? "" : "mint")}>
            {k === "xray" ? <Layers3 /> : <Boxes />}
          </div>
          <div>
            <b>{k === "xray" ? "Xray" : k}</b>
            <small>
              {
                state.Config.Nodes.filter(
                  (n) => state.Config.Assignment[n.Protocol] === k && n.Enabled,
                ).length
              }{" "}
              个已启用节点
            </small>
          </div>
          <span
            className={
              "status " + (s === "运行中" ? "on" : s === "异常" ? "bad" : "")
            }
          >
            {s}
          </span>
        </div>
      ))}
      <p className="hint">按需启动内核，停用最后一个节点后自动停止。</p>
    </section>
  );
}
function App() {
  const [s, set] = useState<State | null>(),
    [page, go] = useState(0),
    [dark, theme] = useState(
      localStorage.theme === "dark" ||
        (!localStorage.theme &&
          matchMedia("(prefers-color-scheme: dark)").matches),
    ),
    [menu, open] = useState(false);

  const [networkTab, setNetworkTab] = useState(0);
  const [dialog, modal] = useState(""),
    [node, edit] = useState(blank),
    [cert, fill] = useState(emptyCert),
    [query, search] = useState(""),
    [error, fail] = useState(""),
    [busy, wait] = useState(false),
    [toast, tell] = useState(""),
    [link, exported] = useState(""),
    [qr, image] = useState(""),
    [online, connect] = useState(true),
    [samples, history] = useState<Stats[]>([]);
  const ref = useRef<HTMLDialogElement>(null);
  const portRequest = useRef(0);
  const [picking, pick] = useState(false);
  const [generating, setGenerating] = useState(false);
  function cancelPick() {
    portRequest.current++;
    pick(false);
  }
  function update(data: State) {
    set((prev) =>
      prev && prev.Config.Revision > data.Config.Revision ? prev : data,
    );
    connect(true);
    history((h) =>
      h.at(-1)?.Time === data.Stats.Time ? h : [...h, data.Stats].slice(-40),
    );
  }
  useEffect(() => {
    document.documentElement.dataset.theme = dark ? "dark" : "light";
    localStorage.theme = dark ? "dark" : "light";
  }, [dark]);
  useEffect(() => {
    const expire = () => {
      set(null);
      modal("");
      edit(blank);
      fill(emptyCert);
      fail("");
      history([]);
      exported("");
      image("");
    };
    window.addEventListener("expired", expire);
    api("state").then(update).catch(expire);
    return () => window.removeEventListener("expired", expire);
  }, []);
  useEffect(() => {
    if (!s) return;
    const timer = setInterval(() => {
      if (!document.hidden && !busy && !dialog)
        api("state")
          .then(update)
          .catch(() => connect(false));
    }, 3000);
    return () => clearInterval(timer);
  }, [!!s, busy, dialog]);
  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(() => tell(""), 2600);
    return () => clearTimeout(t);
  }, [toast]);
  useEffect(() => {
    if (dialog) ref.current?.showModal();
    else ref.current?.close();
  }, [dialog]);
  if (s === undefined)
    return (
      <div className="login">
        <Logo />
      </div>
    );
  if (!s) return <Login on={update} />;
  const { Config: c, Stats: m } = s;
  const count = c.Nodes.filter(
    (n) => n.Enabled && s.Cores[c.Assignment[n.Protocol]] === "运行中",
  ).length;
  const filtered = c.Nodes.filter((n) =>
    [
      n.Name,
      protocols[n.Protocol],
      n.Port,
      n.Security,
      n.Transport,
      n.SNI,
      n.Address,
    ]
      .join(" ")
      .toLowerCase()
      .includes(query.toLowerCase()),
  );
  function show(name: string) {
    cancelPick();
    setGenerating(false);
    fail("");
    modal(name);
  }
  function nav(i: number) {
    show("");
    go(i);
    open(false);
    search("");
    window.scrollTo(0, 0);
  }
  async function change(Action: string, body: object = {}, next = false) {
    wait(true);
    fail("");
    try {
      const resp: State = await api("change", {
        Revision: c.Revision,
        Action,
        ...body,
      });
      update(resp);
      show("");
      tell("已保存");
      if (next) {
        const n = node.ID
          ? resp.Config.Nodes.find((n) => n.ID === node.ID)
          : resp.Config.Nodes.at(-1);
        if (
          n?.Enabled &&
          n.Protocol !== "tunnel" &&
          (n.Address || resp.AutoAddress || n.Cert || local(n.Protocol))
        )
          await output(n);
      }
    } catch (e) {
      fail((e as Error).message);
      requestAnimationFrame(() =>
        document
          .querySelector('[role="alert"],.error')
          ?.scrollIntoView({ block: "nearest" }),
      );
    } finally {
      wait(false);
    }
  }
  async function randomPort(n: Node) {
    const request = ++portRequest.current;
    pick(true);
    fail("");
    try {
      const Port = await api("port", {
        Node: { Protocol: n.Protocol, Port: n.Port, PortEnd: n.PortEnd },
      });
      if (request === portRequest.current)
        edit((old) => ({
          ...old,
          Port,
          PortEnd:
            old.Protocol === "tunnel" && old.PortEnd
              ? Port + old.PortEnd - old.Port
              : 0,
        }));
    } catch (e) {
      if (request === portRequest.current) fail((e as Error).message);
    } finally {
      if (request === portRequest.current) pick(false);
    }
  }
  function editor(n?: Node) {
    const fresh = { ...blank, Cert: c.Certs[0]?.ID || "" };
    edit(n || fresh);
    show("node");
    if (!n) void randomPort(fresh);
  }
  async function output(n: Node) {
    try {
      const v = await api("export", { ID: n.ID });
      const text = share(v.Node, v.Host);
      exported(text);
      image(
        local(n.Protocol)
          ? ""
          : await QR.toDataURL(text, { width: 320, margin: 2 }),
      );
      edit(n);
      show("share");
    } catch (e) {
      fail((e as Error).message);
    }
  }
  function add() {
    return (
      <button className="primary" onClick={() => editor()}>
        <Plus />
        新建节点
      </button>
    );
  }
  const p = node.Protocol;
  function patch(part: Partial<Node>) {
    edit((prev) => ({ ...prev, ...part }));
  }
  const confirm = (title: string, description: string, fn: () => void) => (
    <>
      <h2>{title}</h2>
      <p>{description}</p>
      <footer>
        <button type="button" onClick={() => show("")}>
          取消
        </button>
        <button disabled={busy} className="danger" onClick={fn}>
          确认删除
        </button>
      </footer>
    </>
  );
  const list = (
    <section className="panel list">
      <header>
        <h3>
          {page ? "全部节点" : "节点概览"} <em>{c.Nodes.length}</em>
        </h3>
        {page ? (
          <div className="search">
            <Search />
            <input
              placeholder="搜索名称、协议、端口"
              value={query}
              onChange={(e) => search(e.target.value)}
            />
          </div>
        ) : (
          <button className="ghost" onClick={() => nav(1)}>
            查看全部
            <ChevronRight />
          </button>
        )}
      </header>
      {filtered.length === 0 ? (
        <div className="empty">
          <div className="badge">
            <Network />
          </div>
          <h3>{query ? "未找到匹配的节点" : "创建第一个节点"}</h3>
          <p>
            {query
              ? "请尝试其他关键词"
              : "选择协议，Poly 会自动生成认证信息并匹配内核。"}
          </p>
          {!query && (
            <button onClick={() => editor()}>
              <Plus />
              新建节点
            </button>
          )}
        </div>
      ) : (
        <div className="table">
          {filtered.slice(0, page ? undefined : 5).map((n) => (
            <div className="entry" key={n.ID}>
              <button
                className={"switch " + (n.Enabled ? "active" : "")}
                aria-label={n.Enabled ? "停用" : "启用"}
                disabled={busy}
                onClick={() => change("toggle", { ID: n.ID })}
              />
              <div className="grow">
                <b>{n.Name}</b>
                <small>
                  {c.Assignment[n.Protocol]} ·{" "}
                  {n.Enabled ? s.Cores[c.Assignment[n.Protocol]] : "已停用"}
                </small>
                {s.Report?.Stats?.Inbound?.[n.ID] && (
                  <small>
                    ↑ {human(s.Report.Stats.Inbound[n.ID].Uplink, false)} · ↓{" "}
                    {human(s.Report.Stats.Inbound[n.ID].Downlink, false)}
                  </small>
                )}
              </div>
              <span className="tag">{protocols[n.Protocol]}</span>
              <span className="mono">
                {n.Port}
                {n.PortEnd ? "–" + n.PortEnd : ""} / {n.Transport.toUpperCase()}
                {n.Protocol === "tunnel" && (
                  <>
                    {" "}
                    → {n.Destination}:{n.DestinationPort}
                    {n.PortEnd
                      ? "–" + (n.DestinationPort! + n.PortEnd - n.Port)
                      : ""}
                  </>
                )}
                {n.Security === "reality"
                  ? " · REALITY"
                  : n.Cert
                    ? " · TLS"
                    : ""}
              </span>
              <div className="actions">
                {n.Protocol !== "tunnel" && (
                  <button title="导出" onClick={() => output(n)}>
                    <QrCode />
                  </button>
                )}
                <button title="编辑" onClick={() => editor(n)}>
                  <SquarePen />
                </button>
                <button
                  title="删除"
                  onClick={() => {
                    edit(n);
                    show("delete");
                  }}
                >
                  <Trash2 />
                </button>
              </div>
            </div>
          ))}
        </div>
      )}
    </section>
  );
  return (
    <>
      <div className="mobile">
        <Logo />
        <button onClick={() => open(!menu)} aria-label="打开导航">
          <Menu />
        </button>
      </div>
      {menu && <div className="backdrop" onClick={() => open(false)} />}
      <aside className={menu ? "visible" : ""}>
        <Logo />
        <div className="section">工作区</div>
        {pages.map((title, i) => {
          const Icon = icons[i];
          return (
            <div key={title}>
              {i === 4 && <div className="section">系统</div>}
              <button
                className={page === i ? "selected" : ""}
                onClick={() => nav(i)}
              >
                <Icon />
                {title}
                {i === 1 && <em>{c.Nodes.length}</em>}
              </button>
            </div>
          );
        })}
        <div className="bottom">
          <button onClick={() => theme(!dark)}>
            {dark ? <Sun /> : <Moon />}
            {dark ? "浅色模式" : "深色模式"}
          </button>
          <div className="account">
            <span>A</span>
            <div>
              <b>admin</b>
              <small>Poly v{s.Version}</small>
            </div>
            <button
              title="退出登录"
              onClick={async () => {
                try {
                  await api("logout");
                  location.reload();
                } catch {
                  fail("退出失败，请检查连接");
                }
              }}
            >
              <LogOut />
            </button>
          </div>
        </div>
      </aside>
      <main aria-busy={busy}>
        <div className="wrap" key={page}>
          <div className="top">
            <div>
              <h1>{pages[page]}</h1>
              <p>{subtitles[page]}</p>
            </div>
            {page <= 1 ? (
              add()
            ) : page === 3 ? (
              <button
                className="primary"
                onClick={() => {
                  fill(emptyCert);
                  show("cert");
                }}
              >
                <Upload />
                导入证书
              </button>
            ) : (
              <div className="server">
                <Server />
                {m.Host}
              </div>
            )}
          </div>
          {!online && <p className="error">连接已中断，正在重试…</p>}
          {error && !dialog && (
            <p className="error">
              {error}
              <button className="ghost" onClick={() => fail("")}>
                <X />
              </button>
            </p>
          )}
          {page === 0 && (
            <>
              <div className="metrics">
                {[m.CPU, m.Memory, m.Disk, count].map((val, i) => {
                  const Icon = [Cpu, MemoryStick, HardDrive, Radio][i];
                  return (
                    <div key={i} className="panel stat">
                      <header>
                        {
                          [
                            "CPU 使用率",
                            "内存使用率",
                            "磁盘占用",
                            "运行中节点",
                          ][i]
                        }
                        <Icon />
                      </header>
                      <strong>
                        {val == null ? "—" : i === 3 ? val : val.toFixed(1)}
                        <small>
                          {i === 3
                            ? " / " + c.Nodes.length
                            : val != null
                              ? " %"
                              : ""}
                        </small>
                      </strong>
                      <div className="bar">
                        <i
                          style={{
                            width:
                              (i === 3
                                ? (count / Math.max(c.Nodes.length, 1)) * 100
                                : val || 0) + "%",
                          }}
                        />
                      </div>
                    </div>
                  );
                })}
              </div>
              <div className="pair">
                <Chart samples={samples} />
                <Kernels state={s} />
              </div>
            </>
          )}
          {page <= 1 && list}
          {page === 2 && (
            <NetworkEditor
              tab={networkTab}
              go={setNetworkTab}
              key={c.Revision}
              state={s}
              busy={busy}
              save={(body) => change("network", body)}
            />
          )}
          {page === 3 && (
            <section className="panel">
              <h3>证书库</h3>
              <p>
                面板 HTTPS · {c.Certs.find((t) => t.Panel)?.Domain || "未启用"}
                。更换面板域名后，已签发的自动证书仍独立续期。
              </p>
              {c.Certs.length === 0 && (
                <div className="empty">
                  <div className="badge">
                    <ShieldCheck />
                  </div>
                  <h3>还没有证书</h3>
                  <p>导入 PEM 证书链和对应私钥，可在多个节点间复用。</p>
                  <button
                    onClick={() => {
                      fill(emptyCert);
                      show("cert");
                    }}
                  >
                    导入证书
                  </button>
                </div>
              )}
              {c.Certs.map((t) => (
                <div className="row" key={t.ID}>
                  <ShieldCheck />
                  <div className="grow">
                    <b>{t.Domain}</b>{" "}
                    {t.Panel && <span className="tag">面板使用中</span>}
                    <small>
                      {t.Auto
                        ? "Let’s Encrypt · 自动续期"
                        : t.Managed
                          ? "命令行导入 · 手动更新"
                          : "网页导入 · 手动更新"}
                    </small>
                    <small>
                      {new Date(t.Expires).toLocaleDateString()} 到期 ·{" "}
                      {c.Nodes.filter((n) => n.Cert === t.ID)
                        .map((n) => n.Name)
                        .join("、") || "未关联节点"}
                    </small>
                  </div>
                  {!t.Managed && (
                    <button
                      onClick={() => {
                        fill(t);
                        show("cert");
                      }}
                    >
                      替换
                    </button>
                  )}
                  <button
                    disabled={t.Panel || c.Nodes.some((n) => n.Cert === t.ID)}
                    title={
                      t.Panel || c.Nodes.some((n) => n.Cert === t.ID)
                        ? "请先解除面板或节点引用"
                        : "删除证书"
                    }
                    onClick={() => {
                      fill(t);
                      show("remove");
                    }}
                  >
                    <Trash2 />
                  </button>
                </div>
              ))}
            </section>
          )}
          {page === 4 && (
            <section className="panel">
              <h3>
                <Activity />
                操作记录
              </h3>
              {s.Events.map((v, i) => (
                <div className="row log" key={i}>
                  <small>{new Date(v.Time).toLocaleString()}</small>
                  {v.Message}
                </div>
              ))}
            </section>
          )}
          {page === 5 && (
            <>
              {" "}
              <div className="pair">
                <section className="panel">
                  <h3>
                    <Monitor />
                    服务器信息
                  </h3>
                  {Object.entries({
                    主机名: m.Host,
                    运行环境: m.OS,
                    面板版本: "v" + s.Version,
                    面板地址: s.Panel,
                    默认连接地址: s.AutoAddress || "尚未获取",
                  }).map(([k, v]) => (
                    <div key={k} className="row">
                      {k}
                      <b>{v}</b>
                    </div>
                  ))}
                  <p className="hint">
                    <Terminal />
                    在服务器输入 poly 可重置密码、修改端口或配置 HTTPS。
                  </p>
                  <button disabled={busy} onClick={() => change("retry")}>
                    <RefreshCw />
                    重新检查并启动异常内核
                  </button>
                </section>
                <Kernels state={s} />
              </div>
              <Assignments
                key={c.Revision}
                state={s}
                busy={busy}
                apply={(Assignment) => change("assign", { Assignment })}
              />
              <Updates
                data={s.Maintenance}
                refresh={async () => update(await api("state"))}
              />
            </>
          )}
        </div>
      </main>
      <dialog
        ref={ref}
        onCancel={(e) => {
          e.preventDefault();
          if (!busy) show("");
        }}
      >
        <button
          className="close ghost"
          disabled={busy}
          aria-label="关闭"
          onClick={() => show("")}
        >
          <X />
        </button>
        {dialog === "node" && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (generating || picking || busy) return;
              change(
                "save",
                {
                  Node: node,
                  ID: node.ID,
                  Rotate: node.Rotate,
                  ClearObfs: node.ClearObfs,
                },
                true,
              );
            }}
          >
            <h2>{node.ID ? "编辑" : "新建"}节点</h2>
            <p>
              由 {c.Assignment[p]} 管理
              {p === "tunnel" ? " · dokodemo-door" : ""}
            </p>
            <label>协议</label>
            <div className="protocols">
              {Object.entries(protocols).map(([key, name]) => (
                <button
                  type="button"
                  key={key}
                  disabled={generating || busy}
                  className={key === p ? "picked" : ""}
                  onClick={() => {
                    if (key !== p)
                      edit({
                        ...blank,
                        ID: node.ID,
                        Name: node.Name,
                        Address: key === "naive" ? "" : node.Address,
                        Listen: node.Listen,
                        Protocol: key,
                        Port: node.Port,
                        Secret: "",
                        Transport: "tcp",
                        Enabled: node.Enabled,
                        Cert: tls(key) ? c.Certs[0]?.ID || "" : "",
                      });
                  }}
                >
                  {name}
                </button>
              ))}
            </div>
            <div className="fields">
              <label>
                节点名称
                <input
                  placeholder="自动命名"
                  value={node.Name}
                  onChange={(e) => patch({ Name: e.target.value })}
                />
              </label>
              <div className="genfield">
                <label htmlFor="node-port">
                  {p === "tunnel" ? "监听起始端口" : "端口 · "}
                  {p === "tunnel"
                    ? ""
                    : udp(p)
                      ? "UDP"
                      : !local(p) && !tls(p)
                        ? "TCP + UDP"
                        : "TCP"}
                </label>
                <div className="genrow">
                  <input
                    id="node-port"
                    placeholder={picking ? "选择中…" : "端口"}
                    required
                    type="number"
                    min="1"
                    max="65535"
                    value={node.Port || ""}
                    onChange={(e) => {
                      cancelPick();
                      patch({ Port: +e.target.value });
                    }}
                  />
                  <button
                    type="button"
                    className="gen"
                    title="随机端口"
                    aria-label="随机端口"
                    disabled={picking || busy}
                    onClick={() => randomPort(node)}
                  >
                    {picking ? <LoaderCircle className="spin" /> : <Shuffle />}
                  </button>
                </div>
              </div>
            </div>
            <NodeOptions
              key={p}
              onGenerating={setGenerating}
              node={node}
              config={c}
              autoAddress={s.AutoAddress}
              patch={patch}
            />
            <footer>
              <button type="button" onClick={() => show("")}>
                取消
              </button>
              <button
                className="primary"
                disabled={busy || picking || generating}
              >
                {busy && <LoaderCircle className="spin" />}
                {busy ? "正在校验…" : "保存"}
              </button>
            </footer>
          </form>
        )}
        {dialog === "cert" && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              change("certificate", { Cert: cert, ID: cert.ID });
            }}
          >
            <h2>{cert.ID ? "替换" : "导入"}证书</h2>
            <label>
              节点域名
              <input
                required
                readOnly={!!cert.ID}
                placeholder="example.com"
                value={cert.Domain}
                onChange={(e) => fill({ ...cert, Domain: e.target.value })}
              />
            </label>
            {(["PEM", "Key"] as const).map((k) => (
              <label key={k}>
                {k === "PEM" ? "完整证书链" : "私钥"} · PEM
                <input
                  type="file"
                  accept=".pem,.crt,.key,.cer"
                  onChange={async (e) => {
                    const f = e.target.files?.[0];
                    if (f) {
                      const text = await f.text();
                      fill((v) => ({ ...v, [k]: text }));
                    }
                  }}
                />
                <textarea
                  required
                  placeholder="选择文件或粘贴内容"
                  rows={4}
                  value={cert[k]}
                  onChange={(e) => fill({ ...cert, [k]: e.target.value })}
                />
              </label>
            ))}
            <footer>
              <button disabled={busy} className="primary">
                验证并保存
              </button>
            </footer>
          </form>
        )}
        {dialog === "delete" &&
          confirm("删除节点", "将移除 " + node.Name + " 及其认证配置。", () =>
            change("delete", { ID: node.ID }),
          )}
        {dialog === "remove" &&
          confirm("删除证书", "将移除 " + cert.Domain + " 的证书和私钥。", () =>
            change("removeCert", { ID: cert.ID }),
          )}
        {dialog === "share" && (
          <>
            <h2>导出节点</h2>
            <p>
              {node.Name} · {node.Enabled ? "已启用" : "已停用"}
            </p>
            {qr && <img className="qr" src={qr} alt="节点二维码" />}
            <textarea
              rows={4}
              readOnly
              value={link}
              onFocus={(e) => e.currentTarget.select()}
            />
            <button
              className="primary wide"
              onClick={async () => {
                try {
                  await navigator.clipboard.writeText(link);
                  show("");
                  tell("已复制");
                } catch {
                  fail("请选中文本并手动复制");
                }
              }}
            >
              <Copy />
              复制{qr ? "链接" : "参数"}
            </button>
          </>
        )}
        {error && dialog && (
          <p role="alert" className="error">
            {error}
          </p>
        )}
      </dialog>
      {toast && !dialog && (
        <div className="toast">
          <Check />
          {toast}
        </div>
      )}
    </>
  );
}
createRoot(document.getElementById("root")!).render(<App />);

function Assignments({
  state,
  busy,
  apply,
}: {
  state: State;
  busy: boolean;
  apply: (v: Record<string, string>) => void;
}) {
  const { Assignment, Nodes } = state.Config;
  const [draft, setDraft] = useState(Assignment);
  const modified = Object.keys(draft).filter((p) => draft[p] !== Assignment[p]);
  const affected = Nodes.filter((n) => modified.includes(n.Protocol));
  return (
    <section className="panel assignments">
      <h3>协议分配</h3>
      <p>
        每种入站协议由一个内核运行。修改将一起迁移该协议的所有节点。若有参数或路由不兼容，全部保留原配置。
      </p>
      <div className="assigngrid">
        {Object.entries(protocols).map(([p, name]) => {
          const choices = state.Choices[p] || [];
          return (
            <label key={p}>
              {name} · {Nodes.filter((n) => n.Protocol === p).length} 个节点
              <select
                aria-label={name + " 内核"}
                disabled={busy || choices.length < 2}
                value={draft[p]}
                onChange={(e) => setDraft({ ...draft, [p]: e.target.value })}
              >
                {choices.map((k) => (
                  <option
                    key={k}
                    value={k}
                    disabled={state.Cores[k] === "未安装"}
                  >
                    {k === "xray" ? "Xray" : k}
                    {state.Cores[k] === "未安装" ? " · 未安装" : ""}
                  </option>
                ))}
              </select>
            </label>
          );
        })}
      </div>
      <footer>
        {affected.length > 0 && (
          <p>
            将迁移 {affected.map((n) => n.Name).join("、")}
            。相关内核会短暂重启。
          </p>
        )}
        <button
          className="primary"
          disabled={busy || !modified.length}
          onClick={() => apply(draft)}
        >
          检查并应用分配
        </button>
      </footer>
    </section>
  );
}
