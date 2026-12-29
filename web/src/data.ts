export function realityTarget(sni = "") {
  const first = sni.split(/[,，\s]+/).find(Boolean);
  return first ? first + ":443" : "";
}
export const protocols: Record<string, string> = {
  vless: "VLESS",
  vmess: "VMess",
  trojan: "Trojan",
  wireguard: "WireGuard",
  naive: "Naive",
  hysteria: "Hysteria",
  shadowsocks: "Shadowsocks",
  ss2022: "SS 2022",
  hysteria2: "Hysteria2",
  tuic: "TUIC v5",
  anytls: "AnyTLS",
  socks: "SOCKS5",
  http: "HTTP",
  mixed: "Mixed",
  tunnel: "Tunnel",
};
export const stream = (p: string) => ["vless", "vmess", "trojan"].includes(p);
export const local = (p: string) => ["socks", "http", "mixed"].includes(p);
export const tls = (p: string) =>
  !local(p) &&
  p !== "tunnel" &&
  !["ss2022", "shadowsocks", "wireguard"].includes(p);
export const udp = (p: string) =>
  ["tuic", "hysteria2", "hysteria", "wireguard"].includes(p);
export type Node = {
  Destination?: string;
  PortEnd?: number;
  DestinationPort?: number;
  DestinationEnd?: number;
  Address?: string;
  Listen?: string;
  Security?: string;
  Host?: string;
  SNI?: string;
  Target?: string;
  PrivateKey?: string;
  PublicKey?: string;
  ShortID?: string;
  Fingerprint?: string;
  Flow?: string;
  Mode?: string;
  ALPN?: string;
  TLSMin?: string;
  TLSMax?: string;
  RejectUnknown?: boolean;
  KeepAlive?: number;
  Method?: string;
  Username?: string;
  Congestion?: string;
  Obfs?: string;
  ClientID?: string;
  PeerIP?: string;
  Up?: number;
  Down?: number;
  MTU?: number;
  Sniff?: boolean;
  RouteOnly?: boolean;
  FastOpen?: boolean;
  Rotate?: boolean;
  ClearObfs?: boolean;
  HasObfs?: boolean;
  ID: string;
  Name: string;
  Protocol: string;
  Port: number;
  Secret: string;
  Transport: string;
  Path: string;
  Cert: string;
  Enabled: boolean;
};
export type Cert = {
  Managed?: boolean;
  Auto?: boolean;
  Panel?: boolean;
  ID: string;
  Domain: string;
  Expires: string;
  PEM: string;
  Key: string;
};
export type Stats = {
  OS: string;
  Host: string;
  Time: string;
  CPU?: number;
  Memory?: number;
  Disk?: number;
  Rx?: number;
  Tx?: number;
};
export type Rule = {
  Scope?: string;
  Exclude?: string[];
  Sets?: string;
  Name?: string;
  Source?: string;
  Network?: string;
  Domain?: string;
  IP?: string;
  Port?: string;
  Protocol?: string;
  Inbound?: string;
  Target: string;
  SourcePort?: string;
  Disabled?: boolean;
};
export type Outbound = {
  Scope?: string;
  Security?: string;
  Flow?: string;
  ShortID?: string;
  Fingerprint?: string;
  Tag: string;
  Protocol: string;
  Address?: string;
  Username?: string;
  Password?: string;
  Method?: string;
  PublicKey?: string;
  LocalIP?: string;
  SNI?: string;
  Port?: number;
};
export type Balancer = {
  Tag: string;
  Members: string;
  Strategy: string;
  Fallback?: string;
};
export type Resolver = {
  Address: string;
  Domains?: string;
  Strategy?: string;
  Expected?: string;
  Port?: number;
  SkipFallback?: boolean;
};
export type NetworkConfig = {
  Freedom?: string;
  Strategy?: string;
  Log?: string;
  ProbeURL?: string;
  DNSStrategy?: string;
  Hosts?: string;
  Stats?: boolean;
  BlockPrivate?: boolean;
  BlockBT?: boolean;
  Sniff?: boolean;
  DisableCache?: boolean;
  DisableFallback?: boolean;
  Access?: boolean;
  MetricsPort?: number;
  Interval?: number;
  Idle?: number;
  Handshake?: number;
  Rules: Rule[];
  Outbounds: Outbound[];
  Balancers: Balancer[];
  DNS: Resolver[];
};
export type BoxConfig = {
  Final?: string;
  Resolver?: string;
  DNSStrategy?: string;
  Log?: string;
  Sniff?: boolean;
  BlockPrivate?: boolean;
  HijackDNS?: boolean;
  Rules: Rule[];
  Outbounds: Outbound[];
  Groups: Balancer[];
};
export type Installed = {
  Version: string;
  Previous: string;
  CanRollback?: boolean;
  Enabled?: boolean;
  Message?: string;
};
export type Maintenance = {
  panel: Installed;
  xray: Installed;
  "sing-box": Installed;
  geo: {
    Version: string;
    Sets: string[];
    Auto: boolean;
    Hours: number;
    Checked: string;
    Installed: string;
    Error: string;
  };
  job: { Target: string; Busy: boolean; Failed: boolean; Message: string };
};
export type State = {
  Choices: Record<string, string[]>;
  AutoAddress: string;
  Maintenance: Maintenance;

  Report?: {
    Stats?: {
      Inbound?: Record<string, { Uplink: number; Downlink: number }>;
      Outbound?: Record<string, { Uplink: number; Downlink: number }>;
    };
    Observatory?: Record<string, { Alive: boolean; Delay: number }>;
  };

  Config: {
    Assignment: Record<string, string>;
    Policy: { Rules: Rule[]; Outbounds: Outbound[]; Groups: Balancer[] };
    Network: NetworkConfig;
    Box: BoxConfig;
    Revision: number;
    Address: string;
    Listen: string;
    Nodes: Node[];
    Certs: Cert[];
  };
  Cores: Record<string, string>;
  Events: { Time: string; Message: string }[];
  Panel: string;
  Stats: Stats;
  Version: string;
};
export async function api(path: string, data: object = {}) {
  const r = await fetch("/api/" + path, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Poly": "1" },
    body: JSON.stringify(data),
  });
  const result = await r.json();
  if (!r.ok) {
    if (r.status === 401 && path !== "login")
      window.dispatchEvent(new Event("expired"));
    throw Error(result.error);
  }
  return result;
}
const b64 = (s: string) =>
  btoa(
    Array.from(new TextEncoder().encode(s), (x) => String.fromCharCode(x)).join(
      "",
    ),
  );
export function share(n: Node, host: string) {
  const p = n.Protocol,
    server = (host.includes(":") ? "[" + host + "]" : host) + ":" + n.Port,
    name = "#" + encodeURIComponent(n.Name),
    auth = encodeURIComponent(n.Secret);
  if (local(p))
    return JSON.stringify(
      {
        protocol: p,
        server: host,
        port: n.Port,
        username: n.Username || "poly",
        password: n.Secret,
      },
      null,
      2,
    );
  if (p === "wireguard")
    return [
      "[Interface]",
      "PrivateKey = " + n.Secret,
      "Address = " + n.PeerIP + "/32",
      "MTU = " + n.MTU,
      "",
      "[Peer]",
      "PublicKey = " + n.PublicKey,
      "Endpoint = " + server,
      "AllowedIPs = 0.0.0.0/0",
      "PersistentKeepalive = 25",
    ].join("\n");
  if (p === "naive")
    return (
      "naive+https://" +
      encodeURIComponent(n.Username || "poly") +
      ":" +
      auth +
      "@" +
      server +
      name
    );
  const security = n.Security || "tls",
    sni = n.SNI?.split(",")[0] || host,
    sid = n.ShortID?.split(",")[0],
    alpn = n.ALPN?.split(/[,，\s]+/).join(",");
  if (p === "hysteria")
    return (
      "hysteria://" +
      server +
      "?" +
      new URLSearchParams({
        auth: n.Secret,
        peer: sni,
        upmbps: String(n.Up),
        downmbps: String(n.Down),
        alpn: alpn || "h3",
      }) +
      name
    );
  if (!tls(p))
    return (
      "ss://" +
      b64(
        (n.Method ||
          (p === "ss2022" ? "2022-blake3-aes-128-gcm" : "aes-128-gcm")) +
          ":" +
          n.Secret,
      )
        .replaceAll("+", "-")
        .replaceAll("/", "_")
        .replace(/=+$/, "") +
      "@" +
      server +
      name
    );
  if (p === "vmess")
    return (
      "vmess://" +
      b64(
        JSON.stringify({
          v: "2",
          ps: n.Name,
          add: host,
          port: String(n.Port),
          id: n.Secret,
          aid: "0",
          scy: "auto",
          net: n.Transport,
          type: "none",
          host: n.Host || host,
          path: n.Path,
          tls: security === "none" ? "" : security,
          sni: security === "none" ? "" : sni,
          ...(security === "reality"
            ? { pbk: n.PublicKey, sid, fp: n.Fingerprint }
            : {}),
          ...(n.Transport === "xhttp" ? { mode: n.Mode } : {}),
          ...(alpn ? { alpn } : {}),
        }),
      )
    );
  const params = new URLSearchParams();
  if (security !== "none") params.set("sni", sni);
  if (alpn && security === "tls") params.set("alpn", alpn);
  if (stream(p)) {
    params.set("security", security);
    params.set("type", n.Transport);
    if (p === "vless") params.set("encryption", "none");
    if (n.Flow) params.set("flow", n.Flow);
    if (n.Fingerprint && security !== "none") params.set("fp", n.Fingerprint);
    if (security === "reality") {
      params.set("pbk", n.PublicKey!);
      params.set("sid", sid!);
    }
    if (["ws", "httpupgrade", "xhttp"].includes(n.Transport)) {
      params.set("path", n.Path);
      if (n.Host || n.Transport === "ws") params.set("host", n.Host || sni);
      if (n.Transport === "xhttp") params.set("mode", n.Mode || "auto");
    }
    if (n.Transport === "grpc") {
      params.set("serviceName", n.Path);
      if (n.Host) params.set("authority", n.Host);
    }
  }
  if (p === "tuic") {
    params.set("alpn", alpn || "h3");
    params.set("congestion_control", n.Congestion || "cubic");
  }
  if (p === "hysteria2" && n.Obfs) {
    params.set("obfs", "salamander");
    params.set("obfs-password", n.Obfs);
  }
  return (
    p +
    "://" +
    (p === "tuic" ? (n.ClientID || n.ID) + ":" : "") +
    auth +
    "@" +
    server +
    "?" +
    params +
    name
  );
}

// Import only a single peer. Never run interface hooks from imported files.
export function parseWireGuard(input: string, tag: string): Outbound {
  const fields = new Map<string, string>();
  let section = "",
    peers = 0;
  for (const row of input.split(/\r?\n/)) {
    const line = row.split("#")[0].trim();
    if (!line) continue;
    if (line.startsWith("[")) {
      section = line.toLowerCase();
      if (section === "[peer]") peers++;
      continue;
    }
    const i = line.indexOf("=");
    if (i < 1) throw Error("无法解析 WireGuard 配置行");
    const k = section + line.slice(0, i).trim().toLowerCase();
    const v = line.slice(i + 1).trim();
    if (k === "[peer]presharedkey" || k === "[peer]reserved")
      throw Error("该配置需要额外的预共享密钥或保留字节，暂无法导入");
    fields.set(k, v);
  }
  const endpoint = fields
    .get("[peer]endpoint")
    ?.match(/^(?:\[([^\]]+)\]|([^:]+)):(\d+)$/);
  const LocalIP = fields.get("[interface]address"),
    Password = fields.get("[interface]privatekey"),
    PublicKey = fields.get("[peer]publickey");
  if (peers !== 1 || !endpoint || !Password || !PublicKey || !LocalIP)
    throw Error("请选择含单一 Peer、Endpoint、地址和密钥的 WireGuard 配置");
  return {
    Tag: tag,
    Protocol: "wireguard",
    Address: endpoint[1] || endpoint[2],
    Port: Number(endpoint[3]),
    Password,
    PublicKey,
    LocalIP,
  };
}
