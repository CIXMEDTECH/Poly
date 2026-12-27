export const protocols: Record<string, string> = {
  vless: "VLESS",
  vmess: "VMess",
  trojan: "Trojan",
  shadowsocks: "Shadowsocks",
  ss2022: "SS 2022",
  hysteria2: "Hysteria2",
  tuic: "TUIC v5",
  anytls: "AnyTLS",
  socks: "SOCKS5",
  http: "HTTP",
  mixed: "Mixed",
};
export const core = (p: string) =>
  ["vless", "vmess", "trojan"].includes(p) ? "xray" : "sing-box";
export const local = (p: string) => ["socks", "http", "mixed"].includes(p);
export const tls = (p: string) =>
  !local(p) && !["ss2022", "shadowsocks"].includes(p);
export const udp = (p: string) => ["tuic", "hysteria2"].includes(p);
export type Node = {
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
export type State = {
  Config: {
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
        username: "poly",
        password: n.Secret,
      },
      null,
      2,
    );
  if (!tls(p))
    return (
      "ss://" +
      b64(
        (p === "ss2022" ? "2022-blake3-aes-128-gcm" : "aes-128-gcm") +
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
          host,
          path: n.Path,
          tls: "tls",
          sni: host,
        }),
      )
    );
  const params = new URLSearchParams({ sni: host });
  if (core(p) === "xray") {
    params.set("security", "tls");
    params.set("type", n.Transport);
    if (p === "vless") params.set("encryption", "none");
    if (n.Transport === "ws") {
      params.set("path", n.Path);
      params.set("host", host);
    }
  }
  if (p === "tuic") params.set("alpn", "h3");
  return (
    p +
    "://" +
    (p === "tuic" ? n.ID + ":" : "") +
    auth +
    "@" +
    server +
    "?" +
    params +
    name
  );
}
