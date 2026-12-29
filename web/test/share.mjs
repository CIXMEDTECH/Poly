import { test } from "node:test";
import assert from "node:assert/strict";
import { share, realityTarget } from "../src/data.ts";
const node = {
  Name: "示例 A",
  Protocol: "vless",
  Port: 443,
  Secret: "a+b/c=",
  ID: "abc",
  Transport: "ws",
  Path: "/test?foo=1&bar=2",
};
test("IPv6, name and paths survive export", () => {
  const link = new URL(share(node, "2001:db8::1"));
  assert.equal(link.hostname, "[2001:db8::1]");
  assert.equal(link.searchParams.get("path"), node.Path);
  assert.equal(decodeURIComponent(link.hash.slice(1)), node.Name);
});
test("VMess roundtrip with UTF-8", () => {
  const link = share({ ...node, Protocol: "vmess" }, "box.example.org");
  assert.equal(JSON.parse(Buffer.from(link.slice(8), "base64")).ps, node.Name);
});
test("TUIC and local credentials", () => {
  assert.match(
    share({ ...node, Protocol: "tuic" }, "test.com"),
    /^tuic:\/\/abc:a%2Bb%2Fc%3D@/,
  );
  assert.equal(
    JSON.parse(share({ ...node, Protocol: "http" }, "127.0.0.1")).username,
    "poly",
  );
});
test("REALITY uses the connection address and only the public key", () => {
  const v = {
    ...node,
    Security: "reality",
    Transport: "tcp",
    SNI: "a.example.org,b.example.org",
    PrivateKey: "hidden",
    PublicKey: "public",
    ShortID: "ff,02",
    Fingerprint: "chrome",
    Flow: "xtls-rprx-vision",
  };
  const link = new URL(share(v, "192.0.2.1"));
  assert.equal(link.hostname, "192.0.2.1");
  assert.equal(link.searchParams.get("sni"), "a.example.org");
  assert.equal(link.searchParams.get("sid"), "ff");
  assert.equal(link.searchParams.get("pbk"), "public");
  assert.equal(link.searchParams.get("flow"), v.Flow);
  assert.ok(!link.href.includes(v.PrivateKey));
});
test("transport and client settings", () => {
  const v = {
    ...node,
    Security: "tls",
    SNI: "origin.example.org",
    Host: "cdn.example.org",
    Transport: "xhttp",
    Mode: "stream-up",
  };
  const link = new URL(share(v, "192.0.2.1"));
  assert.equal(link.searchParams.get("host"), v.Host);
  assert.equal(link.searchParams.get("mode"), v.Mode);
  assert.equal(link.searchParams.get("sni"), v.SNI);
  assert.equal(
    new URL(
      share({ ...v, Transport: "grpc", Path: "svc" }, "example.org"),
    ).searchParams.get("serviceName"),
    "svc",
  );
  assert.match(
    share(
      {
        ...node,
        Protocol: "wireguard",
        PublicKey: "public",
        PrivateKey: "private",
        PeerIP: "10.0.0.2",
        MTU: 1400,
      },
      "::1",
    ),
    /Endpoint = \[::1\]:443/,
  );
});
test("WireGuard import preserves base64 padding and bracketed addresses", async () => {
  const { parseWireGuard } = await import("../src/data.ts");
  const conf =
    "[Interface]\nPrivateKey = demo=\nAddress = 10.1.0.1/32\n[Peer]\nPublicKey = sample=\nEndpoint = [2001:db8::1]:51820";
  const out = parseWireGuard(conf, "wg");
  assert.equal(out.Password, "demo=");
  assert.equal(out.Address, "2001:db8::1");
  assert.equal(out.Port, 51820);
  assert.throws(() => parseWireGuard(conf + "\n[Peer]", "bad"));
});

test("REALITY target uses first non-empty SNI and clears with it", () => {
  assert.equal(
    realityTarget("  a.example.org，b.example.org"),
    "a.example.org:443",
  );
  assert.equal(realityTarget("  , b.example.org "), "b.example.org:443");
  assert.equal(realityTarget(" , "), "");
});
