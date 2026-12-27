import { test } from "node:test";
import assert from "node:assert/strict";
import { share } from "../src/data.ts";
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
