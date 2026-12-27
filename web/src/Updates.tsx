import { useState } from "react";
import {
  ArrowDownToLine,
  Database,
  History,
  RefreshCw,
  PackageCheck,
} from "lucide-react";
import { api, Maintenance } from "./data";

const labels = {
  panel: "Poly 面板",
  xray: "Xray",
  "sing-box": "sing-box",
  geo: "地理数据库",
};
type Component = keyof typeof labels;
function date(value: string) {
  return !value || value.startsWith("0001")
    ? "尚未检查"
    : new Date(value).toLocaleString();
}
function newer(candidate: string, current: string) {
  const a = candidate.slice(1).split(".").map(Number),
    b = current.slice(1).split(".").map(Number);
  for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return a[i] > b[i];
  return false;
}

export default function Updates({
  data,
  refresh,
}: {
  data: Maintenance;
  refresh: () => Promise<void>;
}) {
  const { geo, job } = data;
  const [sets, setSets] = useState(
    geo.Sets?.join(", ") || (!geo.Version ? "geoip-cn, geosite-cn" : ""),
  );
  const [auto, enable] = useState(geo.Auto),
    [hours, interval] = useState(geo.Hours);
  const [pending, wait] = useState(""),
    [error, fail] = useState(""),
    [note, tell] = useState("");
  const [lists, list] = useState<Record<string, string[]>>({}),
    [tags, tag] = useState<Record<string, string>>({});
  const busy = !!pending || job.Busy;
  async function run(target: Component, action: string) {
    const v = tags[target]?.trim() || "latest";
    if (
      action === "install" &&
      target !== "geo" &&
      !window.confirm(
        "安装 " +
          labels[target] +
          " " +
          (v === "latest" ? "最新稳定版" : v) +
          "？" +
          (target === "panel"
            ? "将备份数据库并重启面板，需重新登录。"
            : "该内核的连接会中断。"),
      )
    )
      return;
    if (
      action === "rollback" &&
      !window.confirm(
        "将 " + labels[target] + " 切换到上一版本？连接会暂时中断。",
      )
    )
      return;
    wait(target);
    fail("");
    tell("");
    try {
      const Update = {
        Target: target,
        Action: action,
        Tag: v,
        Sets: target === "geo" ? sets : "",
        Auto: auto,
        Hours: hours,
      };
      if (action === "list") {
        const all: string[] = await api("versions", { Update });
        const options =
          target === "panel"
            ? all.filter((t) => newer(t, data.panel.Version))
            : all;
        list((old) => ({ ...old, [target]: options }));
        tag((old) => ({ ...old, [target]: options[0] || "" }));
        if (!options.length) tell("当前没有可升级的稳定版。");
      } else {
        await api("update", { Update });
        if (action === "schedule") tell("自动更新计划已保存");
        await refresh();
      }
    } catch (e) {
      fail(labels[target] + " · " + (e as Error).message);
    } finally {
      wait("");
    }
  }
  return (
    <section className="panel updates">
      <h3>
        <PackageCheck />
        版本与更新
      </h3>
      <p>
        从官方 GitHub Release 获取稳定版并核对 SHA-256。面板 OTA
        只替换面板程序和内嵌网页，保留当前内核与系统管理脚本。
      </p>
      {data.panel.Message && <p className="hint">{data.panel.Message}</p>}
      {job.Message && (
        <p role="status" className={job.Failed ? "error" : "hint"}>
          {job.Busy && <RefreshCw size={15} />}{" "}
          {labels[job.Target as Component]} · {job.Message}
        </p>
      )}
      {error && (
        <p role="alert" className="error">
          {error}
        </p>
      )}
      {note && (
        <p role="status" className="hint">
          {note}
        </p>
      )}
      {(["panel", "xray", "sing-box"] as const).map((k) => {
        const item = data[k],
          can = k !== "panel" || item.Enabled;
        return (
          <div className="package" key={k}>
            <div>
              <strong>{labels[k]}</strong>
              <small>{item.Version || "未安装"}</small>
            </div>
            <button disabled={busy} onClick={() => run(k, "list")}>
              <RefreshCw />
              {pending === k ? "处理中…" : "检查版本"}
            </button>
            <input
              aria-label={labels[k] + " 目标版本"}
              placeholder="最新稳定版"
              disabled={busy || !can}
              value={tags[k] || ""}
              list={"versions-" + k}
              onChange={(e) => tag({ ...tags, [k]: e.target.value })}
            />
            <datalist id={"versions-" + k}>
              {lists[k]?.map((v) => (
                <option key={v} value={v} />
              ))}
            </datalist>
            <button
              className="primary"
              disabled={
                busy ||
                !can ||
                item.Version === tags[k] ||
                (k === "panel" && lists[k]?.length === 0 && !tags[k])
              }
              onClick={() => run(k, "install")}
            >
              <ArrowDownToLine />
              {k === "panel" ? "在线升级" : "安装版本"}
            </button>
            {item.Previous && (k === "panel" || item.CanRollback) && (
              <button
                disabled={!can || busy}
                onClick={() => run(k, "rollback")}
              >
                <History />
                回退 {item.Previous}
              </button>
            )}
            {lists[k]?.length > 0 && (
              <div className="releases">
                {lists[k].map((v) => (
                  <button
                    key={v}
                    disabled={busy || !can}
                    aria-pressed={v === tags[k]}
                    onClick={() => tag({ ...tags, [k]: v })}
                  >
                    {v}
                  </button>
                ))}
              </div>
            )}
            {!can && (
              <small className="fullrow">
                当前为独立运行模式。安装新版 systemd 服务后可使用面板 OTA。
              </small>
            )}
          </div>
        );
      })}
      <div className="geohead">
        <h3>
          <Database />
          GeoIP / GeoSite
        </h3>
        <span className="tag">{geo.Version || "未下载"}</span>
      </div>
      <p>
        Xray 使用完整的 GeoIP 和 GeoSite 数据库。sing-box 按需下载所列的
        SagerNet 二进制规则集。更新时会校验配置并重启受影响的内核。
      </p>
      <label>
        sing-box 规则集 · 逗号分隔，可留空
        <input
          value={sets}
          onChange={(e) => setSets(e.target.value)}
          placeholder="geoip-cn, geosite-cn"
        />
      </label>
      <p>
        已安装：{geo.Sets?.join("、") || "无"}　上次检查：{date(geo.Checked)}
      </p>
      {geo.Error && <p className="error">{geo.Error}</p>}
      <div className="geoactions">
        <button
          className="primary"
          disabled={busy}
          onClick={() => run("geo", "install")}
        >
          <ArrowDownToLine />
          {geo.Version ? "更新数据库" : "下载数据库"}
        </button>
        <label className="check">
          <input
            type="checkbox"
            checked={auto}
            onChange={(e) => enable(e.target.checked)}
          />
          自动更新
        </label>
        <label>
          每
          <input
            type="number"
            disabled={!auto}
            min={1}
            max={168}
            value={hours || ""}
            onChange={(e) => interval(+e.target.value)}
          />
          小时
        </label>
        <button
          disabled={busy || hours < 1 || hours > 168}
          onClick={() => run("geo", "schedule")}
        >
          保存计划
        </button>
      </div>
      <p>
        修改规则集后请先下载。定时任务使用已安装的列表，失败时保留旧文件并在一小时后重试。
      </p>
    </section>
  );
}
