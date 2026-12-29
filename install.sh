#!/usr/bin/env bash
set -euo pipefail
umask 022
die() { echo "Poly: $*" >&2; exit 1; }
[[ $(uname -s) == Linux && -d /run/systemd/system ]] || die '需要使用 systemd 的 Linux 服务器'
[[ $EUID == 0 ]] || die '请使用 root 运行'
case "$(uname -m)" in
 x86_64) arch=amd64;;
 aarch64|arm64) arch=arm64;;
 *) die '暂不支持此架构';;
esac
tag=latest
cli_only=0
for arg in "$@"; do
 case "$arg" in
  --cli-only) cli_only=1;;
  *) tag=$arg;;
 esac
done
[[ $tag == latest || $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die '版本号示例 v0.1.3'
if ! command -v python3 >/dev/null || ! command -v runuser >/dev/null || ! command -v curl >/dev/null; then
 command -v apt-get >/dev/null || die '请先安装 python3、curl、util-linux'
 apt-get update && apt-get install -y python3 curl ca-certificates util-linux
fi
exec 9>/run/poly-install.lock
flock -n 9 || die '已有安装任务正在运行'
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cd "$tmp"
repo=https://github.com/CIXMEDTECH/Poly/releases
if [[ $tag == latest ]]; then
 url=$(curl --proto '=https' -fsSL -o /dev/null -w '%{url_effective}' "$repo/latest")
 tag=${url##*/}
 [[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die '没有可用的正式 Release'
fi
asset="poly-linux-$arch.tar.gz"
echo "正在安装 Poly $tag ($arch)"
for f in "$asset" "$asset.sha256"; do
 curl --proto '=https' --retry 3 --max-time 300 -fsSL "$repo/download/$tag/$f" -o "$f"
done
expected=$(awk 'NR==1{print $1}' "$asset.sha256")
[[ $expected =~ ^[a-f0-9]{64}$ ]] || die '校验清单格式错误'
printf '%s  %s\n' "$expected" "$asset" | sha256sum -c -
tar -xzf "$asset" --no-same-owner
python3 cores.py "$arch"
base=/usr/local/lib/poly
state=/var/lib/poly
if ! id poly >/dev/null 2>&1; then
 useradd --system --user-group --home-dir "$state" --shell /usr/sbin/nologin poly
else
 [[ $(id -u poly) != 0 && $(id -gn poly) == poly && $(getent passwd poly | cut -d: -f6) == "$state" ]] || die '已存在同名账户，请检查'
fi
if [[ ! -f "$state/admin.json" && $cli_only == 0 && -t 0 ]]; then
 read -rp '启用网页面板？输入 n 使用纯命令行模式 [Y/n] › ' answer || answer=y
 if [[ $answer == [nN] || $answer == no ]]; then cli_only=1; fi
fi
if [[ $cli_only == 1 || -e "$state/web.disabled" ]]; then
 python3 - "$tag" <<'PYVER'
import sys
if tuple(map(int, sys.argv[1][1:].split("."))) < (0, 1, 3):
    sys.exit("纯命令行模式需要 v0.1.3 或更高版本")
PYVER
fi
install -d -m 700 -o poly -g poly "$state"
install -d -m 755 "$base" /usr/local/bin
[[ ! -e /usr/local/bin/poly || -f "$base/poly-server" ]] || die '已有其他 poly 命令'
if [[ -f "$base/poly-server" ]]; then
 cp -a "$base" old
 cp /usr/local/bin/poly old-cli
 cp /etc/systemd/system/poly.service old-unit
 systemctl stop poly
fi
restore() {
 trap - ERR
 set +e
 systemctl stop poly
 if [[ -d "$tmp/old" ]]; then
  cp -a "$tmp/old/." "$base/"
  install -m 755 "$tmp/old-cli" /usr/local/bin/poly
  install -m 644 "$tmp/old-unit" /etc/systemd/system/poly.service
  systemctl daemon-reload
  systemctl start poly
  echo '已尝试恢复旧版，请检查 poly status。'
 fi
 die '安装失败，请检查 journalctl -u poly'
}
trap restore ERR
install -m 755 poly-server xray sing-box install.sh "$base/"
install -m 644 cores.json "$base/"
install -m 755 poly /usr/local/bin/poly
install -m 644 poly.service /etc/systemd/system/poly.service
cd /
if [[ $cli_only == 1 ]]; then
 runuser -u poly -- touch -- "$state/web.disabled"
fi
if [[ ! -f "$state/admin.json" ]]; then
 runuser -u poly -- env POLY_DATA="$state" "$base/poly-server" init
else
 /usr/local/bin/poly info
fi
systemctl daemon-reload
systemctl enable --now poly
sleep 2
systemctl is-active --quiet poly
/usr/local/bin/poly restore-timer
trap - ERR
echo '安装完成。输入 poly 打开管理菜单。'
if [[ -e "$state/web.disabled" ]]; then
 echo '纯命令行模式。输入 poly nodes 管理节点，poly web on 开启网页。'
 exit 0
fi
echo '首次安装默认仅监听本机。使用 poly https panel.example.com 自动签发并开放面板 HTTPS。'
echo '仅本机使用可在电脑运行 ssh -N -L 20530:127.0.0.1:20530 root@服务器地址'
