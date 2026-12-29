#!/usr/bin/env bash
# This test uses a disposable GitHub-hosted Ubuntu runner.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]] || exit 2
mkdir -p build/mockbin
# Serve only Poly's unpublished archive locally. Upstream core URLs use real curl.
cat > build/mockbin/curl <<'MOCK'
#!/usr/bin/env bash
set -eu
for arg in "$@"; do
 case "$arg" in
  https://github.com/CIXMEDTECH/Poly/releases/download/*)
    cp "$LOCAL_ASSETS/${arg##*/}" "${!#}"
    exit 0;;
 esac
done
exec /usr/bin/curl "$@"
MOCK
chmod +x build/mockbin/curl
sudo env PATH="$PWD/build/mockbin:$PATH" LOCAL_ASSETS="$PWD/build" bash install.sh v0.1.4
sudo poly info
curl -fsS --retry 5 --retry-connrefused http://127.0.0.1:20530/ | grep -q 'Poly'
sudo poly port 20531
curl -fsS --retry 5 --retry-connrefused http://127.0.0.1:20531/ | grep -q 'Poly'
sudo poly web off
sudo poly nodes list
if curl -fsS http://127.0.0.1:20531/ >/dev/null 2>&1; then exit 1; fi
sudo poly restart
sleep 2
sudo poly web status | grep -q '已关闭'
sudo poly web on
curl -fsS --retry 5 --retry-connrefused http://127.0.0.1:20531/ | grep -q 'Poly'
sudo poly reset >/dev/null
sudo poly status
sudo poly stop
