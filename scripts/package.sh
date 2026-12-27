#!/usr/bin/env bash
set -euo pipefail
mkdir -p build
cp scripts/{poly,poly.service,cores.py} install.sh build/
(cd build && python3 cores.py manifest)
for arch in amd64 arm64;do
 GOOS=linux GOARCH=$arch CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o build/poly-server .
 (cd build
  name="poly-linux-$arch.tar.gz"
  tar -czf "$name" poly-server poly poly.service install.sh cores.py cores.json
  sha256sum "$name" > "$name.sha256"
 )
done
