"""Resolve official Linux assets in CI. Install only binaries matching that manifest."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import urllib.request
import zipfile

PROJECTS = {"xray": "XTLS/Xray-core", "sing-box": "SagerNet/sing-box"}
TAGS = {"xray": "v26.12.22", "sing-box": "v1.14.11"}


def manifest():
    result = {}
    for core, repo in PROJECTS.items():
        headers = {"Accept": "application/vnd.github+json"}
        if os.getenv("GH_TOKEN"):
            headers["Authorization"] = "Bearer " + os.environ["GH_TOKEN"]
        request = urllib.request.Request(
            f"https://api.github.com/repos/{repo}/releases/tags/{TAGS[core]}", headers=headers
        )
        with urllib.request.urlopen(request, timeout=30) as stream:
            release = json.load(stream)
        version = release["tag_name"].lstrip("v")
        for arch, xname in [("amd64", "64"), ("arm64", "arm64-v8a")]:
            target = (f"Xray-linux-{xname}.zip" if core == "xray"
                      else f"sing-box-{version}-linux-{arch}.tar.gz")
            asset = next(a for a in release["assets"] if a["name"] == target)
            digest = asset.get("digest") or ""
            if not digest.startswith("sha256:") or len(digest) != 71:
                raise RuntimeError(f"Missing GitHub SHA-256 for {target}")
            result.setdefault(arch, {})[core] = dict(
                version=version, url=asset["browser_download_url"], digest=digest
            )
    Path("cores.json").write_text(json.dumps(result, indent=2))


def install(arch):
    assets = json.loads(Path("cores.json").read_text())[arch]
    for name, repo in PROJECTS.items():
        info = assets[name]
        url = info["url"]
        if not url.startswith(f"https://github.com/{repo}/releases/download/"):
            raise ValueError(url)
        print(f"Downloading {name} {info['version']}", flush=True)
        path = Path(name + ".archive")
        subprocess.run(["curl", "-fsSL", "--retry", "3", "--proto", "=https",
                        "--max-time", "300", "-o", str(path), url], check=True)
        if "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest() != info["digest"]:
            raise RuntimeError(f"Checksum failed for {name}")
        with Path(name).open("wb") as out:
            if name == "xray":
                with zipfile.ZipFile(path) as z, z.open("xray") as src:
                    shutil.copyfileobj(src, out)
            else:
                with tarfile.open(path) as z:
                    member, = [m for m in z if m.isfile() and m.name.endswith("/sing-box")]
                    with z.extractfile(member) as src:
                        shutil.copyfileobj(src, out)
        path.unlink()
        Path(name).chmod(0o755)


if __name__ == "__main__":
    if sys.argv[1] == "manifest":
        manifest()
    else:
        install(sys.argv[1])
