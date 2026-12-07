#!/bin/sh
# 打包成可被 KernelSU/Magisk 直接安装的 zip
set -e
cd "$(dirname "$0")"
VER=$(sed -n 's/^version=//p' module.prop)
OUT="dist/docker4android-${VER}.zip"
rm -f "$OUT"
tmp=$(mktemp -d)
cp module.prop customize.sh service.sh control.sh action.sh docker-fwd.sh supported_kmis.txt copying.txt LICENSE "$tmp"/
mkdir -p "$tmp/bin" "$tmp/kmi"
cp bin/* "$tmp/bin"/
cp kmi/*.ko "$tmp/kmi"/
chmod 0755 "$tmp"/*.sh "$tmp"/bin/*
chmod 0644 "$tmp"/kmi/*.ko "$tmp"/module.prop "$tmp"/supported_kmis.txt "$tmp"/copying.txt "$tmp"/LICENSE
ROOT=$(pwd)
( cd "$tmp" && zip -r -X "$ROOT/$OUT" . >/dev/null )
rm -rf "$tmp"
echo "built: $ROOT/$OUT"
unzip -l "$ROOT/$OUT"
