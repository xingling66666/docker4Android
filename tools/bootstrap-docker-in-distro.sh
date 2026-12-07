#!/bin/sh
# 在你手机里的 Linux 发行版(Ubuntu/Debian 等，例如 Droidspaces)中以 root 运行：
# 安装并配置 Docker，使其与 docker4android 模块的宿主网络看护配合工作。
# 用法：  sudo sh bootstrap-docker-in-distro.sh
set -e
[ "$(id -u)" = 0 ] || { echo "请用 root 运行"; exit 1; }
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y docker.io docker-compose-v2 fuse-overlayfs ca-certificates
mkdir -p /etc/docker
cat > /etc/docker/daemon.json <<'JSON'
{
  "iptables": false,
  "ip6tables": false,
  "log-driver": "json-file",
  "log-opts": { "max-size": "10m", "max-file": "3" }
}
JSON
# iptables=false: 宿主侧由本模块的看护脚本负责转发/NAT；容器内也无法改 netd 的 bpf filter 表。
if command -v systemctl >/dev/null 2>&1; then
  systemctl enable --now docker 2>/dev/null || service docker start || true
else
  service docker start || true
fi
echo "完成。测试： docker run --rm alpine wget -qO- http://example.com"
