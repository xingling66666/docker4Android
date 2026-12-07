#!/system/bin/sh
# docker4android host network watchdog.
# Goal: let containers on the default and custom Docker bridges reach the internet,
#       WITHOUT deleting/altering netd's eBPF firewall rules.
# Method: only insert ACCEPT rules at the TOP of filter's FORWARD chain (per bridge,
#         both directions) + add MASQUERADE + policy-routing rules + enable ip_forward.
#         Never touch the "-m bpf --object-pinned" rules. netd rewrites the table on
#         network changes and on boot; this loop re-applies within ~10s.
STATE=/data/adb/docker4android
PIDF=$STATE/watchdog.pid
LOG=$STATE/watchdog.log
mkdir -p "$STATE" 2>/dev/null
if [ -f "$PIDF" ] && kill -0 "$(cat "$PIDF" 2>/dev/null)" 2>/dev/null; then exit 0; fi
echo $$ > "$PIDF" 2>/dev/null
log(){ echo "$(date '+%F %T') $*" >> "$LOG" 2>/dev/null; }
log "watchdog start pid=$$"

# 返回“带 default 路由的表的编号”。优先数字；若是表名则用 rt_tables 映射成编号，
# 避免某些环境里 `ip rule ... lookup <表名>` 报 "invalid table ID"。
pick_default_table(){
  line=$(ip route show table all 2>/dev/null | awk '/^default /{print; exit}')
  t=$(printf '%s\n' "$line" | awk '{for(i=1;i<=NF;i++) if($i=="table"){print $(i+1); exit}}')
  [ -n "$t" ] || { printf '1024\n'; return; }
  case "$t" in
    *[!0-9]*)
      for f in /data/misc/net/rt_tables /system/etc/iproute2/rt_tables /etc/iproute2/rt_tables; do
        [ -r "$f" ] || continue
        id=$(awk -v n="$t" '$2==n{print $1; exit}' "$f" 2>/dev/null)
        [ -n "$id" ] && { printf '%s\n' "$id"; return; }
      done
      printf '%s\n' "$t" ;;
    *) printf '%s\n' "$t" ;;
  esac
}

while true; do
  if [ "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)" != "1" ]; then
    echo 1 > /proc/sys/net/ipv4/ip_forward 2>/dev/null
  fi
  DEFT=$(pick_default_table)
  for IF in $(ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | sed 's/@.*//' | grep -E '^(docker[0-9]+|br-[0-9a-fA-F]+)$'); do
    iptables -w -C FORWARD -i "$IF" -j ACCEPT 2>/dev/null || iptables -w -I FORWARD 1 -i "$IF" -j ACCEPT 2>/dev/null
    iptables -w -C FORWARD -o "$IF" -j ACCEPT 2>/dev/null || iptables -w -I FORWARD 1 -o "$IF" -j ACCEPT 2>/dev/null
    SUBNET=$(ip -4 -o addr show dev "$IF" 2>/dev/null | awk '{print $4; exit}')
    if [ -n "$SUBNET" ]; then
      iptables -w -t nat -C POSTROUTING -s "$SUBNET" ! -o "$IF" -j MASQUERADE 2>/dev/null || iptables -w -t nat -A POSTROUTING -s "$SUBNET" ! -o "$IF" -j MASQUERADE 2>/dev/null
      ip rule list 2>/dev/null | grep -qF "to $SUBNET lookup main" || ip rule add to "$SUBNET" lookup main pref 5000 2>/dev/null
      ip rule list 2>/dev/null | grep -qF "iif $IF lookup $DEFT" || ip rule add iif "$IF" lookup "$DEFT" pref 15000 2>/dev/null
    fi
  done
  sleep 10
done
