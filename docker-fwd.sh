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
log(){ echo "$(date '+%F %T') $*" >> "$LOG" 2>/dev/null; }

# --- single-instance guard (survives pid reuse across reboots) ---
# A stale watchdog.pid can point at an unrelated process after reboot; only
# treat the pid as running when its cmdline is this script.
if [ -f "$PIDF" ]; then
  old=$(cat "$PIDF" 2>/dev/null)
  case "$old" in ''|*[!0-9]*) old= ;; esac
  if [ -n "$old" ] && [ "$old" != "$$" ] && kill -0 "$old" 2>/dev/null; then
    if grep -aq 'docker-fwd\.sh' "/proc/$old/cmdline" 2>/dev/null; then
      exit 0
    fi
  fi
fi
echo $$ > "$PIDF" 2>/dev/null
log "watchdog start pid=$$"

# --- iptables backend selection ---
# Android's /system/bin/iptables is legacy; some Debian/Ubuntu containers default
# to the nft wrapper, which fails on GKI kernels built without CONFIG_NF_TABLES.
IPT_OVERRIDE=${DOCKER4ANDROID_IPTABLES:-}
IPT=""
ipt_candidates(){
  printf '%s\n' "$IPT_OVERRIDE" /system/bin/iptables /system/bin/iptables-legacy \
    /sbin/iptables-legacy /usr/sbin/iptables-legacy iptables-legacy iptables
}
ipt_pick(){
  for c in $(ipt_candidates); do
    [ -n "$c" ] || continue
    if [ -x "$c" ]; then :; elif command -v "$c" >/dev/null 2>&1; then :; else continue; fi
    ver=$("$c" --version 2>/dev/null)
    case "$ver" in
      *legacy*) IPT=$c; return 0 ;;
    esac
  done
  # last resort: first candidate that can at least read the filter table
  for c in $(ipt_candidates); do
    [ -n "$c" ] || continue
    if [ -x "$c" ]; then :; elif command -v "$c" >/dev/null 2>&1; then :; else continue; fi
    if "$c" -w -S FORWARD >/dev/null 2>&1; then IPT=$c; return 0; fi
  done
  return 1
}
ipt(){ "$IPT" -w "$@"; }

if ipt_pick; then log "iptables backend: $IPT"; else log "WARN: no usable legacy iptables found"; fi

# --- default route table selection ---
# Android often has "default dev dummy0 table 1002" with no uplink; skipping
# dummy/lo/ifb avoids routing container traffic into a dead table.
pick_default_table(){
  # Prefer an explicit "default" route (typically wlan0/rmnet/mobile data);
  # only fall back to a bare 0.0.0.0/0 route (often a VPN tunnel) when none exists.
  for mode in 1 2; do
    res=$(ip route show table all 2>/dev/null | awk -v mode="$mode" '
      BEGIN {
        if (mode==1) re="^default[ \t]";
        else re="^0\\.0\\.0\\.0(\\/0)?[ \t]";
      }
      $0 ~ re {
        dev=""; tbl="";
        for (i=1;i<=NF;i++) {
          if ($i=="dev") dev=$(i+1);
          else if ($i=="table") tbl=$(i+1);
        }
        if (dev=="" || dev ~ /^(dummy|lo|ifb)/) next;
        if (tbl=="") tbl="254";
        print tbl, dev;
      }' | while read -r tbl dev; do
        [ -e "/sys/class/net/$dev" ] || continue
        st=$(cat "/sys/class/net/$dev/operstate" 2>/dev/null)
        [ "$st" = down ] && continue
        case "$tbl" in
          *[!0-9]*)
            id=""
            for f in /data/misc/net/rt_tables /system/etc/iproute2/rt_tables /etc/iproute2/rt_tables; do
              [ -r "$f" ] || continue
              id=$(awk -v n="$tbl" '$2==n{print $1; exit}' "$f" 2>/dev/null)
              [ -n "$id" ] && break
            done
            [ -n "$id" ] && tbl=$id
            ;;
        esac
        printf '%s\n' "$tbl"
        break
      done)
    [ -n "$res" ] && { printf '%s\n' "$res"; return 0; }
  done
}

# fallback: main table default on a real interface
pick_main_table(){
  dev=$(ip route show default 2>/dev/null | awk '
    /^(default|0\.0\.0\.0(\/0)?)[ \t]/ {
      for (i=1;i<=NF;i++) if ($i=="dev") { print $(i+1); exit }
    }')
  case "$dev" in ""|dummy*|lo|ifb*) return 1 ;; esac
  printf '254\n'
  return 0
}

rule_has_iif(){
  ip rule list 2>/dev/null | awk -v want="$1" -v tbl="$2" '
    $1 ~ /^15000:/ {
      ifc=""; look="";
      for (i=1;i<=NF;i++) {
        if ($i=="iif") ifc=$(i+1);
        else if ($i=="lookup") look=$(i+1);
      }
      if (ifc==want && look==tbl) found=1;
    }
    END { exit(found ? 0 : 1) }'
}

ipt_err=0
ipt_fail(){ if [ "$ipt_err" = 0 ]; then ipt_err=1; log "iptables error: $*"; fi; }
ipt_ok(){ if [ "$ipt_err" = 1 ]; then ipt_err=0; log "iptables recovered"; fi; }

while true; do
  if [ "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)" != "1" ]; then
    echo 1 > /proc/sys/net/ipv4/ip_forward 2>/dev/null
  fi
  if [ -z "$IPT" ] && ipt_pick; then log "iptables backend: $IPT"; fi

  DEFT=$(pick_default_table)
  if [ -z "$DEFT" ]; then
    DEFT=$(pick_main_table) || DEFT=""
  fi

  for IF in $(ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | sed 's/@.*//' | grep -E '^(docker[0-9]+|br-[0-9a-fA-F]+)$'); do
    if [ -n "$IPT" ]; then
      if ! ipt -C FORWARD -i "$IF" -j ACCEPT 2>/dev/null; then
        if ipt -I FORWARD 1 -i "$IF" -j ACCEPT 2>/dev/null; then ipt_ok; else ipt_fail "insert FORWARD -i $IF"; fi
      fi
      if ! ipt -C FORWARD -o "$IF" -j ACCEPT 2>/dev/null; then
        if ipt -I FORWARD 1 -o "$IF" -j ACCEPT 2>/dev/null; then ipt_ok; else ipt_fail "insert FORWARD -o $IF"; fi
      fi
    fi
    SUBNET=$(ip -4 -o addr show dev "$IF" 2>/dev/null | awk '{print $4; exit}')
    if [ -n "$SUBNET" ]; then
      if [ -n "$IPT" ]; then
        if ! ipt -t nat -C POSTROUTING -s "$SUBNET" ! -o "$IF" -j MASQUERADE 2>/dev/null; then
          if ipt -t nat -A POSTROUTING -s "$SUBNET" ! -o "$IF" -j MASQUERADE 2>/dev/null; then ipt_ok; else ipt_fail "insert MASQUERADE $SUBNET"; fi
        fi
      fi
      ip rule list 2>/dev/null | grep -qF "to $SUBNET lookup main" || \
        ip rule add to "$SUBNET" lookup main pref 5000 2>/dev/null
      if [ -n "$DEFT" ]; then
        # drop stale pref-15000 rules for this bridge that point at another table
        for old_t in $(ip rule list 2>/dev/null | awk -v want="$IF" '
            $1 ~ /^15000:/ {
              ifc=""; tbl="";
              for (i=1;i<=NF;i++) {
                if ($i=="iif") ifc=$(i+1);
                else if ($i=="lookup") tbl=$(i+1);
              }
              if (ifc==want && tbl!="") print tbl;
            }' | sort -u); do
          [ "$old_t" = "$DEFT" ] && continue
          ip rule del iif "$IF" lookup "$old_t" pref 15000 2>/dev/null
        done
        rule_has_iif "$IF" "$DEFT" || \
          ip rule add iif "$IF" lookup "$DEFT" pref 15000 2>/dev/null
      fi
    fi
  done
  sleep 10
done
