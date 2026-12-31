#!/busybox sh
# cgroup pids/cfs compatibility smoke test for the lkm4ctr QEMU initramfs.
export PATH=/bin:/sbin:/usr/bin:/usr/sbin

mkdir -p /proc /sys /dev /tmp /sys/fs/cgroup
mount -t proc proc /proc 2>/dev/null
mount -t sysfs sysfs /sys 2>/dev/null
mount -t devtmpfs devtmpfs /dev 2>/dev/null
mount -t cgroup2 none /sys/fs/cgroup 2>/dev/null
echo "CGCOMPAT: kernel=$(uname -r)"
grep -E ' (cgroup_mutex|cgrp_dfl_root|cgroup_get_from_id|cgroup_get_from_fd|kallsyms_lookup_name)$' /proc/kallsyms 2>/dev/null | sed 's/^/CGCOMPAT_SYM: /'

insmod /lkm4ctr.ko
rc=$?
echo "CGCOMPAT: insmod rc=$rc"
if [ $rc -ne 0 ]; then
  echo "CGCOMPAT_FAIL: insmod failed"
  poweroff -f
  while :; do sleep 3600; done
fi
sleep 1

ctrl=$(cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null)
echo "CGCOMPAT: controllers=$ctrl"
case " $ctrl " in
  *" pids "*) echo "CGCOMPAT: controllers lists pids" ;;
  *) echo "CGCOMPAT_FAIL: pids missing from cgroup.controllers" ;;
esac

mkdir /sys/fs/cgroup/t1 2>/dev/null
for f in pids.max pids.current pids.peak pids.events cpu.max; do
  if [ -e "/sys/fs/cgroup/t1/$f" ]; then
    echo "CGCOMPAT: file $f present"
  else
    echo "CGCOMPAT_FAIL: missing $f"
  fi
done
echo "CGCOMPAT: t1 pids.max=$(cat /sys/fs/cgroup/t1/pids.max 2>/dev/null) cpu.max=$(cat /sys/fs/cgroup/t1/cpu.max 2>/dev/null)"

# --- pids limit test: a shell moved into t1 may have at most one child ---
echo 2 > /sys/fs/cgroup/t1/pids.max
/busybox sh -c 'echo $$ > /sys/fs/cgroup/t1/cgroup.procs; sleep 30 & sleep 30 & wait' &
dpid=$!
sleep 1
cur=$(cat /sys/fs/cgroup/t1/pids.current 2>/dev/null)
ev=$(cat /sys/fs/cgroup/t1/pids.events 2>/dev/null | tr '\n' ' ')
echo "CGCOMPAT: pids test driver=$dpid current=$cur events=$ev"
if [ "$cur" = "2" ] && echo "$ev" | grep -q 'max [1-9]'; then
  echo "CGCOMPAT_PIDS_PASS"
else
  echo "CGCOMPAT_FAIL: pids limit not enforced (current=$cur events=$ev)"
fi
kill -9 "$dpid" 2>/dev/null
for pid in $(cat /sys/fs/cgroup/t1/cgroup.procs 2>/dev/null); do
  kill -9 "$pid" 2>/dev/null
done
sleep 1
echo "CGCOMPAT: after kill t1 current=$(cat /sys/fs/cgroup/t1/pids.current 2>/dev/null)"

# --- cfs bandwidth test: 1ms quota per 100ms period ---
mkdir /sys/fs/cgroup/t2 2>/dev/null
echo "1000 100000" > /sys/fs/cgroup/t2/cpu.max
echo "CGCOMPAT: t2 cpu.max=$(cat /sys/fs/cgroup/t2/cpu.max)"
/busybox sh -c 'i=0; while [ $i -lt 30000 ]; do i=$((i+1)); done; echo CPU_LOOP_DONE' &
cpid=$!
echo "$cpid" > /sys/fs/cgroup/t2/cgroup.procs
echo "CGCOMPAT: moved pid $cpid to t2"
n=0
done=0
while [ $n -lt 40 ]; do
  if ! kill -0 "$cpid" 2>/dev/null; then done=1; break; fi
  sleep 1
  n=$((n+1))
done
if [ "$done" -eq 1 ]; then
  echo "CGCOMPAT_CFS_PASS: throttled CPU loop completed"
else
  echo "CGCOMPAT_FAIL: throttled CPU loop did not complete"
  kill -9 "$cpid" 2>/dev/null
fi
wait "$cpid" 2>/dev/null
echo "CGCOMPAT: t2 current=$(cat /sys/fs/cgroup/t2/pids.current 2>/dev/null) cpu.max=$(cat /sys/fs/cgroup/t2/cpu.max 2>/dev/null)"

echo "CGCOMPAT_DONE"
poweroff -f
while :; do sleep 3600; done
