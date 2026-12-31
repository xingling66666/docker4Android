#!/busybox sh
# cgroup pids/cfs compatibility smoke test for the lkm4ctr QEMU initramfs.
# Invoke busybox applets through /busybox explicitly (as upstream tests do).
export PATH=/bin:/sbin:/usr/bin:/usr/sbin

/busybox mkdir -p /proc /sys /dev /tmp /sys/fs/cgroup
/busybox mount -t proc proc /proc
/busybox mount -t sysfs sysfs /sys
/busybox mount -t tmpfs tmpfs /dev 2>/dev/null
/busybox mknod /dev/null c 1 3 2>/dev/null
/busybox chmod 666 /dev/null 2>/dev/null
/busybox mount -t cgroup2 cgroup2 /sys/fs/cgroup
echo "CGCOMPAT: mount rc=$?"
echo "CGCOMPAT: kernel=$(/busybox uname -r)"

/busybox insmod /lkm4ctr.ko
rc=$?
echo "CGCOMPAT: insmod rc=$rc"
if [ $rc -ne 0 ]; then
  echo "CGCOMPAT_FAIL: insmod failed"
  /busybox poweroff -f
  while :; do /busybox sleep 3600; done
fi
/busybox sleep 1

ctrl=$(/busybox cat /sys/fs/cgroup/cgroup.controllers)
echo "CGCOMPAT: controllers=$ctrl"
case " $ctrl " in
  *" pids "*) echo "CGCOMPAT: controllers lists pids" ;;
  *) echo "CGCOMPAT_FAIL: pids missing from cgroup.controllers" ;;
esac

/busybox mkdir /sys/fs/cgroup/t1
for f in pids.max pids.current pids.peak pids.events cpu.max; do
  if [ -e "/sys/fs/cgroup/t1/$f" ]; then
    echo "CGCOMPAT: file $f present"
  else
    echo "CGCOMPAT_FAIL: missing $f"
  fi
done
echo "CGCOMPAT: t1 pids.max=$(/busybox cat /sys/fs/cgroup/t1/pids.max) cpu.max=$(/busybox cat /sys/fs/cgroup/t1/cpu.max)"

# --- pids limit test: a shell moved into t1 may have at most one child ---
echo 2 > /sys/fs/cgroup/t1/pids.max
/busybox sh -c 'echo $$ > /sys/fs/cgroup/t1/cgroup.procs; /busybox sleep 30 & /busybox sleep 30 & wait' &
dpid=$!
/busybox sleep 1
cur=$(/busybox cat /sys/fs/cgroup/t1/pids.current)
ev=$(/busybox cat /sys/fs/cgroup/t1/pids.events)
echo "CGCOMPAT: pids test driver=$dpid current=$cur events=$ev"
if [ -n "$ev" ] && [ "$ev" != "max 0" ] && [ "$cur" -le 2 ]; then
  echo "CGCOMPAT_PIDS_PASS"
else
  echo "CGCOMPAT_FAIL: pids limit not enforced (current=$cur events=$ev)"
fi
/busybox kill -9 "$dpid"
while read pid; do
  /busybox kill -9 "$pid"
done < /sys/fs/cgroup/t1/cgroup.procs
/busybox sleep 1
echo "CGCOMPAT: after kill t1 current=$(/busybox cat /sys/fs/cgroup/t1/pids.current)"

# --- cfs bandwidth test: 10ms quota per 100ms period ---
/busybox mkdir /sys/fs/cgroup/t2
echo "10000 100000" > /sys/fs/cgroup/t2/cpu.max
echo "CGCOMPAT: t2 cpu.max=$(/busybox cat /sys/fs/cgroup/t2/cpu.max)"
/busybox sh -c 'i=0; while [ $i -lt 100000 ]; do i=$((i+1)); done; echo CPU_LOOP_DONE' &
cpid=$!
echo "$cpid" > /sys/fs/cgroup/t2/cgroup.procs
echo "CGCOMPAT: moved pid $cpid to t2"
n=0
done=0
parked=0
while [ $n -lt 40 ]; do
  if ! /busybox kill -0 "$cpid" 2>/dev/null; then done=1; break; fi
  if [ -r "/proc/$cpid/stat" ]; then
    stline=$(/busybox cat "/proc/$cpid/stat")
    set -- $stline
    st=$3
    case "$st" in S|D|T) parked=$((parked+1)) ;; esac
  fi
  /busybox sleep 1
  n=$((n+1))
done
echo "CGCOMPAT: cfs loop done=$done parked_samples=$parked"
if [ "$done" -eq 1 ] && [ "$parked" -gt 0 ]; then
  echo "CGCOMPAT_CFS_PASS: throttled CPU loop completed after parking"
else
  echo "CGCOMPAT_FAIL: cfs throttling not observed (done=$done parked=$parked)"
  /busybox kill -9 "$cpid" 2>/dev/null
fi
wait "$cpid" 2>/dev/null
echo "CGCOMPAT: t2 current=$(/busybox cat /sys/fs/cgroup/t2/pids.current) cpu.max=$(/busybox cat /sys/fs/cgroup/t2/cpu.max)"

echo "CGCOMPAT_DONE"
/busybox poweroff -f
while :; do /busybox sleep 3600; done
