#!/busybox sh
# cgroup pids/cfs compatibility smoke test for the lkm4ctr QEMU initramfs.
# Uses only busybox applets known to be built into the test busybox
# (sh, mount, mkdir, insmod, sleep, kill, uname) plus shell builtins.
export PATH=/bin:/sbin:/usr/bin:/usr/sbin

mkdir -p /proc /sys /dev /tmp /sys/fs/cgroup
mount -t proc proc /proc 2>/dev/null
mount -t sysfs sysfs /sys 2>/dev/null
mount -t devtmpfs devtmpfs /dev 2>/dev/null
mount -t cgroup2 none /sys/fs/cgroup 2>/dev/null
echo "CGCOMPAT: kernel=$(uname -r)"

insmod /lkm4ctr.ko
rc=$?
echo "CGCOMPAT: insmod rc=$rc"
if [ $rc -ne 0 ]; then
  echo "CGCOMPAT_FAIL: insmod failed"
  echo o > /proc/sysrq-trigger 2>/dev/null
  while :; do sleep 3600; done
fi
sleep 1

read ctrl < /sys/fs/cgroup/cgroup.controllers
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
read pmax < /sys/fs/cgroup/t1/pids.max 2>/dev/null
read cmax < /sys/fs/cgroup/t1/cpu.max 2>/dev/null
echo "CGCOMPAT: t1 pids.max=$pmax cpu.max=$cmax"

# --- pids limit test: a shell moved into t1 may have at most one child ---
echo 2 > /sys/fs/cgroup/t1/pids.max
/busybox sh -c 'echo $$ > /sys/fs/cgroup/t1/cgroup.procs; sleep 30 & sleep 30 & wait' &
dpid=$!
sleep 1
read cur < /sys/fs/cgroup/t1/pids.current 2>/dev/null
read ev < /sys/fs/cgroup/t1/pids.events 2>/dev/null
echo "CGCOMPAT: pids test driver=$dpid current=$cur events=$ev"
if [ "$cur" = "2" ] && [ -n "$ev" ] && [ "$ev" != "max 0" ]; then
  echo "CGCOMPAT_PIDS_PASS"
else
  echo "CGCOMPAT_FAIL: pids limit not enforced (current=$cur events=$ev)"
fi
kill -9 "$dpid" 2>/dev/null
while read pid; do
  kill -9 "$pid" 2>/dev/null
done < /sys/fs/cgroup/t1/cgroup.procs
sleep 1
read cur2 < /sys/fs/cgroup/t1/pids.current 2>/dev/null
echo "CGCOMPAT: after kill t1 current=$cur2"

# --- cfs bandwidth test: 10ms quota per 100ms period ---
mkdir /sys/fs/cgroup/t2 2>/dev/null
echo "10000 100000" > /sys/fs/cgroup/t2/cpu.max
read cmax2 < /sys/fs/cgroup/t2/cpu.max
echo "CGCOMPAT: t2 cpu.max=$cmax2"
/busybox sh -c 'i=0; while [ $i -lt 30000 ]; do i=$((i+1)); done; echo CPU_LOOP_DONE' &
cpid=$!
echo "$cpid" > /sys/fs/cgroup/t2/cgroup.procs
echo "CGCOMPAT: moved pid $cpid to t2"
n=0
done=0
parked=0
while [ $n -lt 40 ]; do
  if ! kill -0 "$cpid" 2>/dev/null; then done=1; break; fi
  if [ -r "/proc/$cpid/stat" ]; then
    read stline < "/proc/$cpid/stat" 2>/dev/null
    set -- $stline
    st=$3
    case "$st" in S|D|T) parked=$((parked+1)) ;; esac
  fi
  sleep 1
  n=$((n+1))
done
echo "CGCOMPAT: cfs loop done=$done parked_samples=$parked"
if [ "$done" -eq 1 ] && [ "$parked" -gt 0 ]; then
  echo "CGCOMPAT_CFS_PASS: throttled CPU loop completed after parking"
else
  echo "CGCOMPAT_FAIL: cfs throttling not observed (done=$done parked=$parked)"
  kill -9 "$cpid" 2>/dev/null
fi
wait "$cpid" 2>/dev/null
read cur3 < /sys/fs/cgroup/t2/pids.current 2>/dev/null
read cmax3 < /sys/fs/cgroup/t2/cpu.max 2>/dev/null
echo "CGCOMPAT: t2 current=$cur3 cpu.max=$cmax3"

echo "CGCOMPAT_DONE"
echo o > /proc/sysrq-trigger 2>/dev/null
while :; do sleep 3600; done

