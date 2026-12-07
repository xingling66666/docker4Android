#!/system/bin/sh
# docker4android late-start service.
MODDIR=${0%/*}
[ "$MODDIR" = "$0" ] && MODDIR=.

# 1) Load lkm4ctr (real USER/PID/IPC/NET namespaces) so containerd/runc/dockerd can start.
if [ -x "$MODDIR/control.sh" ]; then
    "$MODDIR/control.sh" boot
fi

# 2) Start host Docker-bridge networking watchdog (detached, runs forever, self-heals).
if [ -x "$MODDIR/docker-fwd.sh" ]; then
    if command -v setsid >/dev/null 2>&1; then
        setsid "$MODDIR/docker-fwd.sh" </dev/null >/dev/null 2>&1 &
    else
        nohup "$MODDIR/docker-fwd.sh" </dev/null >/dev/null 2>&1 &
    fi
fi
