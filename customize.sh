#!/system/bin/sh
# KernelSU sources this during install (MODPATH = extracted module dir).
if [ -z "$MODPATH" ] || [ ! -d "$MODPATH" ]; then
    abort "Invalid module path: $MODPATH"
fi
chmod -R 0755 "$MODPATH" 2>/dev/null
# kernel module files should stay readable, not executable
if [ -d "$MODPATH/kmi" ]; then
    for f in "$MODPATH"/kmi/*.ko; do [ -e "$f" ] && chmod 0644 "$f"; done
fi
