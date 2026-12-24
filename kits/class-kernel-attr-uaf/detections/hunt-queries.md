 Hunt query — kernel attribute-handler UAF class (read-only)
Purpose: find the exposed surface of this bug class on a Linux host WITHOUT
triggering anything. No writes, no scanning of other machines. Run as root for
full visibility, but every command here is a read/stat.

# 1. Are we running an NVMe-oF TARGET (nvmet) at all? Presence = highest exposure.
lsmod 2>/dev/null | grep -E '^nvmet' && echo "nvmet module LOADED (target exposure)"
find /sys/kernel/config -maxdepth 2 -name 'nvmet*' 2>/dev/null
systemctl list-units --type=service 2>/dev/null | grep -iE 'nvmet|nvme-tcp|nvmeof'

# 2. Enumerate every NVMe / storage tunable attribute that belongs to the class.
#    (These are the show/store pairs whose locking you want to audit.)
find /sys/class/nvme -name 'dhchap*' 2>/dev/null
find /sys/class/nvme -name 'queue_count' 2>/dev/null
find /sys/kernel/config/nvmet -type f 2>/dev/null | grep -iE 'psk|chap|tls|key' 2>/dev/null

# 3. Is configfs mounted, and is it writable from a container namespace?
mount | grep -E 'configfs'
# A writable /sys or configfs inside an unprivileged container is the amplifier.
findmnt -o TARGET,OPTIONS /sys 2>/dev/null

# 4. driver_override attributes present (rpmsg / fsl-mc / generic class).
find /sys -name driver_override 2>/dev/null | head -50

# 5. f2fs tuning attributes (critical_task_priority class).
find /sys/fs/f2fs -maxdepth 2 -type f 2>/dev/null | head

# 6. gpio-aggregator nodes (module-global store-handler class).
find /sys -path '*gpio-aggregator*' 2>/dev/null | head

# 7. Who can grant the precondition — effective capabilities / privileged containers.
grep -l 'CAP_SYS_ADMIN' /proc/*/status 2>/dev/null | head
command -v capsh >/dev/null && capsh --print 2>/dev/null | grep -i 'current:'

# 8. Kernel hardening posture that raises the cost of heap corruption.
for c in SLAB_FREELIST_HARDENED SLAB_FREELIST_RANDOM HARDENED_USERCOPY \
         STATIC_USERMODEHELPER RANDSTRUCT; do
  grep -q "CONFIG_$c=y" /boot/config-$(uname -r) 2>/dev/null && \
    echo "CONFIG_$c=y (good)" || echo "CONFIG_$c NOT set (review)"
done

# 9. Running kernel version vs the reporter's named fixed lines
#    (<=7.3.10, <=6.18.69, <=6.12.123, <=6.6.166, <=6.1.196 — verify against
#     the published advisory before acting; these came from Full Disclosure 2026-12-22).
uname -r

Notes:
- Nothing above writes to a sysfs attribute or opens one for write. It only
  lists, greps and reads. It will not exercise the race.
- Cross-reference the attribute list against the source tree of your kernel to
  spot unlocked show/store handlers (see FORESIGHT.md "Audit method").
