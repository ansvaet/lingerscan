#!/usr/bin/env bash
# Swap experiment in a throwaway VM: does a secret that was wiped in RAM survive on disk?
#
# Boots the host's own kernel in QEMU with a tiny initramfs (victim + lingerscan) and a blank
# virtual disk used as swap. Needs no root and does not touch the host's swap.
# Usage: experiments/swap_vm.sh [build-dir]      Requires: qemu-system-x86_64, cpio, /dev/kvm
set -euo pipefail

build=$(realpath "${1:-build}")
modules=/lib/modules/$(uname -r)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
root=$work/root
mkdir -p "$root"/{bin,lib64,proc,sys,dev,tmp,cg,usr}

for tool in bash mount mkswap swapon swapoff sleep cat mkdir mkfifo insmod uname dd; do
    cp -L "$(PATH=$PATH:/usr/sbin type -P "$tool")" "$root/bin/"
done
cp "$build/lingerscan" "$build/tests/victim" "$root/bin/"
for f in "$root"/bin/*; do ldd "$f" 2>/dev/null | grep -oE '/[^ ]+' || true; done | sort -u |
    while read -r lib; do cp -L "$lib" "$root/lib64/"; done
ln -s lib64 "$root/lib"
ln -s ../lib64 "$root/usr/lib64"

# virtio_blk is built into Fedora kernels; elsewhere it may be a compressed module.
module=$(find "$modules" -name 'virtio_blk.ko*' | head -1)
case $module in
    *.xz) xz -dc "$module" > "$root/virtio_blk.ko" ;;
    *.zst) zstd -dqc "$module" > "$root/virtio_blk.ko" ;;
    *.ko) cp "$module" "$root/virtio_blk.ko" ;;
esac

cat > "$root/init" <<'INIT'
#!/bin/bash
export PATH=/bin
mount -t proc p /proc; mount -t sysfs s /sys; mount -t devtmpfs d /dev
mount -t tmpfs t /tmp; mount -t cgroup2 c /cg
[ -f /virtio_blk.ko ] && insmod /virtio_blk.ko
sleep 0.5
marker=Tr4ce-Me-7391-Qx9vZk2Wp
swap() { echo "=== $1"; lingerscan raw /dev/vda --needle $marker --partial 6; }

echo "=== kernel $(uname -r), zswap: $(cat /sys/module/zswap/parameters/enabled 2>/dev/null)"
mkswap /dev/vda > /dev/null; swapon /dev/vda
swap "control: swap before the marker is typed"

# The victim lives in its own cgroup, so exactly its memory can be pushed out.
echo +memory > /cg/cgroup.subtree_control; mkdir /cg/victim
mkfifo /tmp/in
( echo $BASHPID > /cg/victim/cgroup.procs; exec victim < /tmp/in > /tmp/out ) &
exec 3> /tmp/in
echo $marker >&3; sleep 0.5
pid=$(cat /cg/victim/cgroup.procs)
echo "64M swappiness=200" > /cg/victim/memory.reclaim 2>/dev/null ||
    echo 64M > /cg/victim/memory.reclaim 2>/dev/null   # an error only means "less than 64M reclaimed"
sleep 1
swap "swap after eviction ($(cat /cg/victim/memory.swap.current) bytes swapped out)"

echo wipe >&3; sleep 0.5
echo "=== RAM after explicit_bzero"; lingerscan scan $pid --needle $marker --partial 6
swap "swap after explicit_bzero"
echo quit >&3; exec 3>&-; sleep 0.5
swap "swap after the victim exited"
swapoff /dev/vda; mkswap -f /dev/vda > /dev/null 2>&1
swap "swap after swapoff + mkswap"
dd if=/dev/zero of=/dev/vda bs=1M conv=fsync 2> /dev/null
swap "swap after zeroing the device"
echo "=== done"
echo o > /proc/sysrq-trigger; sleep 5
INIT
chmod +x "$root/init"
(cd "$root" && find . | cpio -o -H newc --quiet | gzip -1) > "$work/initrd.gz"
truncate -s 256M "$work/swap.img"

timeout 120 qemu-system-x86_64 -enable-kvm -cpu host -m 512 -smp 2 -nodefaults -nographic -serial stdio \
    -no-reboot -kernel "$modules/vmlinuz" -initrd "$work/initrd.gz" \
    -append "console=ttyS0 quiet loglevel=3 panic=-1" \
    -drive "file=$work/swap.img,format=raw,if=virtio" < /dev/null | tr -d '\r' | sed -n '/=== kernel/,/=== done/p' \
    | tee "$work/log"
grep -q '=== done' "$work/log" || { echo "VM did not finish the experiment" >&2; exit 1; }
