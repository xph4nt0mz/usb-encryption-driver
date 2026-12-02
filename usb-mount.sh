#!/bin/bash
# usb-mount.sh mount|unmount <partition name, e.g. sda1>
# Mounts the USB stick at a fixed folder so the watcher always knows where it is.
MOUNT_POINT=/media/usb
ACTION=$1
DEV=/dev/$2

log() { logger -t usb-encrypt "$*"; echo "$*"; }

case "$ACTION" in
  mount)
    mkdir -p "$MOUNT_POINT"
    if mountpoint -q "$MOUNT_POINT"; then
      log "$MOUNT_POINT already mounted, skipping"
      exit 0
    fi
    FSTYPE=$(blkid -o value -s TYPE "$DEV")
    case "$FSTYPE" in
      vfat|exfat|ntfs) OPTS="umask=000" ;;   # FAT-style sticks: let any user read/write
      *)               OPTS="defaults" ;;
    esac
    if mount -o "$OPTS" "$DEV" "$MOUNT_POINT"; then
      log "mounted $DEV ($FSTYPE) at $MOUNT_POINT"
    else
      log "FAILED to mount $DEV"
      exit 1
    fi
    ;;
  unmount)
    sync
    # -l (lazy) still works if the stick was already yanked out
    umount "$MOUNT_POINT" 2>/dev/null || umount -l "$MOUNT_POINT" 2>/dev/null
    log "unmounted $MOUNT_POINT"
    ;;
  *)
    echo "usage: $0 mount|unmount <partition>"; exit 1 ;;
esac
