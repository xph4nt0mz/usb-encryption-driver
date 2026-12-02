#!/bin/bash
# One-time setup for the demo. Run from anywhere:  sudo ./setup.sh
set -e

# ---- project settings ----
MODULE_NAME="encdriver"       # encdriver.ko = mydriver.o + crypto_core.o
DRIVER_NAME="mydriver"        # name passed to register_chrdev(255, "mydriver", &fops)
WATCHER_FILE="watcher.sh"     # watcher file in the repo (rename when Ahman's is in)
ENC_DEV="/dev/mydriver"       # minor 0 = encrypt
DEC_DEV="/dev/mydecrypt"      # minor 1 = decrypt
# -------------------------------------------

if [ "$EUID" -ne 0 ]; then echo "Run with sudo: sudo ./setup.sh"; exit 1; fi
REPO_DIR="$(cd "$(dirname "$0")" && pwd)"
SRC_DIR="$REPO_DIR/src"
cd "$SRC_DIR"

echo "[1/5] Building kernel module and setKey..."
make clean && make
gcc -o setKey setKey.c

echo "[2/5] Loading kernel module..."
if lsmod | grep -q "^$MODULE_NAME "; then
  rmmod "$MODULE_NAME"          # reload so the newest build is used
fi
insmod "$SRC_DIR/$MODULE_NAME.ko"

echo "      Creating device files..."
# register_chrdev() doesn't create /dev entries, so look up the major
# number the kernel assigned and make them by hand.
MAJOR=$(awk -v name="$DRIVER_NAME" '$2 == name {print $1}' /proc/devices)
if [ -z "$MAJOR" ]; then
  echo "ERROR: '$DRIVER_NAME' not found in /proc/devices. Check DRIVER_NAME."
  exit 1
fi
rm -f "$ENC_DEV" "$DEC_DEV"
mknod "$ENC_DEV" c "$MAJOR" 0
mknod "$DEC_DEV" c "$MAJOR" 1
chmod 666 "$ENC_DEV" "$DEC_DEV"
echo "      $ENC_DEV (major $MAJOR, minor 0), $DEC_DEV (major $MAJOR, minor 1)"

echo "[3/5] Installing helper scripts..."
install -m 755 "$REPO_DIR/usb-mount.sh"     /usr/local/bin/usb-mount.sh
install -m 755 "$REPO_DIR/$WATCHER_FILE"    /usr/local/bin/usb-watcher

echo "[4/5] Installing udev rule and systemd service..."
install -m 644 "$REPO_DIR/usb-encrypt@.service"  /etc/systemd/system/usb-encrypt@.service
install -m 644 "$REPO_DIR/99-usb-encrypt.rules"  /etc/udev/rules.d/99-usb-encrypt.rules
systemctl daemon-reload
udevadm control --reload-rules

echo "[5/5] Creating drop folder..."
REAL_USER="${SUDO_USER:-$USER}"
DROP_DIR="$(getent passwd "$REAL_USER" | cut -d: -f6)/ToUSB"
mkdir -p "$DROP_DIR"
chown "$REAL_USER":"$REAL_USER" "$DROP_DIR"

echo
echo "Setup done. Plug in the USB stick."
echo "  Check mount:   ls /media/usb"
echo "  Check logs:    journalctl -t usb-encrypt -f"
