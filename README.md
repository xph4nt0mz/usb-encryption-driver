# USB Drive Encryption Device Driver (COSC 439, Project 5, Team 6)

Authors: Ahman Evans and Joel Kezaala

A Linux kernel module that automatically encrypts files that land on a USB drive and decrypts them only when the owner supplies the private key.

- Encryption: AES-256-GCM per file; the file key is wrapped with a hardcoded RSA-2048 public key (`src/pub_key.h`).
- Output format: `ENC1` marker, wrapped key, IV, ciphertext, GCM tag (the file grows by exactly 292 bytes).
- Decryption: the private key is loaded from a file into the kernel with `setKey`, used once, then wiped.

## Requirements

Ubuntu Linux (tested on arm64, kernel 7.0.0-34 and 7.0.0-43, in a UTM virtual machine), with sudo:

    sudo apt install build-essential linux-headers-$(uname -r) dosfstools

## Files

- `src/mydriver.c` (Joel): character devices, buffering, key loading
- `src/crypto_core.c`, `crypto_core.h` (Ahman): AES-GCM and RSA key wrap
- `src/autoenc.c`, `autoenc.h` (Ahman): in-kernel scanner that encrypts new files automatically
- `src/pub_key.h`: hardcoded RSA public key
- `src/enc_ioctl.h`, `src/setKey.c` (Joel): ioctl definition and the program that loads the private key
- `src/Makefile`: builds one module, `encdriver.ko`, from mydriver.c, crypto_core.c and autoenc.c
- `99-usb-encrypt.rules`, `usb-encrypt@.service`, `usb-mount.sh`, `watcher.sh`, `setup.sh` (Joel): helper scripts. The udev rule starts a systemd service when a USB partition is plugged in, and the service mounts it at `/media/usb`. They do no encryption. `watcher.sh` is a placeholder that only writes a log line. `setup.sh` builds and loads the module, creates device files and installs the helpers.

## 1. Build

    cd src
    make clean && make
    gcc -o setKey setKey.c

The build ends with `encdriver.ko`. Compiler and pahole version warnings are harmless. If loading later fails with `Invalid module format`, the kernel changed since the build: run `make clean && make` again.

## 2. Create and mount a virtual USB drive

    dd if=/dev/zero of=~/usb.img bs=1M count=64
    mkfs.vfat -F 16 ~/usb.img
    sudo mkdir -p /mnt/usb
    sudo mount -o loop,uid=$(id -u),gid=$(id -g) ~/usb.img /mnt/usb

Check with `mount | grep /mnt/usb`. A physical flash drive works the same way: mount its partition at `/mnt/usb`.

## 3. Load the module with automatic encryption on

    sudo rmmod encdriver 2>/dev/null
    sudo insmod encdriver.ko watch_dir=/mnt/usb
    sudo dmesg | tail -2

Expected log: `auto-encrypt watching /mnt/usb every 1000 ms`. Without `watch_dir`, the scanner is off. The optional `scan_ms` parameter sets the scan interval (default 1000, minimum 200).

The scanner encrypts every regular file in the watched folder, including files already there, so use a spare drive or an empty subfolder (for example `watch_dir=/mnt/usb/demo`).

## 4. Create the decrypt device file (if missing)

    MAJOR=$(awk '$2=="mydriver"{print $1}' /proc/devices)
    sudo mknod /dev/mydecrypt c $MAJOR 1
    sudo chmod 666 /dev/mydecrypt

(Running `sudo ./setup.sh` from the repository root also creates the device files, but it loads the module without `watch_dir`.)

## 5. Encrypt a file

    echo "This is a secret test file" > /tmp/secret.txt
    cp /tmp/secret.txt /mnt/usb/
    sleep 3
    sudo dmesg | tail -1
    xxd /mnt/usb/secret.txt | head -3

Expected: the log shows `auto-encrypted secret.txt (... -> ... bytes)` and the file begins with `454e 4331` (`ENC1`). Copying the file onto the drive is an ordinary user-space step; the kernel module encrypts what arrives.

## 6. Decrypt with the private key

The private key is a DER file (for example `~/keys/priv.der`). It is not stored in the repository.

    cp /mnt/usb/secret.txt /tmp/back.enc
    ./setKey ~/keys/priv.der
    cat /tmp/back.enc > /dev/mydecrypt && cat /dev/mydecrypt > /tmp/back.txt
    diff /tmp/secret.txt /tmp/back.txt && echo SAME

Expected: `private key loaded (... bytes)` and then `SAME`. The key is wiped after one use, so run `setKey` again before each decryption.

## 7. Access control check (no key)

    cat /tmp/back.enc > /dev/mydecrypt; cat /dev/mydecrypt; sudo dmesg | tail -1

Expected: no output, and a log line saying no private key is loaded.

## 8. Unload and clean up

    sudo rmmod encdriver
    sync
    sudo umount /mnt/usb

## Troubleshooting

- `Invalid module format`: rebuild with `make clean && make`.
- No `auto-encrypted` line: wait a few seconds, check `lsmod | grep encdriver`, and make sure `watch_dir` starts with `/`.
- `Permission denied` on the drive: remount with the `uid=` and `gid=` options in step 2.
- `/dev/mydecrypt` not found: run step 4.

## Limitations

- The scanner polls once a second, so a copied file is plaintext on the drive for up to about a second before it is encrypted.
- Nothing in this repository copies files from the PC to the drive automatically; the drop-folder watcher is a placeholder.
- Files over 1 MB are skipped. The scanner watches one folder and ignores subfolders and dotfiles.
- Decryption is manual (load the key, then pass the file through `/dev/mydecrypt`).
