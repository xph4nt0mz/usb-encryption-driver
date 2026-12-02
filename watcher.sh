#!/bin/bash
# STUB watcher -- replace with the real one later.
# Proves the service started it after the USB was mounted.
echo "$(date) watcher started, USB at /media/usb" >> /tmp/watcher.log
trap 'echo "$(date) watcher stopped" >> /tmp/watcher.log; exit 0' TERM
while true; do sleep 5; done
