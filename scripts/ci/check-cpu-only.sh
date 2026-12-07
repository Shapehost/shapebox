#!/bin/sh
# Fail before tests if the execution namespace exposes graphics devices.
set -eu
for device in /dev/dri /dev/nvidia* /dev/kfd; do
  if [ -e "$device" ]; then
    echo "::error::GPU device visible to CI: $device"
    exit 1
  fi
done
