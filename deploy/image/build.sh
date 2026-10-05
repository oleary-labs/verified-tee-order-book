#!/bin/sh
# Builds the TD image from a vtob-devnet binary: ./build.sh <binary> <mkosi>
# Writes mkosi.output/vtob-td.raw (the disk), vtob-td.efi (the UKI),
# vtob-td.roothash, and image.tar.gz for GCE.
set -eu
cd "$(dirname "$0")"
bin=$1
mkosi=${2:-mkosi}
install -D -m 0755 "$bin" mkosi.extra/usr/bin/vtob-devnet
"$mkosi" -f build
cd mkosi.output
# GCE wants a raw disk named disk.raw in a tarball, a whole number of GiB
# long; the backup GPT header must move to the new end. Both steps are
# deterministic, so the boot disk's GPT (measured into RTMR1) is too.
cp --sparse=always vtob-td.raw disk.raw
size=$(stat -c %s disk.raw)
gib=$(( (size + (1 << 30) - 1) >> 30 ))
truncate -s "${gib}G" disk.raw
sfdisk --relocate gpt-bak-std disk.raw
head -c 1048576 disk.raw > gpt.bin
tar --format=oldgnu --sparse --mtime=@1790000000 --owner=0 --group=0 -czf image.tar.gz disk.raw
sha256sum disk.raw vtob-td.efi vtob-td.roothash* gpt.bin > SHA256SUMS
cat SHA256SUMS
