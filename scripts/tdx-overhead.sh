#!/bin/sh
# TDX overhead (implementation plan, chunk 9): the same measurements on a
# TDX VM and a non-TDX VM of the same machine type. Run on each:
#
#   scripts/tdx-overhead.sh <vtob binary> <output dir> [peer IP for network tests]
#
# Stages from chunks 2-8 (CPU and memory: TDX encrypts memory and adds exit
# costs), then disk and network I/O (TDX bounces device I/O through shared
# buffers). The peer runs `iperf3 -s -p 27055` and `tdx-overhead.sh --echo`
# (port 27056): the vtob network admits only TCP 27000-27060 between VMs.
# ONLY=network runs just the network tests.
set -u
if [ "${1:-}" = "--echo" ]; then
    exec python3 -c '
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 27056)); s.listen(8)
while True:
    c, _ = s.accept(); c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    while (b := c.recv(64)):
        c.sendall(b)
    c.close()
'
fi
vtob=$1
out=$2
peer=${3:-}
mkdir -p "$out"
run() {
    name=$1
    shift
    echo "== $name: $*"
    start=$(date +%s.%N)
    "$@" > "$out/$name.txt" 2>&1
    echo "   $(echo "$(date +%s.%N) - $start" | bc) s, exit $?"
}

{
    uname -a
    nproc
    grep -m1 'model name' /proc/cpuinfo
    free -g | head -2
    ls /sys/class/misc/tdx_guest >/dev/null 2>&1 && echo "TDX guest: yes" || echo "TDX guest: no"
    dmesg 2>/dev/null | grep -i -m3 'tdx\|memory encryption' || true
} > "$out/system.txt" 2>&1

if [ "${ONLY:-}" != network ]; then
run book-bench "$vtob" book-bench --duration-secs 30
run state-bench "$vtob" state-bench --duration-secs 30
run merkle-bench "$vtob" merkle-bench
run ingress-bench "$vtob" ingress-bench
run ordering-bench "$vtob" ordering-bench
run recovery-bench "$vtob" recovery-bench --orders 1000000 --threads 4
run feed-bench "$vtob" feed-bench --secs 20 --subscribers 10,100
run session-bench "$vtob" session-bench

# Disk: sequential throughput and synchronous 4 KiB write latency, on the
# boot disk (pd-balanced), bypassing the page cache.
f=/var/tmp/vtob-io-test
{
    echo "write 2 GiB, O_DIRECT:"
    dd if=/dev/zero of=$f bs=1M count=2048 oflag=direct 2>&1 | tail -1
    echo "read 2 GiB, O_DIRECT:"
    dd if=$f of=/dev/null bs=1M iflag=direct 2>&1 | tail -1
    echo "4 KiB writes, O_DSYNC (2,000):"
    dd if=/dev/zero of=$f bs=4k count=2000 oflag=dsync 2>&1 | tail -1
} > "$out/disk.txt" 2>&1
rm -f $f
else
# A second session run: single-client query latency differed most.
run session-bench-2 "$vtob" session-bench --clients 1
fi

if [ -n "$peer" ]; then
    {
        echo "TCP throughput to $peer, 1 stream, 15 s:"
        iperf3 -c "$peer" -p 27055 -t 15 2>&1 | tail -4
        echo "TCP throughput to $peer, 4 streams, 15 s:"
        iperf3 -c "$peer" -p 27055 -t 15 -P 4 2>&1 | tail -4
        echo "TCP round trip to $peer, 64 B, 5,000 times:"
        python3 -c '
import socket, sys, time
c = socket.create_connection((sys.argv[1], 27056)); c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
m = b"x" * 64; t = []
for _ in range(5000):
    a = time.perf_counter(); c.sendall(m); n = 0
    while n < 64:
        n += len(c.recv(64 - n))
    t.append((time.perf_counter() - a) * 1e6)
t.sort()
print("p50 %.0f us, p90 %.0f us, p99 %.0f us, max %.0f us" % (t[2500], t[4500], t[4950], t[-1]))
' "$peer"
    } > "$out/network.txt" 2>&1
fi
echo "done: $out"
