"""Real AF_PACKET GSO checks in a disposable user/network namespace, no sudo.

Only the --inside child may run ip/ethtool or open a network socket. No host
interface, route, VPN, Docker context, external address or service is touched.
The production C builder sends the original payloads by iovec; this independent
Python oracle checks final, software-segmented wire bytes and their SHA-256.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time


SENDER_SOURCE = r'''
/* Invoked only by run_packet_gso_netns.py inside its fresh user/net namespace.
 * The fixture and packet socket are supplied by the independent Python oracle;
 * iovec/header construction is the production implementation. */
#define _GNU_SOURCE
#include "tun_writer.h"
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/uio.h>
#include <unistd.h>

enum { PACKET_BYTES=1500 };
static int read_exact(void *destination,size_t length) {
    uint8_t *bytes=destination;
    while (length) {
        ssize_t n=read(STDIN_FILENO,bytes,length);
        if (n<0 && errno==EINTR) continue;
        if (n<=0) return -1;
        bytes+=(size_t)n;length-=(size_t)n;
    }
    return 0;
}
int main(int argc,char **argv) {
    if (argc!=2) return 1;
    char *end;errno=0;long descriptor=strtol(argv[1],&end,10);
    if (errno || *end || descriptor<0 || descriptor>INT_MAX) return 1;
    uint8_t count,storage[NC_TUN_PACKET_BATCH][PACKET_BYTES],original[sizeof storage];
    const uint8_t *packets[NC_TUN_PACKET_BATCH];size_t lengths[NC_TUN_PACKET_BATCH];
    if (read_exact(&count,1)<0 || (count!=4 && count!=8 && count!=16)) return 1;
    memset(storage,0,sizeof storage);
    for (unsigned i=0;i<count;++i) {
        uint8_t length[2];
        if (read_exact(length,2)<0) return 1;
        lengths[i]=(size_t)length[0]*256+length[1];packets[i]=storage[i];
        if (!lengths[i] || lengths[i]>PACKET_BYTES || read_exact(storage[i],lengths[i])<0) return 1;
    }
    memcpy(original,storage,sizeof original);
    const uint8_t source[6]={2,0,0,0,7,1},gateway[6]={2,0,0,0,7,2};
    nc_tun_packet_gso aggregate;
    size_t segments=nc_tun_packet_tcp_batch(&aggregate,gateway,source,packets,lengths,count,count,NULL);
    if (segments!=count || aggregate.segments!=count || memcmp(storage,original,sizeof storage)) {
        fprintf(stderr,"FAIL packet_gso_netns production_batch segments=%zu expected=%u\n",segments,count);
        return 1;
    }
    ssize_t n;
    do { n=writev((int)descriptor,aggregate.vectors,(int)(3+segments)); } while (n<0 && errno==EINTR);
    if (n<0 || (size_t)n!=aggregate.bytes) {
        fprintf(stderr,"FAIL packet_gso_netns writev errno=%d bytes=%zd expected=%zu\n",errno,n,aggregate.bytes);
        return 1;
    }
    if (memcmp(storage,original,sizeof storage)) {
        fputs("FAIL packet_gso_netns changed_source_slots\n",stderr);return 1;
    }
    printf("PASS packet_gso_netns send segments=%u\n",count);return 0;
}
'''

LEFT = "t072-gso-tx"
RIGHT = "t072-gso-rx"
SOURCE_MAC = bytes.fromhex("020000000701")
DEST_MAC = bytes.fromhex("020000000702")
SOURCE = socket.inet_aton("198.51.100.1")
DEST = socket.inet_aton("192.0.2.2")
SOL_PACKET = 263
PACKET_VNET_HDR = 15


class NeedsContext(Exception):
    pass


def checksum(data):
    """Internet checksum, independent of the C packet builder."""
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def fixture(count):
    payload = bytes((i * 37 + 11) & 255 for i in range((count - 1) * 1000 + 317))
    packets = []
    for index in range(count):
        data = payload[index * 1000:(index + 1) * 1000]
        flags = 0x18 if index + 1 == count else 0x10
        # Include stable TCP options so hdr_len/csum_start are checked beyond
        # the minimum header. An odd final data length checks checksum padding.
        tcp = struct.pack("!HHIIBBHHH", 43072, 443, 100000 + index * 1000,
                          271828, 0x80, flags, 32768, 0, 0)
        tcp += bytes.fromhex("0101080a1122334455667788")
        pseudo = SOURCE + DEST + struct.pack("!BBH", 0, 6, len(tcp) + len(data))
        tcp = tcp[:16] + struct.pack("!H", checksum(pseudo + tcp + data)) + tcp[18:]
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp) + len(data),
                         900 + index, 0x4000, 64, 6, 0, SOURCE, DEST)
        ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
        packets.append(ip + tcp + data)
    return packets, payload


def command(argv):
    completed = subprocess.run(argv, text=True, capture_output=True, timeout=10)
    if completed.returncode:
        raise NeedsContext("stage=setup command=%s output=%s" %
                           (argv[0], (completed.stderr or completed.stdout).strip()))
    return completed.stdout


def verify_segment(frame, index, count, expected_data):
    if len(frame) < 14 + 20 + 32 or frame[:6] != DEST_MAC or frame[6:12] != SOURCE_MAC or frame[12:14] != b"\x08\x00":
        raise AssertionError("Ethernet header")
    ip = frame[14:]
    ip_len = (ip[0] & 15) * 4
    total = struct.unpack_from("!H", ip, 2)[0]
    if ip[0] != 0x45 or total != len(ip) or ip[8] != 63 or ip[9] != 6:
        raise AssertionError("IPv4 length/version/TTL/protocol")
    if checksum(ip[:ip_len]) != 0 or ip[12:16] != SOURCE or ip[16:20] != DEST:
        raise AssertionError("IPv4 checksum/addresses")
    tcp = ip[ip_len:]
    tcp_len = (tcp[12] >> 4) * 4
    expected_flags = 0x18 if index + 1 == count else 0x10
    if tcp_len != 32 or tcp[13] != expected_flags:
        raise AssertionError("TCP header length/flags")
    if struct.unpack_from("!HHII", tcp) != (43072, 443, 100000 + index * 1000, 271828):
        raise AssertionError("TCP ports/sequence/acknowledgement or packet order")
    if tcp[20:32] != bytes.fromhex("0101080a1122334455667788"):
        raise AssertionError("TCP options")
    pseudo = SOURCE + DEST + struct.pack("!BBH", 0, 6, len(tcp))
    if checksum(pseudo + tcp) != 0:
        raise AssertionError("TCP checksum")
    if tcp[tcp_len:] != expected_data:
        raise AssertionError("TCP payload")
    return tcp[tcp_len:]


def is_fixture_frame(frame):
    return (len(frame) >= 34 and frame[:6] == DEST_MAC and
            frame[6:12] == SOURCE_MAC and frame[12:14] == b"\x08\x00" and
            frame[26:30] == SOURCE and frame[30:34] == DEST)


def run_case(sender, tx, rx, count):
    packets, expected = fixture(count)
    binary = bytes([count]) + b"".join(struct.pack("!H", len(p)) + p for p in packets)
    sent = subprocess.run([sender, str(tx.fileno())], input=binary, capture_output=True,
                          pass_fds=(tx.fileno(),), timeout=5)
    if sent.returncode:
        raise AssertionError(sent.stderr.decode(errors="replace").strip() or "sender failed")
    received = []
    deadline = time.monotonic() + 3
    while len(received) < count:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise AssertionError("segment count=%d expected=%d" % (len(received), count))
        rx.settimeout(remaining)
        frame = rx.recv(65536)
        if not is_fixture_frame(frame):
            continue
        index = len(received)
        data = expected[index * 1000:(index + 1) * 1000]
        received.append(verify_segment(frame, index, count, data))
    # A successful group must produce exactly N fixture frames, with no
    # trailing giant skb or duplicate. Ignore automatic IPv6 link-local/DAD
    # traffic, which can appear despite no explicitly assigned IP addresses.
    deadline = time.monotonic() + 0.1
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        rx.settimeout(remaining)
        try:
            extra = rx.recv(65536)
        except TimeoutError:
            break
        if is_fixture_frame(extra):
            raise AssertionError("extra fixture frame after expected segment count")
    actual = hashlib.sha256(b"".join(received)).hexdigest()
    if actual != hashlib.sha256(expected).hexdigest():
        raise AssertionError("reassembled SHA-256")
    print("PASS packet_gso_netns segments=%d ipv4_csum tcp_csum ttl=63 sha256=%s" %
          (count, actual), flush=True)


def inside(sender):
    # This guard precedes every network action; --inside alone cannot touch
    # interfaces in the invoking process's network or user namespace.
    for kind in ("net", "user"):
        previous = os.environ.get("NC_T072_PARENT_" + kind.upper())
        if not previous or str(os.stat("/proc/self/ns/" + kind).st_ino) == previous:
            raise NeedsContext("stage=namespace_guard kind=" + kind)
    for tool in ("ip", "ethtool"):
        if not shutil.which(tool):
            raise NeedsContext("stage=tool_missing tool=" + tool)
    command(["ip", "link", "add", LEFT, "type", "veth", "peer", "name", RIGHT])
    # All objects belong to this process's fresh netns. Namespace exit removes
    # the pair even on exceptions; no host or shared object is deleted.
    command(["ip", "link", "set", LEFT, "address", SOURCE_MAC.hex(":")])
    command(["ip", "link", "set", RIGHT, "address", DEST_MAC.hex(":")])
    for interface in (LEFT, RIGHT):
        command(["ip", "link", "set", interface, "mtu", "1500", "up"])
    command(["ethtool", "-K", RIGHT, "tso", "off", "gso", "off", "gro", "off"])
    # veth carries CHECKSUM_PARTIAL internally. Force the transmit device's
    # software fallback to make final checksums and individual segments visible
    # at AF_PACKET, as on an egress device without hardware offload.
    command(["ethtool", "-K", LEFT, "tso", "off", "gso", "off", "tx", "off"])
    features = command(["ethtool", "-k", RIGHT])
    for name in ("tcp-segmentation-offload", "generic-segmentation-offload", "generic-receive-offload"):
        if not any(line.startswith(name + ": off") for line in features.splitlines()):
            raise NeedsContext("stage=receiver_features feature=" + name)
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as rx:
        rx.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
        rx.bind((RIGHT, 0))
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x800)) as tx:
            tx.setsockopt(SOL_PACKET, PACKET_VNET_HDR, 1)
            # Deliberately no PACKET_QDISC_BYPASS: kernel segmentation is needed.
            tx.bind((LEFT, 0))
            for count in (4, 8, 16):
                run_case(sender, tx, rx, count)
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cc-json")
    parser.add_argument("--inside", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--sender", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if sys.platform != "linux":
        raise NeedsContext("stage=platform Linux_required")
    if args.inside:
        if not args.sender:
            parser.error("inside sender missing")
        return inside(args.sender)
    if not args.cc_json:
        parser.error("--cc-json is required")
    cc = json.loads(args.cc_json)
    if not isinstance(cc, list) or not cc or not all(isinstance(value, str) and value for value in cc):
        parser.error("cc-json must be a nonempty argv array")
    unshare = shutil.which("unshare")
    if not unshare:
        raise NeedsContext("stage=tool_missing tool=unshare")
    root = Path(__file__).resolve().parents[2]
    with tempfile.TemporaryDirectory(prefix="nc31-packet-gso-netns-") as directory:
        sender = Path(directory) / "sender"
        source = Path(directory) / "sender.c"
        source.write_text(SENDER_SOURCE)
        compile_command = [*cc, "-std=c11", "-O1", "-Wall", "-Wextra", "-Werror", "-pthread",
                           "-I" + str(root / "include"), "-I" + str(root / "src/linux"),
                           str(source),
                           str(root / "src/linux/tun_writer.c"), "-o", str(sender)]
        compiled = subprocess.run(compile_command, timeout=60)
        if compiled.returncode:
            return compiled.returncode
        env = dict(os.environ)
        for kind in ("net", "user"):
            env["NC_T072_PARENT_" + kind.upper()] = str(os.stat("/proc/self/ns/" + kind).st_ino)
        result = subprocess.run([unshare, "--user", "--map-root-user", "--net", "--",
                                 sys.executable, str(Path(__file__).resolve()), "--inside",
                                 "--sender", str(sender)], env=env, capture_output=True,
                                text=True, timeout=30)
        if result.stdout:
            print(result.stdout, end="")
        if result.stderr:
            print(result.stderr, end="", file=sys.stderr)
        if result.returncode and "unshare:" in result.stderr:
            raise NeedsContext("stage=usernetns unshare_denied")
        return result.returncode


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except NeedsContext as failure:
        print("NEEDS_CONTEXT packet_gso_netns " + str(failure), file=sys.stderr)
        raise SystemExit(2)
    except (AssertionError, OSError, subprocess.TimeoutExpired) as failure:
        print("FAIL packet_gso_netns " + str(failure), file=sys.stderr)
        raise SystemExit(1)
