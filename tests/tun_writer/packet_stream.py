"""Check the exact datagrams from test_packet_stream, before kernel segmentation."""
import struct
import subprocess
import sys

from run_packet_gso_netns import DEST_MAC, SOURCE_MAC, checksum, fixture


ETHERNET = DEST_MAC + SOURCE_MAC + b"\x08\x00"


def segment(template, group, index):
    # Stable options, distinct tuples and payloads. The sequence wraps
    # inside the group and PSH is on the second, not the last segment.
    ip = bytearray(template)
    struct.pack_into("!HI", ip, 22, 443 + group, (0xfffffa00 + index * 1000) & 0xffffffff)
    ip[33] = 0x18 if index == 1 else 0x10
    ip[52:54] = bytes([group, index])
    ip[36:38] = b"\0\0"
    pseudo = ip[12:20] + struct.pack("!HH", 6, len(ip) - 20)
    struct.pack_into("!H", ip, 36, checksum(pseudo + ip[20:]))
    return bytes(ip)


def udp_packet(tag, length=256):
    ip = bytearray(length)
    ip[0] = 0x45
    struct.pack_into("!HH", ip, 2, length, tag)
    ip[8], ip[9] = 64, 17
    ip[12:20] = bytes((203, 0, 113, 8, 192, 0, 2, 2))
    struct.pack_into("!H", ip, 10, checksum(ip[:20]))
    struct.pack_into("!HHH", ip, 20, 40000 + (tag & 0xff), 5201, length - 20)
    ip[28:30] = bytes((tag >> 8, tag & 0xff))
    return bytes(ip)


def tcp_ack(tag):
    ip = bytearray(40)
    ip[0] = 0x45
    struct.pack_into("!HH", ip, 2, 40, tag)
    ip[8], ip[9] = 64, 6
    ip[12:20] = bytes((203, 0, 113, 8, 192, 0, 2, 2))
    struct.pack_into("!H", ip, 10, checksum(ip[:20]))
    struct.pack_into("!HHII", ip, 20, 50000 + (tag & 3), 443, 1000 + tag, 9)
    ip[32], ip[33] = 0x50, 0x10
    struct.pack_into("!H", ip, 34, 127)
    pseudo = ip[12:20] + struct.pack("!HH", 6, 20)
    struct.pack_into("!H", ip, 36, checksum(pseudo + ip[20:]))
    return bytes(ip)


def plain_frame(packet):
    ip = bytearray(packet)
    ip[8] = 63
    ip[10:12] = b"\0\0"
    struct.pack_into("!H", ip, 10, checksum(ip[:20]))
    return ETHERNET + bytes(ip)


def frame(packets):
    if len(packets) == 1:
        return plain_frame(packets[0])
    header = bytearray(packets[0][:52])
    data = b"".join(p[52:] for p in packets)
    header[8] = 63
    struct.pack_into("!H", header, 2, len(header) + len(data))
    header[10:12] = b"\0\0"
    struct.pack_into("!H", header, 10, checksum(header[:20]))
    header[33] = 0x18
    pseudo = header[12:20] + struct.pack("!HH", 6, 32 + len(data))
    struct.pack_into("!H", header, 36, checksum(pseudo) ^ 0xffff)
    vnet = struct.pack("<BBHHHH", 1, 1, 66, 1000, 34, 16)
    return vnet + ETHERNET + header + data


def encode(packets):
    return b"".join(struct.pack("!H", len(p)) + p for p in packets)


def verify_single(argv):
    inputs, outputs = [], []
    group = 0
    for run in range(4):
        for count in (8, 1, 4, 1, 1, 1) * 3 + (8,):
            templates, _ = fixture(count)
            packets = [segment(p, group, i) for i, p in enumerate(templates)]
            group += 1
            inputs.extend(packets)
            if run < 2:
                outputs.append(frame(packets))
            else:
                outputs.extend(frame([p]) for p in packets)
    received = subprocess.run(argv, input=encode(inputs), stdout=subprocess.PIPE, check=True, timeout=10).stdout
    expected = encode(outputs)
    if received != expected:
        offset = next((i for i, (a, b) in enumerate(zip(received, expected)) if a != b),
                      min(len(received), len(expected)))
        raise AssertionError(f"packet stream differs at byte {offset}: got {len(received)}, expected {len(expected)}")
    print(f"PASS packet_stream inputs={len(inputs)} datagrams={len(outputs)} nohook psh seq_wrap retry busy fifo")


def verify_multiflow(argv):
    inputs, outputs = [], []
    group = 1
    tag = 1
    for run in range(4):
        templates, _ = fixture(2)
        flow_a = [segment(p, group, i) for i, p in enumerate(templates)]
        flow_b = [segment(p, group + 1, i) for i, p in enumerate(templates)]
        flow_c = [segment(p, group + 2, i) for i, p in enumerate(templates)]
        group += 3
        u_mid1 = [udp_packet(tag + i) for i in range(3)]
        u_mid2 = [udp_packet(tag + 3 + i) for i in range(4)]
        u_tail = [udp_packet(tag + 7 + i) for i in range(3)]
        u_pure = [udp_packet(tag + 10 + i) for i in range(16)]
        acks = [tcp_ack(tag + 26 + i) for i in range(16)]
        tag += 42
        chunk0 = [flow_a[0], *u_mid1, flow_a[1], *u_mid2, flow_b[0], flow_c[0], flow_b[1], flow_c[1], *u_tail]
        inputs.extend(chunk0)
        inputs.extend(u_pure)
        inputs.extend(acks)
        if run < 2:
            outputs.append(frame(flow_a))
            outputs.extend(plain_frame(p) for p in u_mid1)
            outputs.extend(plain_frame(p) for p in u_mid2)
            outputs.append(frame(flow_b))
            outputs.append(frame(flow_c))
            outputs.extend(plain_frame(p) for p in u_tail)
        else:
            outputs.extend(plain_frame(p) for p in chunk0)
        outputs.extend(plain_frame(p) for p in u_pure)
        outputs.extend(plain_frame(p) for p in acks)
    received = subprocess.run([*argv, "--multiflow"], input=encode(inputs), stdout=subprocess.PIPE, check=True, timeout=10).stdout
    expected = encode(outputs)
    if received != expected:
        offset = next((i for i, (a, b) in enumerate(zip(received, expected)) if a != b),
                      min(len(received), len(expected)))
        raise AssertionError(f"multiflow packet stream differs at byte {offset}: got {len(received)}, expected {len(expected)}")
    print(f"PASS packet_stream_multiflow inputs={len(inputs)} datagrams={len(outputs)} flows4 sendmmsg udp tcpack holes retry busy")


def verify(argv):
    verify_single(argv)
    verify_multiflow(argv)


if __name__ == "__main__":
    verify(sys.argv[1:])
