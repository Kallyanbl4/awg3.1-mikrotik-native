"""Офлайновый структурный аудит ELF для будущего release-образа.

Проверка не исполняет бинарник и не заменяет readelf, link-map и ARM smoke.
Она лишь отклоняет неверную архитектуру, interpreter и внешние DT-зависимости
до упаковки. Байты должен предоставить отдельный проверенный build worker.
"""

import hashlib
import struct


MAX_ELF_BYTES = 32 * 1024 * 1024
TARGETS = {"armv7": (1, 40), "arm64": (2, 183), "amd64": (2, 62)}
PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PT_GNU_STACK = 0x6474E551
SHT_ARM_ATTRIBUTES = 0x70000003
PF_X = 1
FORBIDDEN_DYNAMIC = {1, 15, 29, 0x6FFFFEFB, 0x6FFFFEFC,
                     0x7FFFFFFD, 0x7FFFFFFF}


def _header(raw, elf_class):
    if elf_class == 1:
        fmt, size, phsize = "<HHIIIIIHHHHHH", 52, 32
    else:
        fmt, size, phsize = "<HHIQQQIHHHHHH", 64, 56
    if len(raw) < size:
        raise ValueError("truncated ELF header")
    fields = struct.unpack_from(fmt, raw, 16)
    e_type, machine, version, _, phoff, shoff, flags, ehsize, entsize, count, \
        shentsize, shcount, _ = fields
    if (e_type not in (2, 3) or version != 1 or ehsize != size
            or entsize != phsize or not 0 < count <= 128
            or phoff < size or phoff + count * phsize > len(raw)):
        raise ValueError("invalid ELF header/program table")
    if shcount and (shentsize != (40 if elf_class == 1 else 64)
                    or shoff < size or shcount > 256
                    or shoff + shcount * shentsize > len(raw)):
        raise ValueError("invalid ELF section table")
    return machine, flags, phoff, phsize, count, shoff, shentsize, shcount


def _uleb(raw, offset, end):
    value = 0
    for shift in range(0, 35, 7):
        if offset >= end:
            break
        byte = raw[offset]
        offset += 1
        value |= (byte & 127) << shift
        if not byte & 128:
            return value, offset
    raise ValueError("malformed ARM attribute integer")


def _arm_attributes(raw, shoff, shsize, shcount):
    sections = []
    for index in range(shcount):
        base = shoff + index * shsize
        _, kind, _, _, offset, size = struct.unpack_from("<IIIIII", raw, base)
        if kind == SHT_ARM_ATTRIBUTES:
            if not size or offset > len(raw) or size > len(raw) - offset:
                raise ValueError("truncated ARM attributes section")
            sections.append(raw[offset:offset + size])
    if len(sections) != 1:
        raise ValueError("one ARM attributes section required")
    data = sections[0]
    if len(data) < 16 or data[0] != 65:
        raise ValueError("invalid ARM attributes format")
    cursor = 1
    values = {}
    while cursor < len(data):
        if cursor + 4 > len(data):
            raise ValueError("truncated ARM vendor length")
        length = struct.unpack_from("<I", data, cursor)[0]
        end = cursor + length
        if length < 11 or end > len(data):
            raise ValueError("invalid ARM vendor length")
        name_end = data.find(b"\0", cursor + 4, end)
        if name_end < 0 or data[cursor + 4:name_end] != b"aeabi" or values:
            raise ValueError("unexpected ARM attributes vendor")
        sub = name_end + 1
        while sub < end:
            if sub + 5 > end or data[sub] != 1:
                raise ValueError("unexpected ARM attribute scope")
            sub_length = struct.unpack_from("<I", data, sub + 1)[0]
            sub_end = sub + sub_length
            if sub_length < 5 or sub_end > end:
                raise ValueError("invalid ARM attribute scope length")
            pos = sub + 5
            while pos < sub_end:
                tag, pos = _uleb(data, pos, sub_end)
                if tag in values:
                    raise ValueError("duplicate ARM attribute")
                if tag in (4, 5, 67):
                    term = data.find(b"\0", pos, sub_end)
                    if term < 0:
                        raise ValueError("unterminated ARM attribute string")
                    values[tag] = data[pos:term]
                    pos = term + 1
                elif tag == 32:
                    number, pos = _uleb(data, pos, sub_end)
                    term = data.find(b"\0", pos, sub_end)
                    if term < 0:
                        raise ValueError("unterminated ARM compatibility string")
                    values[tag] = (number, data[pos:term])
                    pos = term + 1
                elif tag in set(range(6, 32)) | {34, 36, 38, 42, 44, 46, 48, 50, 52, 64}:
                    values[tag], pos = _uleb(data, pos, sub_end)
                else:
                    raise ValueError("unsupported ARM attribute tag")
            sub = sub_end
        cursor = end
    if (values.get(6) != 10 or values.get(28) != 1
            or values.get(7, 65) != 65 or values.get(10, 0) < 2):
        raise ValueError("ARMv7 application VFP hard-float attributes required")
    return {"cpu_arch": values[6], "vfp_args": values[28], "fp_arch": values.get(10)}


def _programs(raw, elf_class, phoff, phsize, count):
    for index in range(count):
        offset = phoff + index * phsize
        if elf_class == 1:
            kind, file_offset, _, _, file_size, memory_size, flags, _ = \
                struct.unpack_from("<IIIIIIII", raw, offset)
        else:
            kind, flags, file_offset, _, _, file_size, memory_size, _ = \
                struct.unpack_from("<IIQQQQQQ", raw, offset)
        if file_offset > len(raw) or file_size > len(raw) - file_offset:
            raise ValueError("ELF segment outside verified bytes")
        if kind == PT_LOAD and file_size > memory_size:
            raise ValueError("ELF load segment exceeds memory size")
        yield kind, flags, file_offset, file_size


def _dynamic_entries(raw, elf_class, offset, size):
    fmt, width = ("<iI", 8) if elf_class == 1 else ("<qQ", 16)
    if size < width or size % width:
        raise ValueError("malformed ELF dynamic table")
    tags = [struct.unpack_from(fmt, raw, offset + pos)[0]
            for pos in range(0, size, width)]
    if tags[-1] != 0 or 0 in tags[:-1]:
        raise ValueError("unterminated or ambiguous ELF dynamic table")
    if any(tag in FORBIDDEN_DYNAMIC for tag in tags):
        raise ValueError("ELF external dynamic dependency/path")
    return len(tags)


def audit_release_elf(raw, target):
    """Вернуть hash и структуру целевого ELF либо закрытый отказ."""
    if target not in TARGETS or type(raw) is not bytes or not 0 < len(raw) <= MAX_ELF_BYTES:
        raise ValueError("unsupported target or bounded ELF bytes")
    if (len(raw) < 16 or raw[:4] != b"\x7fELF" or raw[5:7] != b"\x01\x01"
            or raw[7] not in (0, 3)):
        raise ValueError("not a little-endian Linux ELF")
    elf_class, expected_machine = TARGETS[target]
    if raw[4] != elf_class:
        raise ValueError("ELF class does not match target")
    machine, flags, phoff, phsize, count, shoff, shsize, shcount = _header(raw, elf_class)
    if machine != expected_machine:
        raise ValueError("ELF machine does not match target")
    if target == "armv7":
        if flags != 0x05000400:
            raise ValueError("ARMv7 EABI5 hard-float flags required")
        arm_abi = _arm_attributes(raw, shoff, shsize, shcount)
    elif flags != 0:
        raise ValueError("unexpected ELF target flags")
    load = 0
    stack_header = False
    dynamic_count = 0
    for kind, pflags, offset, size in _programs(raw, elf_class, phoff, phsize, count):
        if kind == PT_INTERP:
            raise ValueError("release ELF has an interpreter")
        if kind == PT_GNU_STACK:
            if pflags & PF_X:
                raise ValueError("release ELF has an executable stack")
            stack_header = True
        if kind == PT_LOAD:
            load += 1
        if kind == PT_DYNAMIC:
            if dynamic_count:
                raise ValueError("multiple ELF dynamic tables")
            dynamic_count = _dynamic_entries(raw, elf_class, offset, size)
    if not load or not stack_header:
        raise ValueError("release ELF lacks a load segment or non-executable stack marker")
    return {"target": target, "sha256": hashlib.sha256(raw).hexdigest(),
            "size": len(raw), "class": elf_class, "machine": machine,
            "program_headers": count, "dynamic_entries": dynamic_count,
            "no_interpreter_or_needed": True,
            "arm_attributes": arm_abi if target == "armv7" else None}
