#!/usr/bin/env python3
"""Encode/decode awg1 config lines; secrets travel only through stdin/stdout."""

import ast
import base64
import binascii
from pathlib import Path
import re
import struct
import sys
import zlib


TEXT_MAX = 65536
LINE_MAX = 87384
PREFIX = b"awg1:"


class ConfigLineError(ValueError):
    """Only fixed symbolic reasons may escape the codec."""

    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)


def _dictionary():
    # This reads only public source code. There is deliberately no Python copy
    # of the versioned dictionary: changing the C bytes requires awg2.
    try:
        source = (Path(__file__).resolve().parents[1] /
                  "src/config_line.c").read_text(encoding="ascii")
        match = re.search(
            r"static const uint8_t nc_config_line_dictionary\[\]\s*=\s*"
            r"((?:\s*\"(?:[^\"\\]|\\.)*\")+)\s*;", source)
        if not match:
            raise ConfigLineError("dictionary")
        pieces = re.findall(r'"(?:[^"\\]|\\.)*"', match.group(1))
        result = "".join(ast.literal_eval(piece) for piece in pieces).encode("ascii")
        if not 0 < len(result) <= 32768:
            raise ConfigLineError("dictionary")
        return result
    except (OSError, SyntaxError, UnicodeError, ValueError):
        raise ConfigLineError("dictionary") from None


try:
    DICT = _dictionary()
except ConfigLineError:
    # Keep command-line failures inside main's symbolic diagnostic handler,
    # including a missing/corrupt public dictionary source in a copied tool.
    DICT = None


def _require_dictionary():
    if DICT is None:
        raise ConfigLineError("dictionary")
    return DICT


def encode(text):
    """Return a canonical line (without LF) from ASCII config bytes."""
    if not isinstance(text, bytes):
        raise ConfigLineError("argument")
    if len(text) > TEXT_MAX:
        raise ConfigLineError("output_limit")
    if not text.isascii():
        raise ConfigLineError("ascii")
    compressor = zlib.compressobj(9, zlib.DEFLATED, -15, 9,
                                  zlib.Z_DEFAULT_STRATEGY, zdict=_require_dictionary())
    payload = compressor.compress(text) + compressor.flush()
    payload += struct.pack(">I", binascii.crc32(text) & 0xffffffff)
    line = PREFIX + base64.urlsafe_b64encode(payload).rstrip(b"=")
    if len(line) > LINE_MAX:
        raise ConfigLineError("line_limit")
    return line.decode("ascii")


def decode(line):
    """Decode a line, accepting one final LF or CRLF for file/stdin use."""
    if isinstance(line, str):
        try:
            line = line.encode("ascii")
        except UnicodeError:
            raise ConfigLineError("base64_character") from None
    if not isinstance(line, bytes):
        raise ConfigLineError("argument")
    if line.endswith(b"\n"):
        line = line[:-1]
        if line.endswith(b"\r"):
            line = line[:-1]
    if not line:
        raise ConfigLineError("empty")
    if len(line) > LINE_MAX:
        raise ConfigLineError("line_limit")
    if not line.startswith(PREFIX):
        raise ConfigLineError("prefix")
    encoded = line[len(PREFIX):]
    if b"=" in encoded:
        raise ConfigLineError("base64_padding")
    if re.fullmatch(rb"[A-Za-z0-9_-]*", encoded) is None:
        raise ConfigLineError("base64_character")
    if len(encoded) % 4 == 1:
        raise ConfigLineError("base64_length")
    payload = base64.urlsafe_b64decode(encoded + b"=" * (-len(encoded) % 4))
    if base64.urlsafe_b64encode(payload).rstrip(b"=") != encoded:
        raise ConfigLineError("base64_tail")
    if len(payload) < 4:
        raise ConfigLineError("truncated")
    inflater = zlib.decompressobj(-15, zdict=_require_dictionary())
    try:
        text = inflater.decompress(payload[:-4], TEXT_MAX + 1)
    except zlib.error:
        raise ConfigLineError("deflate") from None
    if len(text) > TEXT_MAX:
        raise ConfigLineError("output_limit")
    if not inflater.eof:
        raise ConfigLineError("truncated")
    if inflater.unused_data or inflater.unconsumed_tail:
        raise ConfigLineError("trailing_data")
    if struct.pack(">I", binascii.crc32(text) & 0xffffffff) != payload[-4:]:
        raise ConfigLineError("crc")
    return text


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1 or args[0] not in ("encode", "decode"):
        print("error field=config_line line=0 code=4 reason=arguments", file=sys.stderr)
        return 2
    try:
        if args[0] == "encode":
            text = sys.stdin.buffer.read(TEXT_MAX + 1)
            sys.stdout.buffer.write(encode(text).encode("ascii") + b"\n")
        else:
            line = sys.stdin.buffer.read(LINE_MAX + 3)
            sys.stdout.buffer.write(decode(line))
    except ConfigLineError as error:
        print("error field=config_line line=0 code=4 reason=" + error.reason,
              file=sys.stderr)
        return 2
    except (OSError, zlib.error):
        print("error field=config_line line=0 code=4 reason=io", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
