"""Validate committed public oracle vectors and render local C-test fixtures.

The independent reference commit remains pinned in deps/lock.json. This public
helper has no reference-export CLI; it only consumes the committed fixtures.
"""
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import stat

from tools.deps import ROOT, load_lock, private_dir, write_private


PIN = "b5928efb6ca19f0153958460c3d141f04abc5c2e"


NAME = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*\Z")


HEX = re.compile(r"(?:[0-9a-f]{2})*\Z")


@contextmanager
def fixture_lock(root: Path):
    """Serialize both fixture producers with every frozen unit/SAN build, without waiting on a rival."""
    parent = root / "build/tests"
    if (root / "build").is_symlink() or parent.is_symlink():
        raise ValueError("fixture lock directory is a symlink")
    private_dir(parent)
    path = parent / "fixtures.lock"
    flags = os.O_RDWR | os.O_CREAT | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("fixture lock is not a private regular file")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ValueError("fixture producer or frozen unit/SAN build is already running") from error
        yield path
    finally:
        os.close(fd)


SOURCES = {
    "RFC7693 Appendix B; blake2s.New256", "RFC7748 section 6.1; device.NoisePrivateKey",
    "RFC8439 section 2.3.2; chacha20.NewUnauthenticatedCipher",
    "RFC8439 section 2.8.2; chacha20poly1305.New",
    "libsodium 77e1ce5d6dee871c49ef211222ba18ef0c486bda test/default/aead_xchacha20poly1305; chacha20poly1305.NewX",
    "blake2s.New128", "device.HMAC1", "device.KDF1", "device.KDF2", "device.KDF3",
    "device.NoisePrivateKey.sharedSecret", "chacha20poly1305.New", "chacha20poly1305.NewX",
    "device.HeaderProtectionCipher", "device.DeterminePacketTypeAndPadding",
    "device.HeaderProtectionCipher; DeterminePacketTypeAndPadding; CookieGenerator.AddMacs",
    "device.calculatePaddingSize", "device.randomTrailer; Peer.randomTrailer",
    "device.Peer.randomPaddingAddition", "device.newObfChain", "device.UintRange.PickOne",
    "device.timer helpers", "device.fastrandn", "replay.Filter.ValidateCounter",
    "device.Noise; CookieChecker; CookieGenerator; tai64n.Now",
    "device.RoutineEncryption padding choice; extracted pinned call sites",
    "device.RoutineEncryption; RoutineSequentialReceiver window; extracted pinned call sites",
    'device.Peer.SetEndpointFromPacket; ReceivedWithKeypair; StdNetBind.ParseEndpoint; extracted RX/TX lifecycle segments',
    "device.timers; send/receive key freshness; extracted pinned call sites",
}


FORBIDDEN_KEYS = {"endpoint", "host", "hostname", "path", "config", "address", "private_key", "psk"}


def _data(value, key="", depth=0):
    if depth > 16:
        raise ValueError("fixture nesting limit")
    if isinstance(value, dict):
        for k, v in value.items():
            if (not isinstance(k, str) or not re.fullmatch(r"[a-z][a-z0-9_]*", k)
                    or k in FORBIDDEN_KEYS):
                raise ValueError("invalid or infrastructure field")
            _data(v, k, depth + 1)
    elif isinstance(value, list):
        for v in value:
            _data(v, key, depth + 1)
    elif type(value) is bool:
        pass
    elif type(value) is int:
        if not -(1 << 63) <= value < (1 << 64):
            raise ValueError("integer outside exact 64-bit domain")
    elif isinstance(value, str):
        if key == "cps":
            if not re.fullmatch(r"(?:<(?:b 0x[0-9a-f]+|t|r [0-9]+|rc [0-9]+|rd [0-9]+)>)+", value):
                raise ValueError("invalid public CPS expression")
        elif not HEX.fullmatch(value):
            raise ValueError("bytes must be lowercase even-length hex; no paths or hosts")
    else:
        raise ValueError("invalid JSON fixture value")


def validate_record(record: dict) -> None:
    if not isinstance(record, dict) or set(record) != {"name", "input", "expected", "source_commit", "source_function"}:
        raise ValueError("invalid record schema")
    if record["source_commit"] != PIN:
        raise ValueError("oracle pin mismatch")
    load_lock(ROOT / "deps/lock.json")
    if not isinstance(record["name"], str) or not NAME.fullmatch(record["name"]):
        raise ValueError("invalid fixture name")
    if not isinstance(record["source_function"], str) or record["source_function"] not in SOURCES:
        raise ValueError("unknown independent source function")
    for key in ("input", "expected"):
        if not isinstance(record[key], dict):
            raise ValueError("input and expected must be objects")
        _data(record[key])


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _json(path):
    return json.loads(path.read_text(), object_pairs_hook=_unique,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite JSON")))


def _validate_records(records):
    if not isinstance(records, list) or not records:
        raise ValueError("fixtures must be a nonempty array")
    names = set()
    for record in records:
        validate_record(record)
        if record["name"] in names:
            raise ValueError("duplicate fixture name")
        names.add(record["name"])


def load_vectors(path: Path) -> list[dict]:
    records = _json(path)
    _validate_records(records)
    return records


def compare_vectors(committed: list[dict], actual: list[dict]) -> None:
    _validate_records(committed)
    _validate_records(actual)
    old, new = ({r["name"]: r for r in records} for records in (committed, actual))
    if old.keys() != new.keys():
        raise ValueError("fixture name set mismatch")
    for name in sorted(old):
        # JSON serialization distinguishes bool from int, including inside lists.
        if json.dumps(old[name], sort_keys=True) != json.dumps(new[name], sort_keys=True):
            raise ValueError("fixture mismatch: " + name)


def render_c_header(records: list[dict]) -> bytes:
    """Render public C vectors without consulting or writing generated files."""
    _validate_records(records)
    lines = ["/* Test-only public vectors; generated by tools/oracle.py. */",
             "#ifndef NC_TEST_FIXTURES_H", "#define NC_TEST_FIXTURES_H", '#include "nc/base.h"']
    symbols = set()

    def reserve(symbol):
        if symbol in symbols:
            raise ValueError("C fixture symbol collision: " + symbol)
        symbols.add(symbol)

    def emit(value, symbol, key=""):
        if isinstance(value, dict):
            for k, v in sorted(value.items()):
                emit(v, symbol + "_" + k, k)
        elif isinstance(value, list):
            # Flat public traces also expose typed arrays; keep legacy scalar symbols.
            kind = "bool" if value and all(type(v) is bool for v in value) else (
                "uint64_t" if value and all(type(v) is int and v >= 0 for v in value) else None)
            if kind:
                reserve(symbol)
                reserve(symbol + "_count")
                data = ",".join(("true" if v else "false") if kind == "bool"
                                else f"UINT64_C({v})" for v in value)
                lines.append(f"static const {kind} {symbol}[] = {{{data}}};")
                lines.append(f"#define {symbol}_count {len(value)}")
            for i, v in enumerate(value):
                emit(v, symbol + "_" + str(i), key)
        elif type(value) is bool:
            reserve(symbol)
            lines.append(f"#define {symbol} {'true' if value else 'false'}")
        elif type(value) is int:
            reserve(symbol)
            literal = f"(-INT64_C({-value - 1}) - INT64_C(1))" if value < 0 else f"UINT64_C({value})"
            lines.append(f"#define {symbol} {literal}")
        else:
            reserve(symbol)
            reserve(symbol + "_bytes")
            blob = value.encode() if key == "cps" else bytes.fromhex(value)
            data = ",".join(f"0x{b:02x}" for b in blob) or "0"
            lines.append(f"static const uint8_t {symbol}_bytes[] = {{{data}}};")
            lines.append(f"#define {symbol} ((nc_span){{{symbol}_bytes, {len(blob)}}})")

    for record in records:
        base = "nc_fixture_" + record["name"].replace("-", "_")
        for key in ("input", "expected"):
            emit(record[key], base + "_" + key)
    lines.append("#endif")
    return ("\n".join(lines) + "\n").encode()


def emit_c_header(records: list[dict], output: Path) -> None:
    header = render_c_header(records)
    if output.resolve() != (ROOT / "build/tests/fixtures.h").resolve():
        raise ValueError("generated fixture header must stay in build/tests/fixtures.h")
    write_private(private_dir(output.parent) / output.name, header)
