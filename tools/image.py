"""Canonical local release image packaging with pinned license and ELF audits."""
import hashlib
import io
import json
from pathlib import Path
import re
import tarfile

from tools.release_elf import audit_release_elf


def unique_pairs(pairs):
    """Reject duplicate JSON keys before interpreting archive metadata."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


LICENSE_DIGESTS = {
    "licenses/OpenSSL.Apache-2.0.txt": "7d5450cb2d142651b8afa315b5f238efc805dad827d91ba367d8516bc9d49e7a",
    "licenses/libsodium.ISC.txt": "508a76d186356c0dd807a670ef510964f8724557024796a2c426c6c0e19ab683",
    "licenses/wireguard-lwip.BSD-3-Clause.txt": "16d3e2f83875b478d228b17cf674662bd03f100fb7bacb2a9700cb579858c339",
    "licenses/amneziawg-go.MIT.txt": "9ec168d1f4af53f293be8bd2e882588f0e35af0334292d4ca4e5ede84408420e",
    "licenses/musl.COPYRIGHT.txt": "f9bc4423732350eb0b3f7ed7e91d530298476f8fec0c6c427a1c04ade22655af",
    "licenses/Zig.MIT.txt": "5c537d6853e005298a285d508cff9ac7192cea23576c840d485b2b586a7ff177",
}


LICENSES = set(LICENSE_DIGESTS)


FILES = {"awg-native-c", *LICENSES}


PLATFORMS = {"armv7": ("arm", "v7"), "arm64": ("arm64", None), "amd64": ("amd64", None)}


LICENSE_ROOT = Path(__file__).resolve().parents[1] / "licenses"


def audit_files(entries):
    if (not isinstance(entries, list) or not all(isinstance(p, str) for p in entries)
            or len(entries) != len(set(entries)) or set(entries) != FILES):
        raise ValueError("release filesystem must contain only executable and all pinned licenses")


def audit_license(name, blob):
    if name not in LICENSE_DIGESTS or type(blob) is not bytes:
        raise ValueError("unknown or malformed release license")
    check_digest(blob, LICENSE_DIGESTS[name])


def verify_platform(config, target):
    if target not in PLATFORMS or not isinstance(config, dict):
        raise ValueError("unknown release platform")
    architecture, variant = PLATFORMS[target]
    if (config.get("os") != "linux" or config.get("architecture") != architecture
            or config.get("variant") != variant):
        raise ValueError("release platform mismatch")


def check_digest(data, expected):
    if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise ValueError("invalid SHA256 identity")
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("artifact SHA256 mismatch")


def _tar(entries):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, blob, mode in entries:
            row = tarfile.TarInfo(name)
            row.mode = mode
            row.size = len(blob)
            archive.addfile(row, io.BytesIO(blob))
    return output.getvalue()


def pack_image(binary: bytes, target: str, created: str) -> bytes:
    """Создать канонический однослойный Docker save tar из проверенных байтов."""
    if target not in PLATFORMS or not isinstance(created, str) or not re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", created):
        raise ValueError("explicit target and fixed UTC release timestamp required")
    audit_release_elf(binary, target)
    entries = [("awg-native-c", binary, 0o755)]
    for name in sorted(LICENSES):
        blob = (LICENSE_ROOT / Path(name).name).read_bytes()
        audit_license(name, blob)
        entries.append((name, blob, 0o644))
    audit_files([name for name, _, _ in entries])
    layer = _tar(entries)
    if len(layer) > 16 * 1024 * 1024:
        raise ValueError("release layer size bound")
    architecture, variant = PLATFORMS[target]
    config = {"created": created, "os": "linux", "architecture": architecture,
              "config": {"Entrypoint": ["/awg-native-c"], "Cmd": []},
              "rootfs": {"type": "layers",
                         "diff_ids": ["sha256:" + hashlib.sha256(layer).hexdigest()]}}
    if variant is not None:
        config["variant"] = variant
    encode = lambda value: json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    config_blob = encode(config)
    config_name = hashlib.sha256(config_blob).hexdigest() + ".json"
    manifest = [{"Config": config_name, "RepoTags": ["awg-native-c:" + target],
                 "Layers": ["layer.tar"]}]
    packed = _tar([(config_name, config_blob, 0o644), ("layer.tar", layer, 0o644),
                   ("manifest.json", encode(manifest), 0o644)])
    if len(packed) > 32 * 1024 * 1024:
        raise ValueError("release archive size bound")
    return packed
