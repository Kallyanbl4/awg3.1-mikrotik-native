"""Bounded one-layer classic Docker archives with a strict release file list."""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import tarfile

from tools.image import unique_pairs
from tools.image import PLATFORMS, audit_files, audit_license, check_digest, verify_platform
from tools.release_elf import audit_release_elf

MAX_ARCHIVE = 32 * 1024 * 1024
MAX_LAYER = 16 * 1024 * 1024


def _json(data):
    if len(data) > 65536:
        raise ValueError("archive JSON size bound")
    return json.loads(data, object_pairs_hook=unique_pairs)


def _regular_tar(data, limit):
    if len(data) > limit:
        raise ValueError("tar expansion bound")
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tar:
            files = {}
            total = 0
            for row in tar:
                if (len(files) >= 16 or not row.isfile() or row.name in files or row.pax_headers
                        or not row.name or row.name.startswith("/") or ".." in Path(row.name).parts
                        or row.name.startswith("./") or "\0" in row.name or row.size < 0
                        or row.size > limit or row.mode & 0o7000 or row.mode > 0o777
                        or row.uid != 0 or row.gid != 0 or row.mtime != 0
                        or row.uname or row.gname or row.linkname):
                    raise ValueError("nonregular, duplicate, unsafe or oversized tar member")
                total += row.size
                if total > limit:
                    raise ValueError("tar payload size bound")
                stream = tar.extractfile(row)
                blob = stream.read(row.size + 1)
                if len(blob) != row.size:
                    raise ValueError("truncated tar member")
                files[row.name] = (blob, row.mode)
            # tarfile намеренно игнорирует padding и хвост за EOF. Пересборка
            # точных канонических байтов исключает скрытые данные в этих местах
            # как во внешнем архиве, так и в переносимом layer.tar.
            canonical = io.BytesIO()
            with tarfile.open(fileobj=canonical, mode="w", format=tarfile.USTAR_FORMAT) as clean:
                for name, (blob, mode) in files.items():
                    header = tarfile.TarInfo(name)
                    header.mode = mode
                    header.size = len(blob)
                    clean.addfile(header, io.BytesIO(blob))
            if canonical.getvalue() != data:
                raise ValueError("noncanonical tar padding or metadata")
            return files
    except (tarfile.TarError, EOFError, OSError) as error:
        raise ValueError("invalid tar archive") from error


def _uncompressed(data, limit):
    if not data.startswith(b"\x1f\x8b"):
        if len(data) > limit:
            raise ValueError("archive size bound")
        return data
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
            expanded = stream.read(limit + 1)
        if len(expanded) > limit:
            raise ValueError("gzip expansion bound")
        if gzip.compress(expanded, mtime=0) != data:
            raise ValueError("noncanonical gzip metadata or stream")
        return expanded
    except (OSError, EOFError) as error:
        raise ValueError("invalid gzip archive") from error


def _source(path):
    path = Path(path)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as error:
        raise ValueError("archive must be a regular nonsymlink file") from error
    with os.fdopen(fd, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_ARCHIVE:
            raise ValueError("archive must be a bounded regular nonsymlink file")
        data = stream.read(MAX_ARCHIVE + 1)
        if len(data) > MAX_ARCHIVE:
            raise ValueError("archive size bound")
    return _source_bytes(data)


def _source_bytes(data):
    if type(data) is not bytes or len(data) > MAX_ARCHIVE:
        raise ValueError("archive must be bounded bytes")
    files = _regular_tar(_uncompressed(data, MAX_ARCHIVE), MAX_ARCHIVE)
    if "manifest.json" not in files:
        raise ValueError("archive manifest missing")
    manifests = _json(files["manifest.json"][0])
    if not isinstance(manifests, list) or len(manifests) != 1 or not isinstance(manifests[0], dict):
        raise ValueError("expected exactly one image")
    manifest = manifests[0]
    if set(manifest) != {"Config", "RepoTags", "Layers"}:
        raise ValueError("unexpected manifest fields")
    if (not isinstance(manifest["Config"], str) or not re.fullmatch(r"[0-9a-f]{64}\.json", manifest["Config"])
            or manifest["Config"] not in files):
        raise ValueError("hashed JSON config required")
    config_blob = files[manifest["Config"]][0]
    check_digest(config_blob, manifest["Config"][:-5])
    config = _json(config_blob)
    if (not isinstance(config, dict)
            or set(config) - {"os", "architecture", "variant", "config", "rootfs", "created"}
            or not {"os", "architecture", "config", "rootfs"} <= set(config)):
        raise ValueError("unexpected image config metadata")
    if "created" in config and (not isinstance(config["created"], str) or
                                re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z",
                                             config["created"]) is None):
        raise ValueError("noncanonical release creation time")
    target = next((t for t, p in PLATFORMS.items()
                   if (config.get("architecture"), config.get("variant")) == p), None)
    verify_platform(config, target)
    launch = config.get("config")
    if (not isinstance(launch, dict) or set(launch) - {"Entrypoint", "Cmd", "WorkingDir"}
            or launch.get("Entrypoint") != ["/awg-native-c"] or launch.get("Cmd", []) != []
            or launch.get("WorkingDir", "/") != "/"):
        raise ValueError("unexpected executable, arguments, environment or working directory")
    rootfs = config.get("rootfs")
    if (not isinstance(rootfs, dict) or set(rootfs) != {"type", "diff_ids"}
            or rootfs["type"] != "layers" or not isinstance(rootfs["diff_ids"], list)
            or len(rootfs["diff_ids"]) != 1 or not isinstance(rootfs["diff_ids"][0], str)
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", rootfs["diff_ids"][0])):
        raise ValueError("one verified rootfs layer required")
    if (not isinstance(manifest["Layers"], list) or len(manifest["Layers"]) != 1
            or not isinstance(manifest["Layers"][0], str) or manifest["Layers"][0] not in files):
        raise ValueError("one existing manifest layer required")
    tags = manifest["RepoTags"]
    if (not isinstance(tags, list) or len(tags) != 1 or not isinstance(tags[0], str)
            or tags[0] != "awg-native-c:" + target):
        raise ValueError("one own local release tag required")
    layer_name = manifest["Layers"][0]
    identity = rootfs["diff_ids"][0][7:]
    if layer_name not in ("layer.tar", identity + "/layer.tar"):
        raise ValueError("invalid classic layer name")
    layer = _uncompressed(files[layer_name][0], MAX_LAYER)
    check_digest(layer, identity)
    members = _regular_tar(layer, MAX_LAYER)
    audit_files(list(members))
    for name, (blob, mode) in members.items():
        if not blob or mode not in ((0o700, 0o755) if name == "awg-native-c" else (0o600, 0o644)):
            raise ValueError("empty release file or unsafe permissions")
        if name != "awg-native-c" and len(blob) > 131072:
            raise ValueError("license size bound")
        if name != "awg-native-c":
            audit_license(name, blob)
    audit_release_elf(members["awg-native-c"][0], target)
    allowed = {manifest["Config"], "manifest.json", layer_name}
    if layer_name != "layer.tar":
        allowed |= {identity + "/VERSION", identity + "/json", "repositories"}
        if files.get(identity + "/VERSION", (None,))[0] != b"1.0":
            raise ValueError("classic VERSION missing")
        metadata = _json(files.get(identity + "/json", (b"{}",))[0])
        if (not isinstance(metadata, dict) or set(metadata) - {"id", "created"}
                or metadata.get("id") != identity or metadata.get("created") != config.get("created")):
            raise ValueError("classic layer metadata mismatch")
        repo, version = tags[0].rsplit(":", 1)
        if _json(files.get("repositories", (b"{}",))[0]) != {repo: {version: identity}}:
            raise ValueError("classic repositories mismatch")
    if set(files) != allowed:
        raise ValueError("unlisted or missing outer archive member")
    return config, config_blob, tags, layer, identity, layer_name


def _add(tar, name, data):
    row = tarfile.TarInfo(name)
    row.mode = 0o644
    row.size = len(data)
    tar.addfile(row, io.BytesIO(data))


def _classic_bytes(parsed):
    config, config_blob, tags, layer, identity, _ = parsed
    output = io.BytesIO()
    config_name = hashlib.sha256(config_blob).hexdigest() + ".json"
    layer_name = identity + "/layer.tar"
    repo, version = tags[0].rsplit(":", 1)
    encode = lambda value: json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    with tarfile.open(fileobj=output, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        _add(tar, layer_name, layer)
        _add(tar, identity + "/VERSION", b"1.0")
        _add(tar, identity + "/json", encode({"id": identity, "created": config.get("created")}))
        _add(tar, config_name, config_blob)
        _add(tar, "manifest.json", encode([{"Config": config_name, "RepoTags": tags, "Layers": [layer_name]}]))
        _add(tar, "repositories", encode({repo: {version: identity}}))
    return output.getvalue()


def convert_bytes(source):
    """Convert bounded canonical Docker-save bytes to audited classic bytes."""
    output = _classic_bytes(_source_bytes(source))
    inspect_bytes(output)
    return output


def convert(source, destination):
    source, destination = Path(source), Path(destination)
    if source.resolve() == destination.resolve() or destination.exists() or destination.is_symlink():
        raise ValueError("destination must be a distinct new file")
    output = _classic_bytes(_source(source))
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(output)
        stream.flush()
        os.fsync(stream.fileno())
    # При post-write ошибке сохраняем эксклюзивно созданный файл для точного
    # разбора: path-based cleanup мог бы удалить подменённый чужой объект.
    return inspect(destination)


def inspect(source):
    return _inspect_parsed(_source(source))


def inspect_bytes(source):
    """Audit a bounded classic tar or canonical gzip without filesystem writes."""
    return _inspect_parsed(_source_bytes(source))


def _inspect_parsed(parsed):
    config, _, tags, _, _, layer_name = parsed
    if layer_name == "layer.tar":
        raise ValueError("not a converted classic Docker archive")
    return {"os": config["os"], "architecture": config["architecture"],
            "variant": config.get("variant"), "tags": tags, "layers": 1,
            "entrypoint": config["config"]["Entrypoint"], "format": "classic-docker"}


def main():
    parser = argparse.ArgumentParser(description="Bounded native-C release archive audit/conversion")
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("inspect")
    check.add_argument("source", type=Path)
    change = sub.add_parser("convert")
    change.add_argument("source", type=Path)
    change.add_argument("destination", type=Path)
    args = parser.parse_args()
    try:
        result = inspect(args.source) if args.command == "inspect" else convert(args.source, args.destination)
        print(json.dumps(result, sort_keys=True))
    except (ValueError, OSError, KeyError) as error:
        parser.exit(1, "archive error: " + str(error) + "\n")


if __name__ == "__main__":
    main()
