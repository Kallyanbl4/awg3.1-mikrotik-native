"""Verify pinned releases and Git objects before exposing pristine source trees."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
PINS = {
    "openssl": ("af1775b60dfa141a4ad762585052cabeb9f37e9e", "325b5c806167c13b40b1ffeadfe0248197c00eccc4cf123ec1e28d2d2fd216d9"),
    "libsodium": ("77e1ce5d6dee871c49ef211222ba18ef0c486bda", "adbdd8f16149e81ac6078a03aca6fc03b592b89ef7b5ed83841c086191be3349"),
    "wireguard-lwip": ("c54f20dbe76ac8b3411ad21e0ed7deea6f0cfd4d", None),
    "amneziawg-go": ("b5928efb6ca19f0153958460c3d141f04abc5c2e", None),
    "amneziawg-mikrotik-c": ("9d4e310e9c06e970074de0318937c8b185558b45", None),
    "llvm-project": ("3b5b5c1ec4a3095ab096dd780e84d7ab81f3d7ff", None),
}
REPOSITORIES = {
    "openssl": "https://github.com/openssl/openssl.git",
    "libsodium": "https://github.com/jedisct1/libsodium.git",
    "wireguard-lwip": "https://github.com/smartalock/wireguard-lwip.git",
    "amneziawg-go": "https://github.com/amnezia-vpn/amneziawg-go.git",
    "amneziawg-mikrotik-c": "https://github.com/timbrs/amneziawg-mikrotik-c.git",
    "llvm-project": "https://github.com/llvm/llvm-project.git",
}
LLVM_RECORD = {
    "name": "llvm-project", "version": "18.1.8", "test_only": True,
    "commit": PINS["llvm-project"][0], "repository": REPOSITORIES["llvm-project"],
    "url": REPOSITORIES["llvm-project"], "sha256": None,
    "license": "Apache-2.0 WITH LLVM-exception",
    "license_files": ["llvm/LICENSE.TXT", "clang/LICENSE.TXT", "compiler-rt/LICENSE.TXT"],
    "patches": [],
}
RELEASES = {
    "openssl": ("4.0.3", "openssl-4.0.3"),
    "libsodium": ("1.0.22", "1.0.22-RELEASE"),
}
CRYPTO_OPTIONS = ["no-shared", "no-tests", "no-apps", "no-module", "no-legacy", "no-dso"]
TARGETS = {"armv7": ("arm-linux-musleabihf", "linux-armv4"),
           "arm64": ("aarch64-linux-musl", "linux-aarch64"),
           "amd64": ("x86_64-linux-musl", "linux-x86_64")}


def check_digest(blob: bytes, expected: str) -> None:
    if (not isinstance(expected, str) or len(expected) != 64 or
            any(c not in "0123456789abcdef" for c in expected) or
            hashlib.sha256(blob).hexdigest() != expected):
        raise ValueError("archive SHA256 mismatch or malformed digest")


def load_lock(path: Path) -> dict:
    records = json.loads(path.read_text())
    if not isinstance(records, list):
        raise ValueError("lock must be an array")
    result = {}
    for record in records:
        if not isinstance(record, dict):
            raise ValueError("invalid dependency record")
        name = record.get("name")
        if name not in PINS or name in result:
            raise ValueError("unknown or duplicate dependency")
        if name == "llvm-project":
            if record != LLVM_RECORD or record.get("test_only") is not True:
                raise ValueError("test-only LLVM record mismatch")
        elif "test_only" in record:
            raise ValueError("runtime dependency cannot become test-only")
        if (record.get("commit"), record.get("sha256")) != PINS[name]:
            raise ValueError("dependency pin mismatch")
        repo = REPOSITORIES[name]
        url = repo
        if name in RELEASES:
            version, tag = RELEASES[name]
            url = repo[:-4] + f"/releases/download/{tag}/{name}-{version}.tar.gz"
            if record.get("version") != version or record.get("tag") != tag:
                raise ValueError("release version/tag mismatch")
        if record.get("url") != url or record.get("repository") != repo or record.get("patches") != []:
            raise ValueError("dependency URL or patches mismatch")
        if not isinstance(record.get("license_files"), list) or not record.get("license"):
            raise ValueError("missing license metadata")
        if name == "libsodium" and record.get("tag_object") != "bc5892beb87c388e123baa7c8f4862f30d9206a7":
            raise ValueError("sodium tag object mismatch")
        if name == "openssl":
            build = record.get("build", {})
            if (build.get("compiler") != "zig" or build.get("compiler_version") != "0.16.0" or
                    build.get("asm") is not True or build.get("options") != CRYPTO_OPTIONS or
                    build.get("cflags") != ["-O2", "-ffunction-sections", "-fdata-sections"] or
                    build.get("ldflags") != ["-Wl,--gc-sections"]):
                raise ValueError("crypto build constraints mismatch")
            profiles = {key: {"target": target, "configure": configure}
                        for key, (target, configure) in TARGETS.items()}
            profiles["sanitize"] = {"compiler": "gcc", "target": "x86_64-linux-gnu",
                                    "configure": "linux-x86_64", "cflags": ["-O1", "-g",
                                    "-fsanitize=address,undefined", "-fno-omit-frame-pointer"]}
            if build.get("profiles") != profiles:
                raise ValueError("crypto target profile mismatch")
        if name == "libsodium":
            hosts = {key: target for key, (target, _) in TARGETS.items()}
            hosts["sanitize"] = "x86_64-linux-gnu"
            if record.get("build") != {"options": ["--disable-shared", "--enable-static",
                                                    "--disable-dependency-tracking"], "hosts": hosts}:
                raise ValueError("sodium build constraints mismatch")
        result[name] = record
    if result.keys() != PINS.keys():
        raise ValueError("missing dependency")
    return result


def selected_records(records: dict, *, test_only: str | None = None) -> dict:
    if test_only is None:
        return {name: record for name, record in records.items() if name != "llvm-project"}
    if test_only != "llvm-project":
        raise ValueError("only pinned LLVM is a test-only dependency")
    return {test_only: records[test_only]}


def private_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.chmod(0o700)
    return path


def write_private(path: Path, blob: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(blob)
    path.chmod(0o600)


def git(repo: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True,
                                   stderr=subprocess.PIPE).strip()


def verify_git_tree(repo: Path, commit: str) -> None:
    try:
        actual = git(repo, "rev-parse", "HEAD^{commit}")
        dirty = git(repo, "status", "--porcelain", "--untracked-files=all", "--ignored")
        object_type = git(repo, "cat-file", "-t", commit)
    except subprocess.CalledProcessError as error:
        raise ValueError("missing pinned commit") from error
    if actual != commit or object_type != "commit" or dirty:
        raise ValueError("wrong revision or dirty pinned tree")


def extract_archive(archive: Path, destination: Path) -> None:
    with tarfile.open(archive) as tar:
        for member in tar.getmembers():
            path = Path(member.name)
            if path.is_absolute() or ".." in path.parts or member.isdev() or member.isfifo():
                raise ValueError("unsafe archive member")
        try:
            tar.extractall(private_dir(destination), filter="data")
        except (tarfile.FilterError, OSError) as error:
            raise ValueError("unsafe archive extraction") from error


def tree_digest(root: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root)
        if ".git" in relative.parts:
            continue
        digest.update(str(relative).encode() + b"\0")
        if path.is_symlink():
            digest.update(b"link\0" + os.readlink(path).encode())
        elif path.is_file():
            digest.update(b"file\0" + path.read_bytes())
        elif path.is_dir():
            digest.update(b"dir\0")
        else:
            raise ValueError("unsupported source file")
        digest.update(b"\0")
    return digest.hexdigest()


def fetch_all(lock: Path, cache: Path) -> dict:
    # LLVM has no fetch/build execution path until the separate security gate.
    records = selected_records(load_lock(lock), test_only=None)
    private_dir(cache)
    private_dir(cache / "archives")
    private_dir(cache / ".git-cache")
    manifest_path = cache / "manifest.json"
    previous = json.loads(manifest_path.read_text()) if manifest_path.exists() else {}
    manifest = {}
    for name, record in records.items():
        repo = cache / ".git-cache" / name
        if repo.exists():
            verify_git_tree(repo, record["commit"])
        else:
            private_dir(repo)
            git(repo, "init", "-q")
            # Fetch the full commit independently of the release archive/tag.
            git(repo, "fetch", "--depth=1", record["repository"], record["commit"])
            if git(repo, "rev-parse", "FETCH_HEAD^{commit}") != record["commit"]:
                raise ValueError("fetched commit mismatch")
            git(repo, "checkout", "--detach", record["commit"])
        if "tag" in record:
            ref = "refs/tags/" + record["tag"]
            if not git(repo, "for-each-ref", "--format=%(refname)", ref):
                git(repo, "fetch", "--depth=1", record["repository"], ref + ":" + ref)
            if git(repo, "rev-parse", ref + "^{commit}") != record["commit"]:
                raise ValueError("peeled release tag mismatch")
            if "tag_object" in record and git(repo, "rev-parse", ref) != record["tag_object"]:
                raise ValueError("annotated tag object mismatch")
        verify_git_tree(repo, record["commit"])
        archive = cache / "archives" / (name + ".tar.gz")
        if record["sha256"]:
            if not archive.exists():
                with urllib.request.urlopen(record["url"], timeout=120) as response:
                    blob = response.read()
                check_digest(blob, record["sha256"])
                write_private(archive, blob)
            check_digest(archive.read_bytes(), record["sha256"])
        else:
            blob = subprocess.check_output(["git", "-C", str(repo), "archive", "--format=tar.gz",
                                            "--prefix=" + name + "/", record["commit"]])
            if archive.exists() and archive.read_bytes() != blob:
                raise ValueError("Git snapshot cache mismatch")
            if not archive.exists():
                write_private(archive, blob)
        source = cache / ("." + name if name in RELEASES else name)
        if source.exists():
            if not previous.get(name) or tree_digest(source) != previous[name]["source_sha256"]:
                raise ValueError("dirty extracted pinned source tree")
        else:
            staging = cache / (name + ".extract")
            if staging.exists():
                shutil.rmtree(staging)
            extract_archive(archive, staging)
            children = list(staging.iterdir())
            if len(children) != 1 or not children[0].is_dir():
                raise ValueError("archive must have one source root")
            children[0].rename(source)
            staging.rmdir()
        manifest[name] = {**record, "archive": str(archive.resolve()),
                          "source": str(source.resolve()),
                          "archive_sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
                          "source_sha256": tree_digest(source)}
        for license_file in record["license_files"]:
            if not (source / license_file).is_file():
                raise ValueError("missing upstream license: " + name)
        # Persist incrementally so an interrupted download can be safely resumed.
        write_private(manifest_path, json.dumps({**previous, **manifest}, indent=2).encode() + b"\n")
    return manifest


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--lock", type=Path, default=ROOT / "deps/lock.json")
    parser.add_argument("--cache", type=Path, default=ROOT / "build/deps")
    args = parser.parse_args()
    try:
        result = fetch_all(args.lock, args.cache)
        for name, record in result.items():
            print(name, record["commit"], record["archive_sha256"])
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"dependency error: {error}\n")
