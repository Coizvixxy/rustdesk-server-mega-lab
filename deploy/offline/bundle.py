#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Stage the offline installer bundle from what was built and fetched, and pack it.

    deploy/offline/bundle.py --dist dist --out dist/rustdesk-mega-1.1.17-offline.tar.gz

Expects in dist/: images/ (deploy/make-image.py), cache/ (deploy/offline/fetch-deps.py)
and sysroot/ not needed here. The staged directory is dist/bundle/<name>/; the tarball
holds that directory with SHA256SUMS covering every file in it. Docker is not needed.
"""
import argparse
import glob
import gzip
import hashlib
import io
import json
import os
import shutil
import sys
import tarfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
# docker platform name -> (rust target triple, machine name the tarballs use, Alpine arch)
ARCHES = {"amd64": ("x86_64-unknown-linux-musl", "x86_64"), "arm64": ("aarch64-unknown-linux-musl", "aarch64")}
KENNY_FILES = ("rdweb.py", "export_logs.py", "rdconfig.py", "README.md", "config.ini.example")
# C libraries that end up in the binaries; their licence texts are copied when found.
CRATES = ("libsodium-sys", "libsqlite3-sys", "zstd-sys", "ring", "socket2", "hbb_common")


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def copy(src=None, dst="", mode=None, src_bytes=None):
    """Copy a file (from a path, or from bytes in memory) to dst, creating its directory."""
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    with open(dst, "wb") as f:
        f.write(src_bytes if src_bytes is not None else open(src, "rb").read())
    if mode is not None:
        os.chmod(dst, mode)


def vendor(cache, out, licenses):
    """Flask and what it needs, unpacked: putting the directory on PYTHONPATH is all it takes.

    The .dist-info directories stay: importlib.metadata is how the packages read their own
    version, and it fails without them.
    """
    for path in sorted(glob.glob(os.path.join(cache, "wheels", "*.whl"))):
        with zipfile.ZipFile(path) as z:
            z.extractall(out)
            dist_info = sorted({n.split("/")[0] for n in z.namelist() if ".dist-info/" in n})
            for name in z.namelist():
                parts = name.split("/")
                if len(parts) == 2 and parts[0] in dist_info and "LICENSE" in name.upper():
                    copy(src_bytes=z.read(name), dst=os.path.join(licenses, parts[0].replace(".dist-info", "")
                                                                   + "-" + parts[1]))
            print("vendored %s" % os.path.basename(path))
    for path in sorted(glob.glob(os.path.join(cache, "wheels", "*.tar.gz"))):
        with tarfile.open(path) as tar:
            members = tar.getmembers()
            # MarkupSafe ships no pure-Python wheel; its source is pure Python once the
            # optional C speed-ups (.pyx/.c) are left out.
            package = os.path.dirname([m for m in members if m.name.endswith("/markupsafe/__init__.py")][0].name)
            for member in members:
                if member.isfile() and member.name.startswith(package + "/"):
                    if member.name.endswith((".pyx", ".c")):
                        continue
                    dst = os.path.join(out, "markupsafe", member.name[len(package) + 1:])
                    os.makedirs(os.path.dirname(dst), exist_ok=True)
                    with open(dst, "wb") as f:
                        f.write(tar.extractfile(member).read())
                    os.chmod(dst, 0o644)
            for member in members:
                if member.isfile() and member.name.count("/") == 1 and "LICENSE" in member.name.upper():
                    with open(os.path.join(licenses, "MarkupSafe-" + os.path.basename(member.name)), "wb") as f:
                        f.write(tar.extractfile(member).read())
            print("vendored %s" % os.path.basename(path))
    for root, dirs, files in os.walk(out):
        for name in files:
            if name.endswith((".pyc", ".pyo")):
                os.remove(os.path.join(root, name))
        dirs[:] = [d for d in dirs if d != "__pycache__"]


def crate_licenses(cargo_home, licenses):
    """Copy the licence files of the crates with C code in them, from the cargo registry."""
    seen = set()
    for crate in CRATES:
        for path in sorted(glob.glob(os.path.join(cargo_home, "registry", "src", "*", crate + "-*"))):
            if not os.path.isdir(path) or crate in seen:
                continue
            seen.add(crate)
            found = []
            for root, dirs, files in os.walk(path):
                for name in files:
                    if name.upper().startswith(("LICENSE", "COPYING", "COPYRIGHT")):
                        found.append(os.path.join(root, name))
                # not into vendored third-party trees: the top two levels are enough
                if root.count(os.sep) - path.count(os.sep) >= 2:
                    dirs[:] = []
            for src in found:
                rel = os.path.relpath(src, path).replace(os.sep, "-")
                copy(src, os.path.join(licenses, crate, rel))
            print("%s: %d licence file(s)" % (os.path.basename(path), len(found)))


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--repo", default=os.path.dirname(os.path.dirname(HERE)))
    ap.add_argument("--dist", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--version", required=True)
    ap.add_argument("--arch", default="amd64,arm64", help="comma separated (default amd64,arm64)")
    args = ap.parse_args(argv[1:])
    arches = [a.strip() for a in args.arch.split(",") if a.strip()]
    for a in arches:
        if a not in ARCHES:
            sys.exit("unsupported architecture %s (amd64 or arm64)" % a)

    name = "rustdesk-mega-%s-offline" % args.version
    stage = os.path.join(args.dist, "bundle", name)
    if os.path.isdir(stage):
        shutil.rmtree(stage)
    os.makedirs(stage)

    for src, dst, mode in (("install.sh", "install.sh", 0o755), ("README.md", "README.md", 0o644),
                           ("THIRD-PARTY.md", "THIRD-PARTY.md", 0o644)):
        copy(os.path.join(HERE, src), os.path.join(stage, dst), mode)
    copy(os.path.join(args.repo, "LICENSE"), os.path.join(stage, "LICENSE"))
    with open(os.path.join(stage, "VERSION"), "w") as f:
        f.write(args.version + "\n")
    for f in KENNY_FILES:
        copy(os.path.join(args.repo, "kenny", f), os.path.join(stage, "kenny", f))
    os.makedirs(os.path.join(stage, "licenses"), exist_ok=True)
    docker_version = None
    for arch in arches:
        triple, machine = ARCHES[arch]
        copy(os.path.join(args.dist, "images", "rustdesk-server-mega-%s-%s.tar" % (args.version, arch)),
             os.path.join(stage, "images", "rustdesk-server-mega-%s-%s.tar" % (args.version, arch)))
        tgzs = glob.glob(os.path.join(args.dist, "cache", "docker", machine, "docker-*.tgz"))
        if len(tgzs) != 1:
            sys.exit("expected one static docker tarball for %s in the cache" % machine)
        docker_version = os.path.basename(tgzs[0])[len("docker-"):-len(".tgz")]
        copy(tgzs[0], os.path.join(stage, "docker", arch, os.path.basename(tgzs[0])))
        copy(os.path.join(args.dist, "cache", "docker", machine, "docker-compose"),
             os.path.join(stage, "docker", arch, "docker-compose"), 0o755)
        print("%s: image, docker %s, compose" % (arch, docker_version))
    vendor(os.path.join(args.dist, "cache"), os.path.join(stage, "vendor"), os.path.join(stage, "licenses"))
    cargo_home = os.environ.get("CARGO_HOME") or os.path.expanduser("~/.cargo")
    crate_licenses(cargo_home, os.path.join(stage, "licenses"))

    # what the installer tells the user, and what it tells the bundle's reader
    third = os.path.join(stage, "THIRD-PARTY.md")
    with open(third) as f:
        text = f.read()
    with open(third, "w") as f:
        f.write(text.replace("__DOCKER_VERSION__", docker_version))

    sums = []
    for root, dirs, files in os.walk(stage):
        for f in sorted(files):
            path = os.path.join(root, f)
            sums.append("%s  %s" % (sha256(path), os.path.relpath(path, stage)))
    with open(os.path.join(stage, "SHA256SUMS"), "w") as f:
        f.write("\n".join(sorted(sums, key=lambda line: line.split("  ", 1)[1])) + "\n")

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    tmp = args.out + ".tmp"
    with open(tmp, "wb") as raw:
        with gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w") as tar:
                for root, dirs, files in os.walk(stage):
                    dirs.sort()
                    for f in sorted(files) + []:
                        path = os.path.join(root, f)
                        info = tar.gettarinfo(path, os.path.join(name, os.path.relpath(path, stage)))
                        info.uid = info.gid = 0
                        info.uname = info.gname = "root"
                        info.mtime = 1796012800  # 2026-11-30, so that rebuilds give the same tar
                        with open(path, "rb") as data:
                            tar.addfile(info, data)
    os.replace(tmp, args.out)
    size = os.path.getsize(args.out)
    print("%s: %.1f MB, %d files, sha256 %s" % (args.out, size / 1e6, len(sums), sha256(args.out)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
