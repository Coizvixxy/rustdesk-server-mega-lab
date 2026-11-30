#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Make a `docker load` tarball of the Mega server from its static binaries, without Docker.

The image is `FROM scratch` in all but name: the three statically linked binaries and an
empty /data (the servers' working directory, where the key and the database live). There is
no shell and no package manager in it, which is all an offline server needs from it.

    deploy/make-image.py --target x86_64-unknown-linux-musl \
        --out dist/images/rustdesk-server-mega-1.1.17-amd64.tar

The binaries are taken from target/<target>/release/. The result loads with `docker load`
and runs with `docker run ... rustdesk-server-mega:1.1.17-amd64 hbbs -r <relay> -k _`.
"""
import argparse
import hashlib
import io
import json
import os
import sys
import tarfile
import time

BINARIES = ("hbbs", "hbbr", "rustdesk-utils")
ARCH = {"x86_64-unknown-linux-musl": "amd64", "aarch64-unknown-linux-musl": "arm64"}
PORTS = (21115, 21116, 21117, 21118, 21119)   # all TCP: the Mega server does not use UDP


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def tar_bytes(files):
    """A reproducible tar of `files` ({path: (mode, contents)}) and their directories:
    fixed timestamps, sorted names, root ownership."""
    entries = {}
    for name, (mode, data) in files.items():
        parts = name.split("/")
        for i in range(1, len(parts)):
            entries.setdefault("/".join(parts[:i]) + "/", (0o755, None))
        entries[name] = (mode, data)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as tar:
        for name, (mode, data) in sorted(entries.items()):
            info = tarfile.TarInfo(name)
            info.mode, info.uid, info.gid, info.mtime = mode, 0, 0, 0
            info.uname = info.gname = "root"
            if data is None:
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
            else:
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--target", required=True, choices=sorted(ARCH))
    ap.add_argument("--version", required=True, help="image version, e.g. 1.1.17")
    ap.add_argument("--out", required=True, help="the tarball to write")
    ap.add_argument("--repo", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                    help="repository checkout holding target/")
    args = ap.parse_args(argv[1:])

    arch = ARCH[args.target]
    tag = "rustdesk-server-mega:%s-%s" % (args.version, arch)
    src = os.path.join(args.repo, "target", args.target, "release")
    files, digests = {"data/": (0o755, None)}, []
    for name in BINARIES:
        with open(os.path.join(src, name), "rb") as f:
            data = f.read()
        if data[:4] != b"\x7fELF":
            return "%s is not an ELF binary" % os.path.join(src, name)
        files["usr/bin/" + name] = (0o755, data)
        digests.append("%s  %s" % (sha256(data), name))
    layer = tar_bytes(files)

    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    config = {
        "created": now,
        "architecture": arch,
        "os": "linux",
        "config": {
            "Env": ["PATH=/usr/bin:/bin"],
            "WorkingDir": "/data",
            "ExposedPorts": dict(("%d/tcp" % p, {}) for p in PORTS),
            "Labels": {
                "org.opencontainers.image.title": "rustdesk-server-mega",
                "org.opencontainers.image.version": args.version,
                "org.opencontainers.image.description":
                    "RustDesk ID/rendezvous server (hbbs) and relay server (hbbr), Mega edition: "
                    "TCP only, clients register and keep alive over TCP or WebSocket.",
            },
        },
        "rootfs": {"type": "layers", "diff_ids": ["sha256:" + sha256(layer)]},
        "history": [{"created": now, "comment": "static binaries; made by deploy/make-image.py"}],
    }
    config_bytes = json.dumps(config, indent=1).encode("utf-8")
    config_name = sha256(config_bytes) + ".json"
    manifest = [{"Config": config_name, "RepoTags": [tag], "Layers": ["layer.tar"]}]

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    tmp = args.out + ".tmp"
    with tarfile.open(tmp, "w", format=tarfile.GNU_FORMAT) as tar:
        for name, data in ((config_name, config_bytes),
                           ("layer.tar", layer),
                           ("manifest.json", json.dumps(manifest).encode("utf-8"))):
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), 0o644, 0
            tar.addfile(info, io.BytesIO(data))
    os.replace(tmp, args.out)
    print("wrote %s (%s, %.1f MB) for %s" % (args.out, tag, os.path.getsize(args.out) / 1e6, arch))
    for line in digests:
        print("  " + line)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
