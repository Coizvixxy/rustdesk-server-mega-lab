#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Everything the offline bundle takes from elsewhere, each checked against a pinned
SHA-256; and the musl OpenSSL sysroot that the cross build links against.

    deploy/offline/fetch-deps.py --cache dist/cache --sysroot dist/sysroot

A file that is already in the cache with the right checksum is not downloaded again, so
the bundle can be rebuilt without a network once the cache is there. The pins are the
versions this bundle was built and tested with; to move to a newer one, change the pin
here and test the result.

The sysroot is made of Alpine's packages for musl: OpenSSL's static libraries and headers
(hbb_common pulls in native-tls on Linux, and a static binary needs a static OpenSSL).
Zig itself builds every other C library in the dependency graph.
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile

ALPINE = "https://dl-cdn.alpinelinux.org/alpine/v3.25/main/%s/"
DOCKER = "https://download.docker.com/linux/static/stable/%s/"
COMPOSE = "https://github.com/docker/compose/releases/download/v5.8.1/"
PYPI = "https://pypi.org/pypi/%s/%s/json"

# Alpine's, Docker's and compose's own checksums, as published next to the files.
ALPINE_PKGS = {  # arch -> {package file: sha256}
    "x86_64": {
        "musl-1.2.6-r6.apk": "002f8b956419d67e91fd4e594f7b8d62fef13042cec45d977305df1a9ce0704f",
        "openssl-dev-3.5.9-r1.apk": "5ad41239f262b2d0358055e0d2a73e76a8b890bf4135ae8edc1e992c53af3c20",
        "openssl-libs-static-3.5.9-r1.apk": "8652888a323a7814d650fda1b2bee38fbca5144f70b473f2d6d33e0433d608e8",
    },
    "aarch64": {
        "musl-1.2.6-r6.apk": "2d8d10740e7082dd1f4e62ccd1fcf73a39e6f558db8d575ecf8ebad8b0c3afcd",
        "openssl-dev-3.5.9-r1.apk": "91d24ee95849fcc3854944e2cd54f3b3e05751d92d082219d9121e071747183c",
        "openssl-libs-static-3.5.9-r1.apk": "77ed212466b3a7c2539d5e808789bc4eabfafc78b2fb262bbc2f973ef38e071f",
    },
}
DOCKER_VERSION = "29.10.1"
DOCKER_TGZ = {
    "x86_64": "061642059fa7f2ed9b2f04a327a951cff4249585cf04b2661c2a6539197c9962",
    "aarch64": "a38c8a9ef6d17bce07499bfd3a3688542274769dc3b4f75c06ea2705fe65053e",
}
COMPOSE_VERSION = "v5.8.1"
COMPOSE_BIN = {
    "x86_64": "cf2713394ca63900da5d00e0be12045634cea93a504e1ab2f2ae24eed7f2d359",
    "aarch64": "e169103deb35aa6633a78eca0a2a0658275d573dd689a33c839c71badfa00cce",
}
# Pure-Python wheels, so that one copy serves every architecture: Flask for the dashboard
# on a host that has Python but no Flask. MarkupSafe ships no pure wheel, its source is.
WHEELS = {
    "flask-3.0.3-py3-none-any.whl": "34e815dfaa43340d1d15a5c3a02b8476004037eb4840b34910c6e21679d288f3",
    "werkzeug-3.0.6-py3-none-any.whl": "1bc0c2310d2fbb07b1dd1105eba2f7af72f322e1e455f2f93c993bee8c8a5f17",
    "jinja2-3.1.6-py3-none-any.whl": "85ece4451f492d0c13c5dd7c13a64681a86afae63a5f347908daf103ce6d2f67",
    "itsdangerous-2.2.0-py3-none-any.whl": "c6242fc49e35958c8b15141343aa660db5fc54d4f13a1db01a3f5891b98700ef",
    "click-8.1.7-py3-none-any.whl": "ae74fb96c20a0277a1d615f1e4d73c8414f5a98db8b799a7931d1582f3390c28",
    "blinker-1.8.2-py3-none-any.whl": "1779309f71bf239144b9399d06ae925637cf6634cf6bd131104184531bf67c01",
}
SDISTS = {"MarkupSafe-2.1.5.tar.gz": "d283d37a890ba4c1ae73ffadf8046435c76e7bc2247bbb63c00bd1a709c6544b"}


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def cached(path, digest):
    return os.path.exists(path) and sha256(path) == digest


def fetch(url, path, digest):
    """The file at `path` with the given checksum, downloaded unless it is already there."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if cached(path, digest):
        return
    print("downloading %s" % url)
    tmp = path + ".part"
    subprocess.run(["curl", "-fsSL", "--retry", "3", "-m", "900", "-o", tmp, url], check=True)
    got = sha256(tmp)
    if got != digest:
        os.remove(tmp)
        sys.exit("checksum mismatch for %s: %s, expected %s" % (url, got, digest))
    os.replace(tmp, path)


def pypi_url(name, version, filename):
    out = subprocess.run(["curl", "-fsSL", "-m", "60", PYPI % (name, version)],
                         stdout=subprocess.PIPE, universal_newlines=True, check=True).stdout
    for item in json.loads(out)["urls"]:
        if item["filename"] == filename:
            return item["url"]
    sys.exit("%s is not published for %s %s" % (filename, name, version))


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--cache", required=True, help="directory the downloads are kept in")
    ap.add_argument("--sysroot", help="also build the OpenSSL sysroots here, one per architecture")
    args = ap.parse_args(argv[1:])
    cache = args.cache

    for arch in ("x86_64", "aarch64"):
        for name, digest in ALPINE_PKGS[arch].items():
            fetch(ALPINE % arch + name, os.path.join(cache, "alpine", arch, name), digest)
        name = "docker-%s.tgz" % DOCKER_VERSION
        fetch(DOCKER % arch + name, os.path.join(cache, "docker", arch, name), DOCKER_TGZ[arch])
        name = "docker-compose-linux-%s" % arch
        fetch(COMPOSE + COMPOSE_VERSION + "/" + name, os.path.join(cache, "docker", arch, "docker-compose"),
              COMPOSE_BIN[arch])
    # PyPI is only asked for the download address, so not at all once the file is there
    for table, is_sdist in ((WHEELS, False), (SDISTS, True)):
        for filename, digest in table.items():
            name, version = filename.split("-")[:2]
            path = os.path.join(cache, "wheels", filename)
            if not cached(path, digest):
                fetch(pypi_url(name, version if is_sdist else version, filename), path, digest)
    print("downloads in %s are complete and verified" % cache)

    if not args.sysroot:
        return 0
    for arch in ("x86_64", "aarch64"):
        usr = os.path.join(args.sysroot, arch, "usr")
        if os.path.isdir(usr):
            shutil.rmtree(usr)
        os.makedirs(usr)
        for name in ALPINE_PKGS[arch]:
            with tarfile.open(os.path.join(cache, "alpine", arch, name)) as tar:
                for member in tar.getmembers():
                    parts = member.name.split("/")
                    # only the headers and the static libraries; a shared library would
                    # be preferred by the linker and the binary would not be static
                    if member.isfile() and parts[0] == "usr" and (
                            parts[1] == "include" or parts[-1].endswith(".a")):
                        tar.extract(member, os.path.join(args.sysroot, arch), filter="data")
        print("sysroot for %s: %s" % (arch, usr))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
