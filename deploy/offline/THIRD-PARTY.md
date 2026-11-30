# Third-party components in this bundle

Versions and licences of everything that is not written for this bundle. The licence
texts that are included are in `licenses/`.

## The server (in the images)

| Component | Version | Licence |
| --- | --- | --- |
| RustDesk server (hbbs, hbbr, rustdesk-utils), Mega edition | 1.1.17 | AGPL-3.0 (`LICENSE`) |
| hbb_common | pinned submodule | AGPL-3.0 |
| Rust standard library | 1.94.0 | MIT or Apache-2.0 |
| OpenSSL (static, from Alpine 3.25) | 3.5.9 | Apache-2.0 |
| libsodium | bundled with libsodium-sys 0.2.7 | ISC |
| SQLite (bundled with libsqlite3-sys 0.24.2) | 3.4x | Public domain |
| zstd (bundled with zstd-sys) | 1.5.6 | BSD-3-Clause or GPL-2.0 (BSD applies here) |
| ring | 0.16 / 0.17 | ISC |
| musl (the C library the binaries are built against) | 1.2.x | MIT |
| The Rust crates in Cargo.lock | as locked | mostly MIT or Apache-2.0; each crate's licence is in its metadata |

## Docker (in `docker/`)

| Component | Version | Licence | Source |
| --- | --- | --- | --- |
| Docker engine static binaries (dockerd, containerd, runc, docker, ...) | __DOCKER_VERSION__ | Apache-2.0 | https://download.docker.com/linux/static/stable/ |
| Docker Compose CLI plugin | v5.8.1 | Apache-2.0 | https://github.com/docker/compose/releases |

Checksums of the Docker tarballs are the ones published next to them by Docker.

## The dashboard (in `vendor/`, used only when the host has no Flask)

| Package | Version | Licence |
| --- | --- | --- |
| Flask | 3.0.3 | BSD-3-Clause |
| Werkzeug | 3.0.6 | BSD-3-Clause |
| Jinja2 | 3.1.6 | BSD-3-Clause |
| itsdangerous | 2.2.0 | BSD-3-Clause |
| click | 8.1.7 | BSD-3-Clause |
| blinker | 1.8.2 | MIT |
| MarkupSafe | 2.1.5 | BSD-3-Clause |

All from PyPI, checked against the SHA-256 digests PyPI publishes for them.
