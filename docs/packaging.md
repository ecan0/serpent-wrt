# Packaging

serpent ships as an OpenWrt 25.12 package (apk v3). The recipe is `openwrt/Makefile`.

## Build approach

The Go binary is built on the host, not in the SDK. The recipe packages the result.

- `make build` makes a static binary (`CGO_ENABLED=0`). The eBPF object is committed, so no clang is needed.
- `make package` copies the binary and `openwrt/` into a staging directory. It runs the OpenWrt SDK in podman. The SDK builds the apk from that staging directory.
- The SDK does not compile Go. The `go.mod` file requires Go 1.26. This approach does not depend on the Go package in the OpenWrt feeds.

## Build a package

Requirements: podman, Go, and network access to `ghcr.io`.

```sh
make package                                    # x86_64 (x86-64 SDK target)
make package PKG_TARGETS="x86-64 aarch64_cortex-a53 aarch64_generic"
```

The `.apk` files go to `out/`. `OPENWRT_RELEASE` selects the SDK release (default `25.12.6`).

| `PKG_TARGETS`        | apk architecture     | Binary   |
|----------------------|----------------------|----------|
| `x86-64`             | `x86_64`             | amd64    |
| `aarch64_cortex-a53` | `aarch64_cortex-a53` | arm64    |
| `aarch64_generic`    | `aarch64_generic`    | arm64    |

## Version

The apk version comes from the git tag. `v0.3.0` gives `0.3.0`. Any other commit gives the last tag plus the commit count, for example `0.3.0_git42`. The release is `-r1`.

## Package contents

- `/usr/sbin/serpent` (0755)
- every file under `openwrt/files/`, with the same path and mode
- conffile: `/etc/config/serpent`
- dependency: `ca-bundle`

## CI

- `ci.yml` job `package` builds the x86_64 package and prints its metadata and file modes.
- `release.yml` runs on tags `v*`. It runs the T0 tests and the size and cross-build checks. It builds the binaries and packages for all three targets. It writes `SHA256SUMS`. The `publish` job runs in the `serpent-release` environment and creates or updates the GitHub release.
- A release is a pre-release when the tag has a `-` suffix or starts with `v0.`.
