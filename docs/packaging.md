# Packaging

serpent ships as apk v3 packages for OpenWrt 25.12. The release packages are
built from the static Go binaries. The apk files are made with `apk mkpkg`
from apk-tools 3. The packages are signed, and the signed feed is published
on GitHub Pages.

The OpenWrt SDK recipe in `openwrt/Makefile` is not the release path. It is
kept as the base of a later community recipe. `make package-sdk` builds it.

## Release path

A tag `v*` starts `.github/workflows/release.yml`:

| Job | What it does |
|-----|--------------|
| `checks` | Every job of `ci.yml`, on the tag |
| `build` | `make build`. Uploads the static binaries |
| `package` | `make apk-packages`. Runs `scripts/mkpkg.sh` in the OpenWrt SDK image (podman). Produces unsigned apk files |
| `sign` | Environment `serpent-release`. Keeps the packages that the feed already publishes. Runs `make repo`. Signs the packages and the indexes. Removes the key file. Runs `scripts/check-feed.sh` on the new tree |
| `publish` | Environment `serpent-release`. Attests the build of the files. Creates or updates the GitHub release with the binaries, the signed apk files, and `SHA256SUMS` |
| `deploy` | Environment `github-pages`. Deploys the feed tree to GitHub Pages. Runs `scripts/check-feed.sh` on the live feed |

Push one tag at a time, and wait until its release is done. Releases run one
after the other. `check-feed.sh` fails when the feed does not have a package
of a GitHub release. If it fails in `sign`, the live feed did not change. Wait
10 minutes for the Pages cache, then run the failed jobs again.

To check where a release file was built, run
`gh attestation verify <file> --repo ecan0/serpent-wrt`.

The `sign` job writes the signing key to a file with mode 0600 in
`$RUNNER_TEMP`. A final step removes the file, even when signing fails.

## Build locally

Requirements: podman, Go 1.26, and network access to `ghcr.io`.

```sh
make package                          # binaries, then apk files for all three architectures
make package PKG_ARCHES=x86_64        # one architecture
```

The unsigned packages go to `out/packages/<apk-arch>/`. The LuCI package
goes to `out/packages/noarch/`. Local builds are not signed.

| apk architecture     | Go binary          |
|----------------------|--------------------|
| `x86_64`             | `out/serpent-amd64` |
| `aarch64_cortex-a53` | `out/serpent-arm64` |
| `aarch64_generic`    | `out/serpent-arm64` |

### Version

The apk version comes from the git tag. `v0.3.0` gives `0.3.0`. A commit that
is not tagged gives the last tag plus the commit count, for example
`0.3.0_git42`. A pre-release tag uses `_` for the `-`: `v0.3.0-rc1` gives
`0.3.0_rc1`. The package release is always `r1`. The file name is
`<name>-<version>-r1.apk`.

A version on the feed does not change. A rebuild of a published version fails
in `mkrepo.sh`. To fix a bad release, tag a new version.

### Package contents

`serpent-<version>-r1.apk`:

- `/usr/sbin/serpent` (0755)
- every file under `openwrt/files/`, with the same path and mode
- conffile `/etc/config/serpent`, recorded as in OpenWrt's apk recipe
- dependencies: `ca-bundle`, `rpcd-mod-ucode`, `ucode-mod-fs`, `ucode-mod-uci`, `ucode-mod-socket`
- install scripts, from `openwrt/install/serpent/`:
  - post-install: reloads rpcd, runs `serpent doctor` and logs each `FAIL` line to syslog, enables and starts serpent
  - post-upgrade: reloads rpcd, runs the same preflight, restarts serpent when it is enabled
  - pre-deinstall: stops and disables serpent
  - post-deinstall: reloads rpcd

The preflight never fails the install.

`luci-app-serpent-<version>-r1.apk` (noarch, when `luci-app-serpent/` exists):

- `htdocs/` installs to `/www/`
- `root/` installs to `/`
- dependencies: `serpent=<version>-r1` and `luci-base`

## Repository layout

The feed is a static tree. GitHub Pages serves it.

```
serpent-wrt.pem                                  public key (copy of openwrt/keys/serpent-wrt.pem)
index.html                                       install text
apk/25.12/<channel>/<apk-arch>/packages.adb      signed apk v3 index
apk/25.12/<channel>/<apk-arch>/SHA256SUMS        checksums of the packages in this directory
apk/25.12/<channel>/<apk-arch>/*.apk             signed packages
```

`<channel>` is `stable` or `testing`. A tag with a `-` suffix, or a `v0.`
tag, goes to `testing`. Other tags go to `stable`. noarch packages are in
every architecture directory.

The feed URL is `https://ecan0.github.io/serpent-wrt/`.

`scripts/fetch-pages.sh` downloads the packages that the live feed already
publishes, for both channels. `scripts/mkrepo.sh` signs the new packages, adds
them to the tree, and rebuilds and signs every index. The deployment replaces
the whole site, so the old packages must stay in the tree.

## Add the feed to a router

On the router:

```sh
wget -O /etc/apk/keys/serpent-wrt.pem https://ecan0.github.io/serpent-wrt/serpent-wrt.pem
echo "https://ecan0.github.io/serpent-wrt/apk/25.12/stable/$(apk --print-arch)/packages.adb" \
  > /etc/apk/repositories.d/serpent.list
apk update
apk add luci-app-serpent
```

Use `testing` in place of `stable` to get pre-releases.

## Upgrade and rollback

- `apk upgrade serpent luci-app-serpent` installs the new version. The
  post-upgrade script restarts the daemon. A changed `/etc/config/serpent`
  stays; the new default goes to `/etc/config/serpent.apk-new`.
- The sensor is off during the restart. On an x86_64 test router, the time
  from stop to attach was about 50 ms (from the daemon log).
- To go back, install the older version from the feed:
  `apk add serpent=<version>-r1 luci-app-serpent=<version>-r1` (the LuCI
  package needs the same serpent version). The feed keeps every published
  version. This pins the versions. To remove the pin, run
  `apk add serpent luci-app-serpent`, then `apk upgrade`.

## Keys

- The public key is `openwrt/keys/serpent-wrt.pem` in the repository. The
  feed publishes a copy as `serpent-wrt.pem`.
- The private key is not in the repository. It is the secret
  `SERPENT_APK_SIGNING_KEY` in the `serpent-release` environment. Only the
  `sign` and `publish` jobs can read it.
- `scripts/mkrepo.sh` derives the public key from the signing key and compares
  it with `openwrt/keys/serpent-wrt.pem`. It stops when the keys do not match.
  The private key is never printed.

### Test-only variable

`SERPENT_APK_TEST_PUBKEY` replaces `openwrt/keys/serpent-wrt.pem` as the key
that `mkrepo.sh` checks the signing key against. Use it only to test the
signing path with a temporary key. Never set it in CI or for a release.

```sh
make repo CHANNEL=testing SERPENT_APK_SIGNING_KEY_FILE=/tmp/test/priv.pem \
  SERPENT_APK_TEST_PUBKEY=/tmp/test/pub.pem PAGES_DIR=/tmp/test/site
```

Delete the temporary keys after the test.

## Feed scripts

| Script | Runs in | Purpose |
|--------|---------|---------|
| `scripts/mkpkg.sh` | OpenWrt SDK image (apk-tools 3) | builds the unsigned packages |
| `scripts/fetch-pages.sh` | runner | keeps the packages that the live feed publishes |
| `scripts/check-feed.sh` | runner | fails when a released package is not in the feed |
| `scripts/mkrepo.sh` | OpenWrt SDK image (apk-tools 3, openssl) | checks the key, signs the packages, builds the signed indexes |

`make repo` runs `mkrepo.sh` in the SDK image. It needs
`SERPENT_APK_SIGNING_KEY_FILE`. It reads the packages from `APK_DIR`
(default `out/packages`) and writes the tree to `PAGES_DIR` (default
`out/pages`). It signs the packages in place.

## CI

- `ci.yml` job `package` lints the packaging scripts. It builds the x86_64
  package and prints its metadata, install scripts, file modes, and conffile.
  It does not sign.
- `ci.yml` job `generate` runs `make bpf-check`. It fails when the committed
  eBPF object does not match `bpf/*.c`.
- `release.yml` runs on tags `v*` as described above. It writes `SHA256SUMS`
  after signing.
