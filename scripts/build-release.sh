#!/usr/bin/env bash
# Build Skrog Windows release packages (ZIP, MSI, optional offline bundles, and
# SHA256SUMS) on a Linux host with Docker — no GitHub Actions and no Windows
# machine required.
#
#   ./build-release.sh --version <semver> [--repo owner/name] \
#     [--rootfs <dir with skrog-rootfs-*.tar.gz and .sha256>] \
#     [--sign-pfx <file> --sign-pass-file <file> [--timestamp-url <url>]] \
#     <output-dir>
#
# Output:
#   skrog_<version>_windows_{amd64,arm64}.zip
#   skrog_<version>_windows_{amd64,arm64}.msi
#   skrog-bundle-<engine>-<revision>-<arch>.zip   (when --rootfs is passed)
#   SHA256SUMS
#
# Go compilation runs in the pinned golang image from guest/rootfs/versions.env;
# signing, ZIP and MSI packaging run in the container built from
# scripts/build-release.Dockerfile, so nothing besides Docker needs to be
# installed on the host.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "$here/.." && pwd)"

usage() {
    cat >&2 <<'EOF'
usage: build-release.sh --version <semver> [--repo owner/name] [--rootfs <dir with skrog-rootfs-*.tar.gz and .sha256>] [--sign-pfx <file> --sign-pass-file <file> [--timestamp-url <url>]] <output-dir>

Build reproducible Windows release packages (ZIP and per-user MSI for amd64
and arm64, optional offline engine bundle(s), and SHA256SUMS) inside Docker.

Options:
  --version <semver>         Release version to stamp (e.g. 1.2.3, no leading v).
  --repo <owner/name>        Override the source GitHub repository stamped into
                             skrog.exe and skrogtray.exe (default: wslkit/skrog).
  --rootfs <dir>             Directory containing skrog-rootfs-*.tar.gz and matching
                             .sha256 file(s) to embed in the release manifest and
                             pack into offline bundle(s).
  --sign-pfx <file>          PKCS#12 (.pfx/.p12) code-signing certificate.
  --sign-pass-file <file>    File containing the PFX password (never logged or
                             passed on a command line).
  --timestamp-url <url>      RFC 3161 timestamp server URL (requires --sign-pfx).
  -h, --help                 Show this help message.

Environment:
  SOURCE_DATE_EPOCH          Unix timestamp for archive and MSI metadata
                             (default: git HEAD commit timestamp).
  GO_MOD_CACHE               Optional host directory to reuse as GOMODCACHE.
EOF
}

die() {
    echo "build-release.sh: $*" >&2
    exit 1
}

die_usage() {
    echo "build-release.sh: $*" >&2
    usage
    exit 2
}

# An empty value usually is an unset CI variable. For the signing options it must
# not pass for "not requested": that would release unsigned packages.
nonempty() {
    [ -n "$2" ] || die_usage "$1 was given an empty value"
    printf '%s' "$2"
}

version=""
repo=""
rootfs_dir=""
sign_pfx=""
sign_pass_file=""
timestamp_url=""
out_dir=""

while [ "$#" -gt 0 ]; do
    case "$1" in
        --version)
            [ "$#" -ge 2 ] || die_usage "--version requires a value"
            version="$2"
            shift 2
            ;;
        --version=*)
            version="${1#--version=}"
            shift
            ;;
        --repo)
            [ "$#" -ge 2 ] || die_usage "--repo requires a value"
            repo="$2"
            shift 2
            ;;
        --repo=*)
            repo="${1#--repo=}"
            shift
            ;;
        --rootfs)
            [ "$#" -ge 2 ] || die_usage "--rootfs requires a value"
            rootfs_dir="$2"
            shift 2
            ;;
        --rootfs=*)
            rootfs_dir="${1#--rootfs=}"
            shift
            ;;
        --sign-pfx)
            [ "$#" -ge 2 ] || die_usage "--sign-pfx requires a value"
            sign_pfx="$(nonempty --sign-pfx "$2")"
            shift 2
            ;;
        --sign-pfx=*)
            sign_pfx="$(nonempty --sign-pfx "${1#--sign-pfx=}")"
            shift
            ;;
        --sign-pass-file)
            [ "$#" -ge 2 ] || die_usage "--sign-pass-file requires a value"
            sign_pass_file="$(nonempty --sign-pass-file "$2")"
            shift 2
            ;;
        --sign-pass-file=*)
            sign_pass_file="$(nonempty --sign-pass-file "${1#--sign-pass-file=}")"
            shift
            ;;
        --timestamp-url)
            [ "$#" -ge 2 ] || die_usage "--timestamp-url requires a value"
            timestamp_url="$(nonempty --timestamp-url "$2")"
            shift 2
            ;;
        --timestamp-url=*)
            timestamp_url="$(nonempty --timestamp-url "${1#--timestamp-url=}")"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        --)
            shift
            break
            ;;
        -*)
            die_usage "unknown option: $1"
            ;;
        *)
            if [ -n "$out_dir" ]; then
                die_usage "unexpected extra argument: $1"
            fi
            out_dir="$1"
            shift
            ;;
    esac
done

while [ "$#" -gt 0 ]; do
    if [ -n "$out_dir" ]; then
        die_usage "unexpected extra argument: $1"
    fi
    out_dir="$1"
    shift
done

[ -n "$version" ] || die_usage "--version is required"
[ -n "$out_dir" ] || die_usage "<output-dir> is required"

# Validate semver (without leading v) and extract the numeric core MSI requires.
if [[ ! "$version" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)(-([0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*))?(\+([0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*))?$ ]]; then
    die_usage "invalid --version '$version' (expected semver like 1.2.3 without leading v)"
fi
ver_major="${BASH_REMATCH[1]}"
ver_minor="${BASH_REMATCH[2]}"
ver_patch="${BASH_REMATCH[3]}"
if [ "$ver_major" -gt 255 ] || [ "$ver_minor" -gt 255 ] || [ "$ver_patch" -gt 65535 ]; then
    die_usage "version '$version' exceeds Windows Installer limits (major<=255, minor<=255, patch<=65535)"
fi
msi_version="${ver_major}.${ver_minor}.${ver_patch}"
if [ "$msi_version" != "$version" ]; then
    echo "note: MSI ProductVersion uses numeric core $msi_version (full version $version is stamped in binaries and metadata)" >&2
fi

if [ -n "$sign_pfx" ] || [ -n "$sign_pass_file" ]; then
    [ -n "$sign_pfx" ] || die_usage "--sign-pass-file requires --sign-pfx"
    [ -n "$sign_pass_file" ] || die_usage "--sign-pfx requires --sign-pass-file"
    if [ ! -f "$sign_pfx" ] || [ ! -r "$sign_pfx" ]; then
        die "cannot read --sign-pfx file: $sign_pfx"
    fi
    if [ ! -f "$sign_pass_file" ] || [ ! -r "$sign_pass_file" ]; then
        die "cannot read --sign-pass-file: $sign_pass_file"
    fi
    sign_pfx="$(cd "$(dirname "$sign_pfx")" && pwd)/$(basename "$sign_pfx")"
    sign_pass_file="$(cd "$(dirname "$sign_pass_file")" && pwd)/$(basename "$sign_pass_file")"
fi

if [ -n "$timestamp_url" ] && [ -z "$sign_pfx" ]; then
    die_usage "--timestamp-url requires --sign-pfx"
fi

if [ -n "$rootfs_dir" ]; then
    [ -d "$rootfs_dir" ] || die "--rootfs directory does not exist: $rootfs_dir"
    rootfs_dir="$(cd "$rootfs_dir" && pwd)"
    shopt -s nullglob
    rootfs_tarballs=("$rootfs_dir"/skrog-rootfs-*.tar.gz)
    shopt -u nullglob
    [ "${#rootfs_tarballs[@]}" -gt 0 ] || die "no skrog-rootfs-*.tar.gz found in $rootfs_dir"
    for tb in "${rootfs_tarballs[@]}"; do
        [ -f "${tb}.sha256" ] || die "missing checksum file: ${tb}.sha256"
    done
fi

command -v docker >/dev/null 2>&1 || die "docker is required"

# Reuse the pinned Go version from guest/rootfs/versions.env so every build
# stream in the repository uses the same compiler toolchain.
go_version="$(sed -n 's/^GO_VERSION=//p' "$repo_root/guest/rootfs/versions.env")"
[ -n "$go_version" ] || die "could not read GO_VERSION from guest/rootfs/versions.env"
go_image="golang:${go_version}-alpine"

effective_repo="${repo:-wslkit/skrog}"
repo_url="https://github.com/${effective_repo}"

# Fixed timestamp for reproducible ZIPs and MSIs. Rounded down to an even
# second because DOS timestamps inside ZIP and CAB files have 2-second precision.
if [ -n "${SOURCE_DATE_EPOCH:-}" ]; then
    epoch="$SOURCE_DATE_EPOCH"
elif epoch="$(git -C "$repo_root" log -1 --format=%ct 2>/dev/null)" && [ -n "$epoch" ]; then
    :
else
    epoch="1704067200"
fi
if [[ ! "$epoch" =~ ^[0-9]+$ ]]; then
    die "invalid SOURCE_DATE_EPOCH: $epoch"
fi
epoch=$((epoch - (epoch % 2)))
faketime_ts="$(TZ=UTC date -d "@$epoch" '+%Y-%m-%d %H:%M:%S')"

# Deterministic RFC 4122 UUID (version 5 layout) from a seed string, so the same
# (version, arch, repo) always gets the same MSI ProductCode and PackageCode
# while every new version gets a fresh one for MajorUpgrade.
uuid_from_seed() {
    local hex
    hex="$(printf '%s' "$1" | sha256sum | awk '{print toupper(substr($1, 1, 32))}')"
    printf '%s-%s-5%s-8%s-%s\n' \
        "${hex:0:8}" \
        "${hex:8:4}" \
        "${hex:13:3}" \
        "${hex:17:3}" \
        "${hex:20:12}"
}

product_code_amd64="$(uuid_from_seed "skrog-msi-product|${version}|amd64|${effective_repo}")"
product_code_arm64="$(uuid_from_seed "skrog-msi-product|${version}|arm64|${effective_repo}")"
package_code_amd64="$(uuid_from_seed "skrog-msi-package|${version}|amd64|${effective_repo}")"
package_code_arm64="$(uuid_from_seed "skrog-msi-package|${version}|arm64|${effective_repo}")"

mkdir -p "$out_dir"
out_dir="$(cd "$out_dir" && pwd)"

work="$(mktemp -d)"
trap 'chmod -R u+w "$work" 2>/dev/null || true; rm -rf "$work"' EXIT

mkdir -p "$work/stage/amd64" "$work/stage/arm64" "$work/bundles" "$work/manifest" "$work/out"
gomodcache="${GO_MOD_CACHE:-$work/gomodcache}"
mkdir -p "$gomodcache"

echo "==> building binaries in $go_image (version=$version, repo=$effective_repo)"

go_mounts=(
    -v "$repo_root:/src:ro"
    -v "$work/stage:/out"
    -v "$work/bundles:/bundles"
    -v "$work/manifest:/manifest"
    -v "$gomodcache:/go/pkg/mod"
)
if [ -n "$rootfs_dir" ]; then
    go_mounts+=(-v "$rootfs_dir:/rootfs:ro")
fi

docker run --rm \
    "${go_mounts[@]}" \
    -w /src \
    -e "VERSION=$version" \
    -e "REPO=$repo" \
    -e "EFFECTIVE_REPO=$effective_repo" \
    -e "OWN_MOD_CACHE=$([ -z "${GO_MOD_CACHE:-}" ] && echo 1 || echo 0)" \
    -e "HAS_ROOTFS=$([ -n "$rootfs_dir" ] && echo 1 || echo 0)" \
    -e "HOST_UID=$(id -u)" \
    -e "HOST_GID=$(id -g)" \
    "$go_image" \
    sh -euc '
        # On every exit, a failed build included: otherwise files owned by root
        # stay behind in the host directory that cannot be removed.
        give_back() {
            chown -R "$HOST_UID:$HOST_GID" /out /bundles /manifest
            # Only our own throw-away cache: a cache passed in GO_MOD_CACHE is
            # shared with other projects and keeps its owner and modes.
            if [ "$OWN_MOD_CACHE" = "1" ]; then
                chmod -R u+w /go/pkg/mod 2>/dev/null || true
                chown -R "$HOST_UID:$HOST_GID" /go/pkg/mod
            fi
        }
        trap give_back EXIT

        repo_flag=""
        if [ -n "$REPO" ]; then
            go test -run TestConfiguredRepoIsValid \
                -ldflags "-X github.com/wslkit/skrog/internal/buildinfo.Repo=${REPO}" \
                ./internal/buildinfo
            repo_flag=" -X github.com/wslkit/skrog/internal/buildinfo.Repo=${REPO}"
        fi

        overlay_file=""
        if [ "$HAS_ROOTFS" = "1" ]; then
            go run ./tools/mkmanifest \
                -manifest internal/release/manifest.json \
                -repo "$EFFECTIVE_REPO" \
                -out /manifest/manifest.json \
                /rootfs/skrog-rootfs-*.tar.gz
            printf "{\"Replace\":{\"/src/internal/release/manifest.json\":\"/manifest/manifest.json\"}}\n" \
                > /manifest/overlay.json
            overlay_file="/manifest/overlay.json"
        fi

        # Flags match .github/workflows/release.yml: -trimpath keeps absolute
        # build paths out of the binaries, and the committed rsrc_windows_*.syso
        # files supply the icons/resources automatically on GOOS=windows.
        for arch in amd64 arm64; do
            mkdir -p "/out/$arch"
            set -- -trimpath -buildvcs=false
            if [ -n "$overlay_file" ]; then
                set -- "$@" -overlay "$overlay_file"
            fi
            CGO_ENABLED=0 GOOS=windows GOARCH="$arch" \
                go build "$@" \
                    -ldflags "-s -w -X main.buildVersion=${VERSION}${repo_flag}" \
                    -o "/out/$arch/skrog.exe" ./cmd/skrog

            CGO_ENABLED=0 GOOS=windows GOARCH="$arch" \
                go build -trimpath -buildvcs=false \
                    -ldflags "-s -w -H=windowsgui" \
                    -o "/out/$arch/skrogw.exe" ./cmd/skrogw

            CGO_ENABLED=0 GOOS=windows GOARCH="$arch" \
                go build "$@" \
                    -ldflags "-s -w -H=windowsgui${repo_flag}" \
                    -o "/out/$arch/skrogtray.exe" ./cmd/skrogtray

            # Without our checksum in the binary, `skrog upgrade` would replace
            # the bundled root filesystem with the one the committed manifest names.
            if [ "$HAS_ROOTFS" = "1" ]; then
                for sum in /rootfs/skrog-rootfs-*.tar.gz.sha256; do
                    grep -qaF "$(cut -c1-64 "$sum")" "/out/$arch/skrog.exe" || {
                        echo "skrog.exe ($arch) does not embed $(basename "$sum")" >&2
                        exit 1
                    }
                done
            fi

            # skrog-relay is a Linux binary copied into integrated WSL distros.
            CGO_ENABLED=0 GOOS=linux GOARCH="$arch" \
                go build -trimpath -buildvcs=false \
                    -ldflags "-s -w" \
                    -o "/out/$arch/skrog-relay" ./cmd/skrog-relay
        done

        if [ "$HAS_ROOTFS" = "1" ]; then
            for tb in /rootfs/skrog-rootfs-*.tar.gz; do
                echo "    bundling $(basename "$tb")"
                go run ./tools/mkbundle \
                    -rootfs "$tb" \
                    -sha256-file "${tb}.sha256" \
                    -repo "$EFFECTIVE_REPO" \
                    -out-dir /bundles
            done
        fi
    '

# Assert PE and ELF machine headers so a silent cross-compile mismatch cannot
# ship to users on the wrong architecture.
check_pe_arch() {
    local file="$1" want="$2" pe_off machine
    pe_off="$(od -An -tu4 -j60 -N4 "$file" | tr -d ' ')"
    machine="$(od -An -tx1 -j"$((pe_off + 4))" -N2 "$file" | tr -d ' ')"
    if [ "$machine" != "$want" ]; then
        die "$file has PE machine 0x$machine, expected 0x$want"
    fi
}

check_elf_arch() {
    local file="$1" want="$2" machine
    machine="$(od -An -tx1 -j18 -N2 "$file" | tr -d ' ')"
    if [ "$machine" != "$want" ]; then
        die "$file has ELF e_machine 0x$machine, expected 0x$want"
    fi
}

for arch in amd64 arm64; do
    if [ "$arch" = "amd64" ]; then
        pe_want="6486"  # 0x8664 (AMD64)
        elf_want="3e00" # 0x003e (EM_X86_64)
    else
        pe_want="64aa"  # 0xaa64 (ARM64)
        elf_want="b700" # 0x00b7 (EM_AARCH64)
    fi
    for exe in skrog.exe skrogw.exe skrogtray.exe; do
        check_pe_arch "$work/stage/$arch/$exe" "$pe_want"
    done
    check_elf_arch "$work/stage/$arch/skrog-relay" "$elf_want"

    # Populate the rest of the release layout (matching .github/workflows/release.yml).
    cp "$repo_root/LICENSE" "$repo_root/README.md" "$work/stage/$arch/"
    mkdir -p "$work/stage/$arch/completions"
    cp "$repo_root/completions/skrog.bash" "$repo_root/completions/skrog.ps1" "$work/stage/$arch/completions/"
    chmod 0755 "$work/stage/$arch" "$work/stage/$arch/completions" \
        "$work/stage/$arch/skrog.exe" "$work/stage/$arch/skrogw.exe" \
        "$work/stage/$arch/skrogtray.exe" "$work/stage/$arch/skrog-relay"
    chmod 0644 "$work/stage/$arch/LICENSE" "$work/stage/$arch/README.md" \
        "$work/stage/$arch/completions/skrog.bash" "$work/stage/$arch/completions/skrog.ps1"
done

tools_image="skrog-release-tools:local"
echo "==> building packaging tools image ($tools_image)"
docker build -q -f "$here/build-release.Dockerfile" -t "$tools_image" "$here" >/dev/null

if [ -n "$sign_pfx" ]; then
    echo "==> signing, packaging ZIPs and MSIs (signed with Authenticode SHA-256)"
else
    echo "==> packaging ZIPs and MSIs (unsigned — pass --sign-pfx and --sign-pass-file to sign)"
fi

tools_mounts=(
    -v "$work/stage:/stage"
    -v "$work/out:/out"
    -v "$here/skrog.wxs:/wxs/skrog.wxs:ro"
    -v "$repo_root/assets/icons/skrog.ico:/wxs/skrog.ico:ro"
)
if [ -n "$sign_pfx" ]; then
    tools_mounts+=(
        -v "$sign_pfx:/sign/cert.pfx:ro"
        -v "$sign_pass_file:/sign/pass:ro"
    )
fi

docker run --rm \
    "${tools_mounts[@]}" \
    -e "VERSION=$version" \
    -e "MSI_VERSION=$msi_version" \
    -e "REPO_URL=$repo_url" \
    -e "EPOCH=$epoch" \
    -e "FAKETIME_TS=$faketime_ts" \
    -e "PRODUCT_CODE_AMD64=$product_code_amd64" \
    -e "PRODUCT_CODE_ARM64=$product_code_arm64" \
    -e "PACKAGE_CODE_AMD64=$package_code_amd64" \
    -e "PACKAGE_CODE_ARM64=$package_code_arm64" \
    -e "DO_SIGN=$([ -n "$sign_pfx" ] && echo 1 || echo 0)" \
    -e "TIMESTAMP_URL=$timestamp_url" \
    -e "HOST_UID=$(id -u)" \
    -e "HOST_GID=$(id -g)" \
    "$tools_image" \
    bash -euo pipefail -c '
        ca_bundle=""
        if [ "$DO_SIGN" = "1" ]; then
            # Combine the system CA bundle with the public certificates inside
            # the PFX so verification works for public, internal-CA and
            # self-signed certificates alike. The password is read only from
            # the mounted file and never appears on a command line or in logs.
            ca_bundle="/tmp/verify-ca.pem"
            cp /etc/ssl/certs/ca-certificates.crt "$ca_bundle"
            openssl pkcs12 -in /sign/cert.pfx -passin file:/sign/pass -nokeys >> "$ca_bundle" 2>/dev/null
        fi

        sign_and_verify() {
            local file="$1" extra_flag="${2:-}"
            local tmp="${file}.signed"
            local cmd=(osslsigncode sign
                -pkcs12 /sign/cert.pfx
                -readpass /sign/pass
                -h sha256
                -n "Skrog"
                -i "$REPO_URL"
            )
            if [ -n "$extra_flag" ]; then
                cmd+=("$extra_flag")
            fi
            if [ -n "$TIMESTAMP_URL" ]; then
                cmd+=(-ts "$TIMESTAMP_URL")
            fi
            cmd+=(-in "$file" -out "$tmp")
            "${cmd[@]}" >/dev/null
            mv "$tmp" "$file"
            osslsigncode verify -CAfile "$ca_bundle" -in "$file" >/dev/null
            echo "    signed & verified $(basename "$file")"
        }

        if [ "$DO_SIGN" = "1" ]; then
            for arch in amd64 arm64; do
                for exe in skrog.exe skrogw.exe skrogtray.exe; do
                    sign_and_verify "/stage/$arch/$exe"
                done
            done
        fi

        # Normalize timestamps across every staged file so ZIP and CAB entries
        # are deterministic.
        find /stage -exec touch -h -d "@$EPOCH" {} +
        touch -h -d "@$EPOCH" /tmp/env.idt 2>/dev/null || true

        # Populate the Environment table via msibuild rather than wixl:
        # wixl 0.106 inverts Permanent (emitting "=PATH" instead of "=-PATH")
        # and writes a random UUID into the MSI string pool.
        printf "Environment\tName\tValue\tComponent_\r\ns72\tl64\tL255\ts72\r\nEnvironment\tEnvironment\r\nSkrogPath\t=-PATH\t[~];[INSTALLDIR]\tPathComponent\r\n" > /tmp/Environment.idt

        # Populate CustomAction via msibuild rather than wixl: wixl 0.106 does
        # not support Directory on <CustomAction> and mis-sequences
        # Before="InstallValidate" before FindRelatedProducts/CostFinalize.
        # Type 98 = Exe (2) + Directory (32) + Continue/ignore return (64),
        # immediate (runs as the user, never elevated), working dir INSTALLDIR.
        printf "Action\tType\tSource\tTarget\tExtendedType\r\ns72\ti2\tS72\tS255\tI4\r\nCustomAction\tAction\r\nInstallerStop\t98\tINSTALLDIR\t\"[INSTALLDIR]skrogw.exe\" --installer stop\t\r\nInstallerRemove\t98\tINSTALLDIR\t\"[INSTALLDIR]skrogw.exe\" --installer remove\t\r\nInstallerStart\t98\tINSTALLDIR\t\"[INSTALLDIR]skrogw.exe\" --installer start\t\r\n" > /tmp/CustomAction.idt

        for arch in amd64 arm64; do
            zip_out="/out/skrog_${VERSION}_windows_${arch}.zip"
            (
                cd "/stage/$arch"
                find . -mindepth 1 | sed "s|^\./||" | LC_ALL=C sort \
                    | TZ=UTC zip -X -q -@ "$zip_out"
            )
            echo "    wrote $(basename "$zip_out")"

            if [ "$arch" = "amd64" ]; then
                prod_code="$PRODUCT_CODE_AMD64"
                pkg_code="$PACKAGE_CODE_AMD64"
                msi_tpl="x64;1033"
            else
                prod_code="$PRODUCT_CODE_ARM64"
                pkg_code="$PACKAGE_CODE_ARM64"
                # wixl 0.106 does not accept "-a arm64", so compile with 64-bit
                # components (-a x64, InstallerVersion=500) and set the MSI
                # Summary Information Template to Arm64;1033 via msibuild below.
                msi_tpl="Arm64;1033"
            fi

            msi_out="/out/skrog_${VERSION}_windows_${arch}.msi"
            TZ=UTC faketime -f "$FAKETIME_TS" wixl -a x64 \
                -D "ProductCode=$prod_code" \
                -D "ProductVersion=$MSI_VERSION" \
                -D "DisplayVersion=$VERSION" \
                -D "Arch=$arch" \
                -D "RepoURL=$REPO_URL" \
                -D "StageDir=/stage/$arch" \
                -D "IconFile=/wxs/skrog.ico" \
                -o "$msi_out" /wxs/skrog.wxs

            TZ=UTC faketime -f "$FAKETIME_TS" msibuild "$msi_out" -i /tmp/Environment.idt
            TZ=UTC faketime -f "$FAKETIME_TS" msibuild "$msi_out" -i /tmp/CustomAction.idt
            msiinfo export "$msi_out" InstallExecuteSequence > /tmp/InstallExecuteSequence.idt
            printf "InstallerStop\tNOT REMOVE\t1350\r\nInstallerRemove\tREMOVE=\"ALL\" AND NOT UPGRADINGPRODUCTCODE\t1360\r\nRemoveEnvironmentStrings\t\t3300\r\nWriteEnvironmentStrings\t\t5200\r\nInstallerStart\tNOT REMOVE\t6700\r\n" >> /tmp/InstallExecuteSequence.idt
            TZ=UTC faketime -f "$FAKETIME_TS" msibuild "$msi_out" -i /tmp/InstallExecuteSequence.idt
            TZ=UTC faketime -f "$FAKETIME_TS" msibuild "$msi_out" -s "Skrog" "Skrog" "$msi_tpl" "{$pkg_code}"

            if [ "$DO_SIGN" = "1" ]; then
                sign_and_verify "$msi_out" "-add-msi-dse"
            fi
            echo "    wrote $(basename "$msi_out")"
        done

        chown -R "$HOST_UID:$HOST_GID" /out
    '

if [ -n "$rootfs_dir" ]; then
    cp "$work/bundles/"*.zip "$work/out/"
fi

echo "==> writing SHA256SUMS"
(
    cd "$work/out"
    LC_ALL=C find . -maxdepth 1 -type f ! -name 'SHA256SUMS' -printf '%f\n' \
        | LC_ALL=C sort \
        | xargs sha256sum > SHA256SUMS
    sha256sum -c SHA256SUMS
)

cp "$work/out/"* "$out_dir/"

echo "==> release artifacts in $out_dir:"
ls -la "$out_dir"
if [ -z "$sign_pfx" ]; then
    echo "NOTE: binaries and MSIs are UNSIGNED."
fi
echo "OK"
