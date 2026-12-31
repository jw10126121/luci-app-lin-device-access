#!/usr/bin/env bash
set -euo pipefail

package=luci-app-lin-device-access
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
dependencies_only=0
if [[ ${1:-} == --dependencies ]]; then
    shift
    dependencies_only=1
fi
if (( $# == 0 )); then
    set -- 24.10.8 25.12.6
fi

for version in "$@"; do
    case "$version" in
        24.10.8|25.12.6) ;;
        *) printf 'Unsupported SDK version: %s\n' "$version" >&2; exit 2 ;;
    esac
done

if [[ "$(uname -s)" != Linux || "$(uname -m)" != x86_64 ]]; then
    printf 'The OpenWrt SDK used here requires x86_64 Linux.\n' >&2
    exit 2
fi

# Install the SDK prerequisites with apt, then run the build as a regular user.
if (( EUID == 0 )); then
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        aria2 build-essential bzip2 ca-certificates curl file gawk gettext git libncurses-dev \
        libssl-dev pkg-config python3 python3-setuptools rsync time unzip wget zlib1g-dev zstd
    if (( dependencies_only )); then exit 0; fi
    workspace="$(mktemp -d)"
    trap 'rm -rf "$workspace"' EXIT
    cp -R "$repo/Makefile" "$repo/LICENSE" "$repo/NOTICE" "$repo/htdocs" "$repo/root" "$repo/scripts" "$workspace/"
    chown -R nobody "$workspace"
    runuser -u nobody -- env HOME="$workspace" \
        bash "$workspace/scripts/build-openwrt.sh" "$@"
    mkdir -p "$repo/dist"
    cp -R "$workspace/dist/." "$repo/dist"
    exit
fi

build_package() (
    version="$1"
    extension="$2"
    output="$repo/dist/openwrt-$version"
    target="releases/$version/targets/x86/64"
    url="https://downloads.openwrt.org/$target"
    temp="$(mktemp -d)"
    trap 'rm -rf "$temp"' EXIT

    cd "$temp"
    cache="$HOME/.cache/device-access-sdk"
    mkdir -p "$cache"
    curl -fsSL --http1.1 --retry 3 --retry-all-errors --connect-timeout 15 --max-time 45 "$url/sha256sums" -o sha256sums
    archive="$(awk -v version="$version" '
        { name = substr($2, 2) }
        index(name, "openwrt-sdk-" version "-x86-64_") == 1 && name ~ /\.Linux-x86_64\.tar\.zst$/ {
            print name
            exit
        }
    ' sha256sums)"
    if [[ -z "$archive" ]]; then
        printf 'The OpenWrt %s SDK was not found in sha256sums.\n' "$version" >&2
        exit 1
    fi
    digest="$(awk -v name="*$archive" '$2 == name { print $1 }' sha256sums)"
    if [[ ! "$digest" =~ ^[0-9a-f]{64}$ ]]; then
        echo "Invalid SDK checksum for $archive" >&2
        exit 1
    fi
    verify_archive() {
        printf '%s  %s\n' "$digest" "$1" | sha256sum -c -
    }
    if [[ ! -s "$cache/$archive" ]] || ! verify_archive "$cache/$archive"; then
        echo "Downloading SDK $version (12 minute limit)"
        timeout 12m aria2c --continue=true --file-allocation=none --max-connection-per-server=4 \
            --split=4 --connect-timeout=15 --timeout=45 --max-tries=5 --retry-wait=5 \
            --show-console-readout=false --summary-interval=30 --out="$archive" \
            "$url/$archive" "https://mirrors.tuna.tsinghua.edu.cn/openwrt/$target/$archive"
        verify_archive "$archive"
        mv "$archive" "$cache/$archive"
    fi
    echo "SDK verified after $SECONDS seconds"
    tar --zstd -xf "$cache/$archive"
    cd "${archive%.tar.zst}"

    pkg_dir="package/$package"
    mkdir -p "$pkg_dir"
    cp -a "$repo/Makefile" "$repo/LICENSE" "$repo/NOTICE" "$repo/htdocs" "$repo/root" "$pkg_dir/"
    find "$pkg_dir/htdocs" "$pkg_dir/root" -type f -name .DS_Store -delete

    # Keep the SDK's feed revisions. The release-tagged base feed can use a shallow clone.
    awk '
        $1 == "src-git-full" && $2 == "base" && $3 ~ /;v[0-9]/ { $1 = "src-git" }
        $2 ~ /^(base|packages|luci)$/ || $3 == "base"
    ' feeds.conf.default > feeds.conf
    ./scripts/feeds update -a
    ./scripts/feeds install luci-base rpcd-mod-luci flock curl

    cat > .config <<EOF
CONFIG_TARGET_x86=y
CONFIG_TARGET_x86_64=y
CONFIG_ALL_NONSHARED=n
CONFIG_ALL_KMODS=n
CONFIG_ALL=n
CONFIG_PACKAGE_${package}=m
EOF
    make defconfig
    grep -Fx "CONFIG_PACKAGE_${package}=m" .config
    # Older GNU Make jobservers can fail in the SDK's recursive Lua build.
    make -j1 "package/$package/compile" V=s

    mapfile -t artifacts < <(find bin/packages -type f -name "${package}[-_]*.$extension")
    if (( ${#artifacts[@]} != 1 )); then
        printf 'Expected one %s package, found %s.\n' "$extension" "${#artifacts[@]}" >&2
        exit 1
    fi
    if [[ "$extension" == ipk ]]; then
        tar -xOzf "${artifacts[0]}" ./control.tar.gz | tar -xOzf - ./control > "$temp/ipk-control"
        grep -Fx "Package: $package" "$temp/ipk-control"
    fi
    mkdir -p "$output"
    install -m 0644 "${artifacts[0]}" "$output/"
    apk_host="$PWD/staging_dir/host/bin/apk"
    cd "$output"
    filename="${artifacts[0]##*/}"
    sha256sum "$filename" > SHA256SUMS
    if [[ "$extension" == apk ]]; then
        "$apk_host" mkndx --allow-untrusted -o device-access-packages.adb "$filename"
        sha256sum device-access-packages.adb >> SHA256SUMS
    fi
    printf 'Built %s/%s\n' "$output" "$filename"
)

for version in "$@"; do
    case "$version" in
        24.10.8) build_package "$version" ipk ;;
        25.12.6) build_package "$version" apk ;;
    esac
done
