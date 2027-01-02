#!/usr/bin/env bash
# Run on the same x86_64 Linux runner as the SDK build.
set -euo pipefail
version=$1
case "$version" in
    24.10.8) checksum=6c94190246a54088e3984fc0c4cbbb518972abb2b10a28e30a0c41554eea8b9d ;;
    25.12.6) checksum=55e52bb34de582a1ebe56bd50f94ff54ac7c77f5bca9cae807656d1930456da4 ;;
    *) exit 2 ;;
esac

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
root=$work/openwrt
mkdir "$root"
url="https://downloads.openwrt.org/releases/$version/targets/x86/64/openwrt-$version-x86-64-rootfs.tar.gz"
curl -fsSL --http1.1 --retry 3 --retry-all-errors --connect-timeout 15 --max-time 120 "$url" -o "$work/rootfs.tar.gz"
printf '%s  %s\n' "$checksum" "$work/rootfs.tar.gz" | sha256sum -c -
tar -xzf "$work/rootfs.tar.gz" -C "$root"
mkdir -p "$root/tmp/run" "$root/tmp/.uci"

# Use the release's musl loader and modules while retaining access to Node's
# temporary test fixtures. Fail early if any required module is missing.
cat > "$work/ucode" <<EOF
#!/bin/sh
exec "$root/lib/libc.so" --library-path "$root/lib:$root/usr/lib" "$root/usr/bin/ucode" -L "$root/usr/lib/ucode/*.so" "\$@"
EOF
chmod +x "$work/ucode"
export PATH="$work:$PATH"
ucode -e 'import "fs"; import "uci";'
for script in root/usr/libexec/*.uc; do
    ucode -c -o "$work/check.uc" "$script"
done
node --test tests/*.test.cjs

# Execute the actual helper and nft binary inside a disposable network namespace.
cp root/usr/libexec/device-access-{firewall,policy.uc,traffic,traffic.uc} "$root/usr/libexec/"
sudo unshare --net chroot "$root" /bin/sh -e <<'OPENWRT'
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
touch /dev/null
cat >/etc/config/device_access <<'UCI'
config policy 'main'
    option enabled '1'
    option backend 'nft'
    option mode 'allow'
    list whitelist '02:00:00:00:00:01'
UCI
printf "config uhttpd 'main'\n list listen_http '0.0.0.0:80'\n" >/etc/config/uhttpd
echo '{"zones":[{"name":"lan","match_devices":["br-lan"]},{"name":"guest","match_devices":["br-guest"]}]}' >/var/run/fw4.state
nft add table inet fw4
# A reload only marks statistics for review. The switch preflight must leave
# the live rules untouched, and stopping must also consume the reload marker.
/usr/libexec/device-access-traffic
test -f /var/run/device-access-traffic.reload
ucode /usr/libexec/device-access-traffic.uc check
if nft list table inet device_access_traffic >/dev/null 2>&1; then exit 1; fi
nft add table inet device_access_traffic
ucode /usr/libexec/device-access-traffic.uc stop
test ! -e /var/run/device-access-traffic.reload
test ! -e /var/run/device-access-traffic.batch
test ! -e /var/run/device-access-traffic.output
tables=$(nft list tables inet)
if echo "$tables" | grep -qx 'table inet device_access_traffic'; then exit 1; fi
ucode /usr/libexec/device-access-traffic.uc stop
helper=/usr/libexec/device-access-firewall
"$helper" preflight
first=$("$helper" update)
[ "$first" = changed ]
"$helper" check
attempt=0
while [ "$attempt" -lt 100 ]; do
    attempt=$((attempt + 1))
    "$helper" check
done
second=$("$helper" update)
[ -z "$second" ]
sed -i 's/:80/:8080/' /etc/config/uhttpd
if "$helper" check; then exit 1; fi
"$helper" update
nft -n list chain inet device_access limited | grep -q 'dport 8080'
nft delete table inet device_access
status=0
"$helper" check || status=$?
[ "$status" = 10 ]
"$helper" upgrade
"$helper" check
rm -f /var/run/device-access.rules
status=0
"$helper" check || status=$?
[ "$status" = 12 ]
"$helper" update
"$helper" check
OPENWRT
