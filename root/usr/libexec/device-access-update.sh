# Sourced by the device_access RPC. All URLs are confined to this project's releases.
update_package=luci-app-lin-device-access
update_repo=jw10126121/luci-app-lin-device-access
update_api="https://api.github.com/repos/$update_repo"
update_releases="https://github.com/$update_repo/releases"
update_index=device-access-packages.adb

github_request() {
	curl -q -sS --proto '=https' --proto-redir '=https' \
		-H 'X-GitHub-Api-Version: 2022-11-28' "$@"
}

update_version_valid() {
	[ "${#1}" -le 48 ] || return 1
	case "$1" in *'
'*) return 1 ;; esac
	printf '%s\n' "$1" | LC_ALL=C grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+-r[0-9]+$'
}

detect_update_format() {
	if command -v apk >/dev/null; then update_format=apk
	elif command -v opkg >/dev/null; then update_format=ipk
	else return 1; fi
}

read_installed_version() {
	case "$update_format" in
		apk)
			apk --no-network --repositories-file /dev/null info -ev "$update_package" 2>/dev/null |
				sed -n "s/^$update_package-//p"
			;;
		ipk)
			opkg status "$update_package" 2>/dev/null |
				awk '$1 == "Version:" { version = $2 }
				     $1 == "Status:" && $NF == "installed" { print version; exit }'
			;;
	esac
}

newer_release() {
	local order
	latest_version="$1"
	release_url="$update_releases/tag/v$latest_version"
	case "$update_format" in
		apk)
			order="$(apk version -t "$latest_version" "$installed_version")" || fail '无法比较 APK 版本'
			[ "$order" = '>' ] || return 1
			update_filename="$update_package-$latest_version.apk"
			;;
		ipk)
			opkg compare-versions "$latest_version" '>>' "$installed_version" || return 1
			update_filename="${update_package}_${latest_version}_all.ipk"
			;;
	esac
}

release_checksum() {
	awk -v name="$1" '$2 == name {
		if (NF != 2 || length($1) != 64 || $1 ~ /[^0-9a-f]/ || found++) exit 1
		print $1
	} END { if (!found) exit 1 }' "$update_dir/SHA256SUMS"
}

read_public_release() {
	local redirect version
	redirect="$(github_request -I --connect-timeout 3 --max-time 5 -o /dev/null \
		-w '%{redirect_url}' "$update_releases/latest")" || return 1
	case "$redirect" in
		"$update_releases/tag/v"*) version="${redirect#"$update_releases/tag/v"}" ;;
		*) return 1 ;;
	esac
	update_version_valid "$version" || return 1
	newer_release "$version" || return 0
	github_request -fL --connect-timeout 3 --max-time 6 --max-filesize 4096 \
		-o "$update_dir/SHA256SUMS" "$update_releases/download/v$version/SHA256SUMS" || return 1
	package_sha="$(release_checksum "$update_filename")" || fail '发布校验清单缺少有效的安装包 SHA-256'
	if [ "$update_format" = apk ]; then
		index_sha="$(release_checksum "$update_index")" || fail '发布校验清单缺少有效的 APK 索引 SHA-256'
	fi
	update_available=1
}

read_latest_release() {
	local http tag_name keys key name digest asset_state asset_id prerelease draft
	command -v curl >/dev/null || fail '路由器缺少 curl，无法检查更新'
	detect_update_format || fail '未找到支持的包管理器'

	installed_version="$(read_installed_version)"
	[ -n "$installed_version" ] || fail '无法读取联网控制的已安装版本'
	update_available=0 update_note='' package_id='' index_id=''
	read_public_release && return 0
	latest_version=''
	http="$(github_request --connect-timeout 4 --max-time 8 --max-filesize 262144 \
		-H 'Accept: application/vnd.github+json' \
		-w '%{http_code}' -o "$update_dir/release.json" "$update_api/releases/latest")" ||
		fail '无法连接 GitHub 检查更新，请检查路由器的网络连接'
	case "$http" in
		200) ;;
		404)
			update_note='暂无可用的公开正式版本。'
			return 0
			;;
		403|429) fail "无法读取公开发布信息，GitHub API 拒绝查询（HTTP $http）。请稍后重试或从 GitHub Releases 手动安装" ;;
		*) fail "GitHub 版本查询失败（HTTP $http）" ;;
	esac
	json_load_file "$update_dir/release.json" || fail '无法解析 GitHub 发布信息'
	json_get_vars tag_name prerelease draft
	[ "$prerelease" = 0 ] && [ "$draft" = 0 ] || fail 'GitHub 未返回正式发布版本'
	if [ "${tag_name#v}" = "$tag_name" ] || ! update_version_valid "${tag_name#v}"; then
		fail 'GitHub 发布标签格式无效'
	fi
	newer_release "${tag_name#v}" || return 0

	package_sha='' index_sha=''
	if ! json_select assets || ! json_get_keys keys; then
		fail 'GitHub 发布缺少安装包'
	fi
	for key in $keys; do
		json_select "$key" || continue
		json_get_var name name
		json_get_var digest digest
		json_get_var asset_state state
		json_get_var asset_id id
		json_select ..
		[ "$asset_state" = uploaded ] || continue
		case "$asset_id" in ''|0|*[!0-9]*) continue ;; esac
		case "$digest" in sha256:*) ;; *) continue ;; esac
		digest="${digest#sha256:}"
		[ "${#digest}" -eq 64 ] || continue
		case "$digest" in *[!0-9a-f]*) continue ;; esac
		case "$name" in
			"$update_filename") package_sha="$digest" package_id="$asset_id" ;;
			"$update_index") index_sha="$digest" index_id="$asset_id" ;;
		esac
	done
	if [ -z "$package_sha" ] || { [ "$update_format" = apk ] && [ -z "$index_sha" ]; }; then
		update_note='最新发布缺少适用于本机的更新文件或 SHA-256 校验值。'
		return 0
	fi
	update_available=1
}

check_update() (
	local update_dir
	umask 077
	update_dir="$(mktemp -d /tmp/device-access-release.XXXXXX)" || fail '无法创建更新查询目录'
	trap 'rm -rf "$update_dir"' EXIT
	read_latest_release
	json_init
	json_add_boolean ok 1
	json_add_string installed "$installed_version"
	json_add_string format "$update_format"
	json_add_boolean available "$update_available"
	if [ -n "$latest_version" ]; then
		json_add_string latest "$latest_version"
		json_add_string release_url "$release_url"
	fi
	if [ -n "$update_note" ]; then json_add_string note "$update_note"; fi
	json_dump
)

download_update_file() {
	local name="$1" digest="$2" id="$3" url
	url="$update_releases/download/v$latest_version/$name"
	if [ -n "$id" ]; then url="$update_api/releases/assets/$id"; fi
	github_request -fL --connect-timeout 8 --max-time 60 --max-filesize 2097152 \
		-H 'Accept: application/octet-stream' -o "$update_dir/$name" "$url" ||
		fail "无法下载更新文件 $name"
	(
		cd "$update_dir" && printf '%s  %s\n' "$digest" "$name" | sha256sum -c -
	) >&2 || fail "更新文件 $name 的 SHA-256 校验失败"
}

install_update() {
	case "$update_format" in
		apk)
			# The isolated, SHA-256-verified index gives only this package to apk.
			# Using its name avoids a permanent local-file hash pin in apk world.
			printf 'ndx %s/%s\n' "$update_dir" "$update_index" > "$update_dir/repositories" &&
				apk --no-network --repositories-file "$update_dir/repositories" \
					--allow-untrusted add --upgrade "$update_package"
			;;
		ipk)
			opkg install "$update_dir/$update_filename"
			;;
	esac
}

run_update() {
	local update_dir config=/etc/config/device_access config_backup install_status=0
	update_dir="$(mktemp -d /tmp/device-access-install.XXXXXX)" || fail '无法创建更新目录'
	trap 'rm -rf "$update_dir"' EXIT
	step=0 total_steps=4
	next_step '检查 GitHub 发布版本'
	read_latest_release
	[ "$requested_version" = "$latest_version" ] || fail '可用版本已变更，请重新检查更新'
	[ "$update_available" = 1 ] || fail "${update_note:-当前版本已是最新版本}"
	check_clean device_access

	next_step '下载并校验安装包'
	download_update_file "$update_filename" "$package_sha" "$package_id"
	if [ "$update_format" = apk ]; then download_update_file "$update_index" "$index_sha" "$index_id"; fi
	check_clean device_access
	# Keep an atomic recovery copy on the same file system as the config.
	config_backup="$(mktemp /etc/config/.device-access-update.XXXXXX)" || fail '无法创建联网控制配置备份'
	if ! cp -p "$config" "$config_backup"; then
		rm -f "$config_backup"
		fail '无法备份联网控制配置'
	fi
	next_step '安装插件更新'
	install_update >"$update_dir/install.log" 2>&1 || install_status=$?

	next_step '恢复联网控制设置并核对已安装版本'
	if cmp -s "$config_backup" "$config"; then
		rm -f "$config_backup"
	elif ! mv -f "$config_backup" "$config"; then
		fail "无法恢复联网控制配置，备份位于 $config_backup"
	fi
	if [ "$install_status" -ne 0 ]; then
		fail "安装未完成。$(tail -c 1500 "$update_dir/install.log")"
	fi
	[ "$(read_installed_version)" = "$requested_version" ] || fail '包管理器未报告预期版本'
	log_event INFO "联网控制已更新至 $requested_version。"
	json_init
	json_add_boolean ok 1
	json_add_string job "$job"
	json_add_string version "$requested_version"
	json_dump
}

start_update() {
	requested_version=''
	json_load "$(cat)" || fail '无效的更新请求'
	json_get_var requested_version version
	update_version_valid "$requested_version" || fail '无效的更新版本'
	flock -n 9 || fail '正在同步或更新，请稍后重试'
	log_action='更新联网控制'
	begin_job run_update '准备更新联网控制' '开始更新联网控制。'
}
