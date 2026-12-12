# luci-app-lin-device-access · 设备上网审批

适用于使用 firewall4 / nftables 的 OpenWrt。在 LuCI 的 **管控 → 设备上网审批** 中按设备 MAC 地址管理上网权限。

## 本地交互演示

下载 HTML 文件后用浏览器打开即可试用新版界面。演示页使用模拟设备，配置保存在当前浏览器中。[下载演示文件](docs/device-access-preview.html)

## LuCI 插件功能

- **设备列表** 按 MAC 合并 DHCP 静态绑定、有效租约、路由器检测到的设备和已配置的设备。手动主机名显示在上方，静态绑定名称显示在下方。不同 IP 分行显示。支持按主机名、MAC、IP 或 Wi-Fi 搜索。
- **联网设置** 支持单台或批量选择 **默认、联网、禁网**。新发现和新添加的设备初始选择默认，随全局模式显示为 **默认（联网）** 或 **默认（禁网）**。手动选择默认后，插件会保存该设备记录。选择联网或禁网后，设备使用自己的设置。
- **删除设备** 可移除手动添加或配置过的设备记录。路由器仍能发现的设备会继续显示，并恢复默认模式。DHCP 静态绑定需在 LuCI 的 DHCP 静态租约页面删除。
- **保留局域网访问**。受限设备仍可获取 IP 地址，并按现有防火墙规则访问 LAN 设备和路由器的 LuCI 管理页。

## 保存与应用

- 列表即时预览编辑结果。**保存** 将修改按顺序写入路由器草稿，刷新页面后仍显示草稿。右上角的 **保存待应用** 角标显示已保存的步骤数，点击可预览变更。弹窗中的 **应用** 只提交已保存的草稿。
- **保存并应用** 会同时提交已保存的草稿和本页新编辑。插件按顺序合并操作，一次应用最终配置。应用期间页面锁定并显示进度，配置出错时插件会尝试回滚并报告结果。
- **重置** 恢复到当前生效的配置。已有草稿时，确认重置会一并撤销草稿和本页编辑。
- 展开 **日志** 可查看、刷新或清空路由器本地日志。**全局设置 → 设置** 可调整连接状态和日志的刷新间隔、日志保留天数及大小上限。配置和草稿存放在 `/etc/config/device_access`，运行日志存放在 `/etc/device-access/events.log`。

## 工作原理

nftables 在 `prerouting` 的 `raw` 优先级检查来源 MAC 和目的路由，先于 Nikki、OpenClash、HomeProxy 等常见透明代理规则限制上网流量。LAN 内部流量保留原有防火墙策略，端口转发另行检查。日常规则更新直接应用到 nftables，无需重启代理服务。通过审批的流量仍按原有代理和 mwan3 策略处理。

## 安装

从 GitHub Releases 下载与固件匹配的安装包，上传到路由器后安装。测试版本可从构建记录的 Artifacts 下载并解压。[正式版本](https://github.com/jw10126121/luci-app-lin-device-access/releases) · [构建记录](https://github.com/jw10126121/luci-app-lin-device-access/actions/workflows/build-openwrt.yml)

| 固件 | 安装命令 |
| --- | --- |
| OpenWrt 24.10.x | `opkg install ./luci-app-lin-device-access_*.ipk` |
| OpenWrt 25.12.x | `apk add --allow-untrusted ./luci-app-lin-device-access-*.apk` |

进入 **管控 → 设备上网审批**。首次安装时审批关闭，未设置规则的设备默认允许联网。启用审批并配置设备规则后，点击 **保存并应用**。需要默认禁止联网时，可先为要放行的设备设置规则。

路由器可通过 HTTPS 访问 GitHub 时，可在 **全局设置 → 插件更新** 中检查最新正式版本。点击 **安装更新** 后，插件会根据包管理器选择安装包，校验 SHA-256 后升级。

## 构建与发布

推送到 `main` 或手动运行工作流后，GitHub Actions 使用 OpenWrt 24.10.8 和 25.12.6 SDK 分别构建 IPK 和 APK。构建成功后，可在该次运行的 **Artifacts** 下载对应制品和 `SHA256SUMS`。[查看构建记录](https://github.com/jw10126121/luci-app-lin-device-access/actions/workflows/build-openwrt.yml)

推送与 `Makefile` 版本一致的 `v<PKG_VERSION>-r<PKG_RELEASE>` 标签后，工作流会准备 Release 草稿。完成安装、功能及升级测试后，由维护者手动发布。

## 注意事项

- 局域网放行只覆盖 firewall4 的 `lan` 区域。访问 LAN 设备时使用其内网 IP。LuCI 使用路由器的 LAN IP 和 uHTTPd 监听端口。原有防火墙和 AP 隔离仍生效，`guest` 区域在审批启用时仍受上网限制。
- 从带定时功能的旧版升级后，请重新载入页面并点击 **保存并应用**，用三种联网设置替换原有定时规则。升级前已保存的设备联网设置仍有效。
- 审批启用期间会暂停 firewall4 流量分载，转发吞吐量可能下降。设备更换 Wi-Fi 私有 MAC 后，需要更新名单。
- 升级后如页面提示更新规则，点击一次 **保存并应用**。迁移时若需要清理插件生成的旧版 Nikki 规则，可能重启一次 Nikki。卸载前先停用审批并应用。

## 许可证

本项目使用 Apache-2.0 许可证。工具栏中的 Lucide 图标使用 ISC 许可证。[LICENSE](LICENSE) · [NOTICE](NOTICE)
