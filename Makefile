include $(TOPDIR)/rules.mk

LUCI_TITLE:=联网控制
LUCI_URL:=https://github.com/jw10126121/luci-app-lin-device-access
LUCI_DEPENDS:=+luci-base +rpcd-mod-luci +firewall4 +flock +jshn +curl +ca-bundle
LUCI_PKGARCH:=all
# The SDK's CSSTidy strips the device list's container queries.
LUCI_MINIFY_CSS:=0
PKG_VERSION:=1.0.2
PKG_RELEASE:=3
PKG_LICENSE:=Apache-2.0 ISC
PKG_LICENSE_FILES:=LICENSE NOTICE

define Build/Prepare/luci-app-lin-device-access
	$(INSTALL_DIR) $(PKG_BUILD_DIR)/root/usr/share/doc/luci-app-lin-device-access
	$(INSTALL_DATA) ./LICENSE ./NOTICE $(PKG_BUILD_DIR)/root/usr/share/doc/luci-app-lin-device-access/
endef

define Package/luci-app-lin-device-access/conffiles
/etc/config/device_access
endef

define Package/luci-app-lin-device-access/postinst
[ -n "$${IPKG_INSTROOT}" ] || {
	/etc/init.d/device_access enable
	/etc/init.d/device_access start
	/usr/libexec/rpcd/device_access installed '$(PKG_VERSION)-r$(PKG_RELEASE)'
	/usr/libexec/rpcd/device_access upgrade || logger -t device_access '联网控制规则未能自动更新，请在 LuCI 检查设置并点击「保存并应用」。'
	if [ "$$(uci -q get firewall.device_access_traffic.path)" = /usr/libexec/device-access-traffic ]; then
		/usr/libexec/device-access-traffic
	fi
	rm -f /tmp/luci-indexcache.*
	rm -rf /tmp/luci-modulecache/
	/etc/init.d/rpcd reload 2>/dev/null
	exit 0
}
endef

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
