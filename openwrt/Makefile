# SPDX-License-Identifier: GPL-2.0
#
# OpenWrt package recipe for serpent (apk, OpenWrt 25.12 and later).
#
# The recipe does not compile Go. The Go binary is built in CI (see
# docs/packaging.md) and staged next to this file as ./serpent by
# `make package`. The package installs ./files/ as is, so every file in
# openwrt/files/ keeps its path and mode.

include $(TOPDIR)/rules.mk

PKG_NAME:=serpent
# SERPENT_VERSION is set on the make command line by the top-level Makefile.
PKG_VERSION:=$(or $(SERPENT_VERSION),0.0.0_git0)
PKG_RELEASE:=1

include $(INCLUDE_DIR)/package.mk

define Package/serpent
  SECTION:=net
  CATEGORY:=Network
  TITLE:=eBPF TCX ingress sensor (detect only)
  URL:=https://github.com/ecan0/serpent-wrt
  DEPENDS:=+ca-bundle +rpcd-mod-ucode +ucode-mod-fs +ucode-mod-uci +ucode-mod-socket
endef

define Package/serpent/description
  serpent is a detect-only eBPF sensor. It attaches a TCX ingress
  program to the router interfaces and writes NDJSON events to
  /tmp/serpent/events.json. It does not block traffic.
endef

define Package/serpent/conffiles
/etc/config/serpent
endef

# rpcd reads ucode plugins and ACL files at start. Reload it, so the ubus
# object "serpent" appears and goes away with the package. An upgrade does
# not restart the service by itself, so restart it here to run the new binary.
define Package/serpent/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
/etc/init.d/rpcd reload
/etc/init.d/serpent enabled && /etc/init.d/serpent restart
exit 0
endef

define Package/serpent/postrm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || /etc/init.d/rpcd reload
exit 0
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./serpent $(PKG_BUILD_DIR)/serpent
endef

define Build/Compile
endef

define Package/serpent/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/serpent $(1)/usr/sbin/serpent
	$(CP) ./files/* $(1)/
endef

$(eval $(call BuildPackage,serpent))
