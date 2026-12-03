/*
 * hostapd_log - per-BSS structured logging for hostapd
 *
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "utils/includes.h"
#include "utils/common.h"
#include "utils/wpa_debug.h"
#include "ap_config.h"
#include "hostapd.h"
#include "hostapd_log.h"

#ifndef CONFIG_NATIVE_WINDOWS
#include <syslog.h>
#endif /* CONFIG_NATIVE_WINDOWS */

/* Returns hapd_log_module index, or -1 if str is not a known module name. */
int hostapd_mod_str_to_idx(const char *str)
{
	if (os_strcmp(str, "core") == 0)
		return HAPD_MOD_CORE;
	if (os_strcmp(str, "sta") == 0)
		return HAPD_MOD_STA;
	if (os_strcmp(str, "drv") == 0)
		return HAPD_MOD_DRV;
	if (os_strcmp(str, "hw") == 0)
		return HAPD_MOD_HW;
	if (os_strcmp(str, "mlme") == 0)
		return HAPD_MOD_MLME;
	if (os_strcmp(str, "auth") == 0)
		return HAPD_MOD_AUTH;
	if (os_strcmp(str, "assoc") == 0)
		return HAPD_MOD_ASSOC;
	if (os_strcmp(str, "probe") == 0)
		return HAPD_MOD_PROBE;
	if (os_strcmp(str, "beacon") == 0)
		return HAPD_MOD_BEACON;
	if (os_strcmp(str, "wpa") == 0)
		return HAPD_MOD_WPA;
	if (os_strcmp(str, "ft") == 0)
		return HAPD_MOD_FT;
	if (os_strcmp(str, "preauth") == 0)
		return HAPD_MOD_PREAUTH;
	if (os_strcmp(str, "8021x") == 0)
		return HAPD_MOD_8021X;
	if (os_strcmp(str, "fils") == 0)
		return HAPD_MOD_FILS;
	if (os_strcmp(str, "macsec") == 0)
		return HAPD_MOD_MACSEC;
	if (os_strcmp(str, "dfs") == 0)
		return HAPD_MOD_DFS;
	if (os_strcmp(str, "acs") == 0)
		return HAPD_MOD_ACS;
	if (os_strcmp(str, "wnm") == 0)
		return HAPD_MOD_WNM;
	if (os_strcmp(str, "rrm") == 0)
		return HAPD_MOD_RRM;
	if (os_strcmp(str, "gas") == 0)
		return HAPD_MOD_GAS;
	if (os_strcmp(str, "radius") == 0)
		return HAPD_MOD_RADIUS;
	if (os_strcmp(str, "dpp") == 0)
		return HAPD_MOD_DPP;
	if (os_strcmp(str, "wps") == 0)
		return HAPD_MOD_WPS;
	if (os_strcmp(str, "p2p") == 0)
		return HAPD_MOD_P2P;
	if (os_strcmp(str, "mlo") == 0)
		return HAPD_MOD_MLO;
	if (os_strcmp(str, "vlan") == 0)
		return HAPD_MOD_VLAN;
	if (os_strcmp(str, "wmm") == 0)
		return HAPD_MOD_WMM;
	return -1;
}


const char * hostapd_mod_idx_to_str(int idx)
{
	switch (idx) {
	case HAPD_MOD_CORE:
		return "core";
	case HAPD_MOD_STA:
		return "sta";
	case HAPD_MOD_DRV:
		return "drv";
	case HAPD_MOD_HW:
		return "hw";
	case HAPD_MOD_MLME:
		return "mlme";
	case HAPD_MOD_AUTH:
		return "auth";
	case HAPD_MOD_ASSOC:
		return "assoc";
	case HAPD_MOD_PROBE:
		return "probe";
	case HAPD_MOD_BEACON:
		return "beacon";
	case HAPD_MOD_WPA:
		return "wpa";
	case HAPD_MOD_FT:
		return "ft";
	case HAPD_MOD_PREAUTH:
		return "preauth";
	case HAPD_MOD_8021X:
		return "8021x";
	case HAPD_MOD_FILS:
		return "fils";
	case HAPD_MOD_MACSEC:
		return "macsec";
	case HAPD_MOD_DFS:
		return "dfs";
	case HAPD_MOD_ACS:
		return "acs";
	case HAPD_MOD_WNM:
		return "wnm";
	case HAPD_MOD_RRM:
		return "rrm";
	case HAPD_MOD_GAS:
		return "gas";
	case HAPD_MOD_RADIUS:
		return "radius";
	case HAPD_MOD_DPP:
		return "dpp";
	case HAPD_MOD_WPS:
		return "wps";
	case HAPD_MOD_P2P:
		return "p2p";
	case HAPD_MOD_MLO:
		return "mlo";
	case HAPD_MOD_VLAN:
		return "vlan";
	case HAPD_MOD_WMM:
		return "wmm";
	default:
		return "unknown";
	}
}


/* Returns MSG_* value, or -1 if str is not a known level name. */
int msg_level_str_to_val(const char *str)
{
	if (os_strcmp(str, "excessive") == 0)
		return MSG_EXCESSIVE;
	if (os_strcmp(str, "msgdump") == 0)
		return MSG_MSGDUMP;
	if (os_strcmp(str, "debug") == 0)
		return MSG_DEBUG;
	if (os_strcmp(str, "info") == 0)
		return MSG_INFO;
	if (os_strcmp(str, "warning") == 0)
		return MSG_WARNING;
	if (os_strcmp(str, "error") == 0)
		return MSG_ERROR;
	return -1;
}

const char * msg_dump_val_to_str(int level)
{
	switch (level) {
	case MSG_EXCESSIVE:
		return "excessive";
	case MSG_MSGDUMP:
		return "msgdump";
	case MSG_DEBUG:
		return "debug";
	case MSG_INFO:
		return "info";
	case MSG_WARNING:
		return "warning";
	case MSG_ERROR:
		return "error";
	default:
		return "unknown";
	}
}

static int is_legacy_module(unsigned int module)
{
	/* Power of 2 check: (x & (x-1)) == 0 iff x is a power of 2 */
	return module != 0 && (module & (module - 1)) == 0 && module <= 0x40;
}

/*
 * Map a module argument to a hapd_log_module index.
 *
 * All call sites now pass a HAPD_MOD_* index directly (the legacy
 * HOSTAPD_MODULE_* bitmasks are no longer used here: their values
 * overlap the low HAPD_MOD_* indices - e.g. HOSTAPD_MODULE_WPA
 * (0x08) == HAPD_MOD_BEACON (8) - so the two numbering spaces can't
 * be reliably told apart by value and must not be mixed in this
 * parameter).
 *
 * Keep in sync with hostapd_mod_str_to_idx().
 */
static int module_to_idx(unsigned int module)
{
	if (module < HAPD_MOD_MAX)
		return (int)module;
	return HAPD_MOD_CORE;
}


int hostapd_log_is_enabled(struct hostapd_data *hapd,
				  const u8 *addr,
				  unsigned int module, int level)
{
	int idx;

	if (wpa_debug_level <= level)
		return 1;

	/* Guard against NULL hapd (early init or error path). */
	if (!hapd || !hapd->conf)
		return 1;  /* BSS not yet configured; module mask not available */

	/* Validate level is in range [0, MSG_ERROR]. */
	if (level < 0 || level > MSG_ERROR)
		return 0;

	/* 1. Peer MAC filter - if set, non-matching addr is suppressed.
	 *    BSS-level messages (addr == NULL) bypass the peer filter. */
	if (hapd->log_peer_filter_set && addr &&
	    os_memcmp(hapd->log_peer_addr, addr, ETH_ALEN) != 0)
		return 0;

	/*
	 * 2. Per-module bitmask: each bit position matches a MSG_* level.
	 *    A cleared bit suppresses that level for the module. This mask
	 *    is authoritative - it is intentionally independent of the
	 *    global wpa_debug_level floor, so a module can be opened up to
	 *    MSG_EXCESSIVE/MSG_DEBUG without having to raise verbosity
	 *    globally.
	 */
	idx = module_to_idx(module);
	if (!is_legacy_module(module)) {
		if (!(hapd->log_module_mask[idx] & (1U << (unsigned int)level)))
		return 0;
	}

	return 1;
}


/*
 * Format a message for any module in enum hapd_log_module and emit it
 * to syslog(); there is no stdout output path here.
 *
 * hostapd_logger()/hostapd_logger_cb (hostapd/main.c) only recognise the
 * six legacy HOSTAPD_MODULE_* bitmask modules: every HAPD_MOD_* index
 * outside that set gets no module name (switch falls to default) and is
 * silently dropped by the conf->logger_stdout/logger_syslog bitmask check,
 * since those bitmasks have no bit position for the newer indices. This
 * builds the formatted message using hostapd_mod_idx_to_str(), which
 * covers all HAPD_MOD_* modules, and emits it directly instead.
 *
 * Per-module/per-level mask and peer MAC filtering has already been
 * applied by hostapd_log_is_enabled() by the time this runs; syslog
 * emission below re-checks the level bit directly against
 * hapd->log_module_mask[idx] (the same check LOG_STATUS reports, see
 * hostapd_ctrl_iface_log_status()), rather than against the legacy
 * logger_syslog_level threshold, since hapd may be NULL here.
 */
 static void hostapd_log_module_output(struct hostapd_data *hapd,
						const u8 *addr, int idx, int level,
						const char *txt, int len)
 {
	const char *module_str = hostapd_mod_idx_to_str(idx);
	int maxlen;
	char *format;

	maxlen = len + 100;
	format = os_malloc(maxlen);

	if (!format)
		return;
	 if (hapd && hapd->conf && addr)
		 os_snprintf(format, maxlen, "%s: STA " MACSTR "%s%s: %s",
				 hapd->conf->iface, MAC2STR(addr),
				 module_str ? " " : "", module_str ? module_str : "",
				 txt);
	 else if (hapd && hapd->conf)
		 os_snprintf(format, maxlen, "%s:%s%s: %s",
				 hapd->conf->iface, module_str ? " " : "",
				 module_str ? module_str : "", txt);
	 else if (addr)
		 os_snprintf(format, maxlen, "STA " MACSTR "%s%s: %s",
				 MAC2STR(addr), module_str ? " " : "",
				 module_str ? module_str : "", txt);
	 else
		 os_snprintf(format, maxlen, "%s%s%s",
				 module_str ? module_str : "",
				 module_str ? ": " : "", txt);

	 /*
	  * hostapd_log_is_enabled() already approved this level for this
	  * module via the per-module mask, independent of the global
	  * wpa_debug_level floor; re-check the mask bit here rather than
	  * relying on a stdout-oriented threshold, since hapd may be NULL.
	  */

 #ifndef CONFIG_NATIVE_WINDOWS
	 if (hapd && (hapd->log_module_mask[idx] & (1U << (unsigned int)level))) {
		 int priority;

		 switch (level) {
		 case MSG_EXCESSIVE:
		 case MSG_MSGDUMP:
		 case MSG_DEBUG:
			 priority = LOG_DEBUG;
			 break;
		 case MSG_INFO:
			 priority = LOG_INFO;
			 break;
		 case MSG_WARNING:
		 case MSG_ERROR:
		 default:
			 priority = LOG_WARNING;
			 break;
		 }
		 syslog(priority, "%s", format);
	 }
 #endif /* CONFIG_NATIVE_WINDOWS */


	os_free(format);
 }

static void hostapd_log_process(void *ctx, const u8 *addr, unsigned int module, int level,
		    const char *fmt, ...)
{
	va_list ap;
	char *buf;
	int buflen;
	int len;

	va_start(ap, fmt);
	buflen = vsnprintf(NULL, 0, fmt, ap) + 1;
	va_end(ap);

	buf = os_malloc(buflen);
	if (buf == NULL) {
		wpa_printf(MSG_ERROR, "hostapd_logger: Failed to allocate "
			   "message buffer");
		return;
	}
	va_start(ap, fmt);
	len = vsnprintf(buf, buflen, fmt, ap);
	va_end(ap);
	hostapd_log_module_output(ctx, addr, module, level, buf, len);
	bin_clear_free(buf, buflen);
}



void hostapd_log(struct hostapd_data *hapd, const u8 *addr,
		 unsigned int module, int level,
		 const char *fmt, ...)
{
	char buf[512];
	va_list ap;

	if (!hostapd_log_is_enabled(hapd, addr, module, level))
		return;

	va_start(ap, fmt);
	vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);

	hostapd_log_process(hapd, addr, module_to_idx(module), level,
				  "%s", buf);
}

/*
 * Set per-module log mask for hapd.
 *
 * level == HAPD_LOG_SET_DEFAULT (-1): reset to HAPD_LOG_DEFAULT_MASK
 * level == HAPD_LOG_SET_NONE    (-2): disable all levels (mask = 0x0000)
 * level == HAPD_LOG_SET_ALL     (-3): enable all levels (mask = 0xFFFF)
 * level >= 0:                         set the single bit for that level
 *                                     (additive; call with NONE first to
 *                                      replace rather than extend)
 */
void hostapd_log_set_module(struct hostapd_data *hapd,
                           enum hapd_log_module mod, int level)
{
       if (!hapd || mod >= HAPD_MOD_MAX)
               return;

       if (level == HAPD_LOG_SET_DEFAULT) {
               hapd->log_module_mask[mod] = HAPD_LOG_DEFAULT_MASK;
       } else if (level == HAPD_LOG_SET_NONE) {
               hapd->log_module_mask[mod] = 0x0000u;
       } else if (level == HAPD_LOG_SET_ALL) {
               hapd->log_module_mask[mod] = 0xFFFFu;
       } else if (level >= 0 && level <= MSG_ERROR) {
               hapd->log_module_mask[mod] |= (u16)(1U << (unsigned int)level);
       }
}

unsigned int nl80211_fc_to_hostapd_logs(u16 fc)
{
	switch (WLAN_FC_GET_TYPE(fc)) {
	case WLAN_FC_TYPE_CTRL:
		return HAPD_MOD_DRV;
	case WLAN_FC_TYPE_DATA:
		return HAPD_MOD_STA;
	case WLAN_FC_TYPE_EXT:
		return HAPD_MOD_HW;
	case WLAN_FC_TYPE_MGMT:
	default:
		break;
	}

	switch (WLAN_FC_GET_STYPE(fc)) {
	case WLAN_FC_STYPE_AUTH:
	case WLAN_FC_STYPE_DEAUTH:
		return HAPD_MOD_AUTH;
	case WLAN_FC_STYPE_ASSOC_RESP:
	case WLAN_FC_STYPE_REASSOC_RESP:
	case WLAN_FC_STYPE_DISASSOC:
		return HAPD_MOD_ASSOC;
	case WLAN_FC_STYPE_PROBE_RESP:
		return HAPD_MOD_PROBE;
	case WLAN_FC_STYPE_BEACON:
		return HAPD_MOD_BEACON;
	default:
		return HAPD_MOD_8021X;
	}
}
