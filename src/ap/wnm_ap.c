/*
 * hostapd - WNM
 * Copyright (c) 2011-2014, Qualcomm Atheros, Inc.
 *
 * This software may be distributed under the terms of the BSD license.
 * See README for more details.
 */

#include "utils/includes.h"

#include "utils/common.h"
#include "utils/eloop.h"
#include "common/ieee802_11_defs.h"
#include "common/ieee802_11_common.h"
#include "common/wpa_ctrl.h"
#include "common/ocv.h"
#include "ap/hostapd.h"
#include "ap/sta_info.h"
#include "ap/ap_config.h"
#include "ap/ap_drv_ops.h"
#include "ap/wpa_auth.h"
#include "mbo_ap.h"
#include "wnm_ap.h"
#include "neighbor_db.h"
#include "ap/ieee802_11.h"

#define MAX_TFS_IE_LEN  1024

/* TFS Response element: [EID][Length][TFS ID][SubElemID][SubLen][Status] */
#define WNM_TFS_RESP_ELEM_LEN       4  /* Length field value: TFS ID + subelement */
#define WNM_TFS_STATUS_SUBELEM_ID   1
#define WNM_TFS_STATUS_SUBELEM_LEN  1  /* subelement body is just the status byte */
#define WNM_TFS_RESP_ENTRY_LEN      6  /* EID+Length+TFS ID+SubElemID+SubLen+Status */

/* TFS Response action frame prefix: category+action+dialog_token */
#define WNM_TFS_RESP_ACTION_HDR_LEN 3



/* get the TFS IE from driver */
static int ieee80211_11_get_tfs_ie(struct hostapd_data *hapd, const u8 *addr,
				   u8 *buf, u16 *buf_len, enum wnm_oper oper)
{
	wpa_printf(MSG_DEBUG, "%s: TFS get operation %d", __func__, oper);

	return hostapd_drv_wnm_oper(hapd, oper, addr, buf, buf_len);
}


/* set the TFS IE to driver */
static int ieee80211_11_set_tfs_ie(struct hostapd_data *hapd, const u8 *addr,
				   u8 *buf, u16 *buf_len, enum wnm_oper oper)
{
	wpa_printf(MSG_DEBUG, "%s: TFS set operation %d", __func__, oper);

	return hostapd_drv_wnm_oper(hapd, oper, addr, buf, buf_len);
}


/* Build TFS Response IEs from driver's per-rule status results. */
static u16 wnm_tfs_build_resp_ies(const u8 *results, u16 results_len,
				   u8 *buf, u16 buf_size)
{
	u8 *pos = buf;
	const u8 *end = buf + buf_size;
	u16 n_results = results_len / 2;
	u16 i;
	u8 tfs_id, status;

	if (results_len % 2)
		wpa_printf(MSG_DEBUG,
			   "WNM TFS: odd results_len=%u from driver, dropping trailing byte",
			   results_len);

	for (i = 0; i < n_results; i++) {
		tfs_id = results[i * 2];
		status = results[i * 2 + 1];

		if (pos + WNM_TFS_RESP_ENTRY_LEN > end)
			break;
		*pos++ = WLAN_EID_TFS_RESP;         /* EID = 92 */
		*pos++ = WNM_TFS_RESP_ELEM_LEN;
		*pos++ = tfs_id;                     /* TFS ID (outer, once per element) */
		*pos++ = WNM_TFS_STATUS_SUBELEM_ID;
		*pos++ = WNM_TFS_STATUS_SUBELEM_LEN;
		*pos++ = status;
	}

	return (u16)(pos - buf);
}


/* Install TFS rules in the driver and build the TFS Response IEs. */
static int wnm_install_tfs_rules(struct hostapd_data *hapd, const u8 *addr,
				  const u8 *req_ies, u16 req_len,
				  u8 *resp_ies, u16 *resp_len)
{
	u8 *work_buf;
	u16 work_len;

	if (req_len > MAX_TFS_IE_LEN) {
		wpa_printf(MSG_DEBUG, "WNM TFS: request IEs too large (%u)", req_len);
		return -1;
	}

	work_buf = os_zalloc(MAX_TFS_IE_LEN);
	if (!work_buf) {
		wpa_printf(MSG_ERROR, "WNM TFS: OOM for scratch buffer");
		*resp_len = 0;
		return -1;
	}

	/* Driver overwrites this with per-rule [tfs_id, status] results. */
	os_memcpy(work_buf, req_ies, req_len);
	work_len = req_len;

	if (hostapd_drv_wnm_oper(hapd, WNM_SLEEP_TFS_REQ_IE_SET,
				  addr, work_buf, &work_len)) {
		wpa_printf(MSG_DEBUG, "WNM TFS: driver install failed");
		*resp_len = 0;
		os_free(work_buf);
		return -1;
	}

	/* work_buf now contains [{tfs_id, status}, ...], work_len = n_results*2 */
	*resp_len = wnm_tfs_build_resp_ies(work_buf, work_len,
					   resp_ies, *resp_len);
	os_free(work_buf);
	return 0;
}


static const u8 * wnm_ap_get_own_addr(struct hostapd_data *hapd,
				      struct sta_info *sta)
{
	const u8 *own_addr = hapd->own_addr;

#ifdef CONFIG_IEEE80211BE
	if (hapd->conf->mld_ap && sta && ap_sta_is_mld(hapd, sta))
		own_addr = hapd->mld->mld_addr;
#endif /* CONFIG_IEEE80211BE */

	return own_addr;
}


static int wnmsleep_send_drv_evt(struct hostapd_data *hapd,
				 struct sta_info *sta,
				 enum wnm_oper wnm_operation)
{
	struct hostapd_data *hapd_ptr;
	struct sta_info *partner_sta;
	struct sta_info *assoc_sta;
	struct mld_link_info *sta_link = sta->mld_info.links;
	u8 partner_link_id;
	u8 rekey_gtk = 0;

	if (wnm_operation == WNM_SLEEP_ENTER_CONFIRM)
		wpa_set_wnmsleep(sta->wpa_sm, 1);
	else if (wnm_operation == WNM_SLEEP_EXIT_CONFIRM)
		wpa_set_wnmsleep(sta->wpa_sm, 0);

	if (!ap_sta_is_mld(hapd, sta)) {
		hostapd_drv_wnm_oper(hapd,
				     wnm_operation,
				     sta->addr, NULL, NULL);
		if (wnm_operation == WNM_SLEEP_ENTER_CONFIRM)
			sta->flags |= WLAN_STA_WNM_SLEEP_MODE;
		else if (wnm_operation == WNM_SLEEP_EXIT_CONFIRM) {
			sta->flags &= ~WLAN_STA_WNM_SLEEP_MODE;
			if (!wpa_auth_uses_mfp(sta->wpa_sm) ||
			    hapd->conf->wnm_sleep_mode_no_keys)
				wpa_wnmsleep_rekey_gtk(sta->wpa_sm);
		}
		return 0;
	}

#ifdef CONFIG_IEEE80211BE
	for_each_mld_link(hapd_ptr, hapd) {
		partner_link_id = hapd_ptr->mld_link_id;
		if (!sta_link[partner_link_id].valid)
			continue;
		partner_sta = ap_get_sta(hapd_ptr, sta->addr);
		if (!partner_sta)
			continue;
		if (wnm_operation == WNM_SLEEP_EXIT_CONFIRM) {
			partner_sta->flags &= ~WLAN_STA_WNM_SLEEP_MODE;

			if (!wpa_auth_uses_mfp(partner_sta->wpa_sm) ||
				hapd_ptr->conf->wnm_sleep_mode_no_keys)
				rekey_gtk = 1;
		}
		hostapd_drv_wnm_oper(hapd_ptr, wnm_operation,
				     sta_link[partner_link_id].peer_addr,
				     NULL, NULL);
		if (wnm_operation == WNM_SLEEP_ENTER_CONFIRM)
			partner_sta->flags |= WLAN_STA_WNM_SLEEP_MODE;
	}
	if (rekey_gtk) {
		assoc_sta = hostapd_ml_get_assoc_sta(hapd, sta, &hapd_ptr);
		wpa_wnmsleep_rekey_gtk(assoc_sta->wpa_sm);
	}
#endif
	return 0;
}


#ifdef CONFIG_IEEE80211BE
int wpa_wnmsleep_add_mlo_keys(void *hapd_ctx,
			      void *sta_ctx,
			      u8 **buf, size_t *keydata_len)
{
	struct hostapd_data *hapd = (struct hostapd_data *)hapd_ctx;
	struct sta_info *sta = (struct sta_info *)sta_ctx;
	struct hostapd_data *hapd_ptr;
	struct mld_link_info *sta_link;
	struct wpa_auth_ml_key_info ml_key_info;
	int res, i = 0;
	u8 partner_link_id;

	if (!hapd || !hapd->conf || !buf || !*buf || !sta)
		return -1;

	os_memset(&ml_key_info, 0, sizeof(struct mld_link_info));
	sta_link = sta->mld_info.links;
	for_each_mld_link(hapd_ptr, hapd) {
		partner_link_id = hapd_ptr->mld_link_id;
		if (!sta_link[partner_link_id].valid)
			continue;
		ml_key_info.links[i++].link_id = partner_link_id;
	}
	ml_key_info.n_mld_links = i;

	res = wpa_populate_mlo_keys(hapd->wpa_auth, sta->wpa_sm, &ml_key_info,
				    buf);
	if (res < 0)
		return -1;

	*keydata_len += res;

	return 0;
}
#endif

/* MLME-SLEEPMODE.response */
static int ieee802_11_send_wnmsleep_resp(struct hostapd_data *hapd,
					 const u8 *addr, u8 dialog_token,
					 u8 action_type, u16 intval,
					 const u8 *tfs_ie, u16 tfs_ie_len)
{
	struct ieee80211_mgmt *mgmt;
	int res;
	size_t keydata_len = 0;
	size_t len;
	size_t gtk_elem_len = 0;
	size_t igtk_elem_len = 0;
	size_t bigtk_elem_len = 0;
	struct wnm_sleep_element wnmsleep_ie;
	u8 *wnmtfs_ie, *oci_ie;
	u8 wnmsleep_ie_len, oci_ie_len;
	u16 wnmsleep_subie_size;
	u8 n_mld_affiliated_links;
	u16 wnmtfs_ie_len;
	u8 *pos;
	struct sta_info *sta;
	enum wnm_oper tfs_oper = action_type == WNM_SLEEP_MODE_ENTER ?
		WNM_SLEEP_TFS_RESP_IE_ADD : WNM_SLEEP_TFS_RESP_IE_NONE;
	const u8 *own_addr;

	sta = ap_get_sta(hapd, addr);
	if (sta == NULL) {
		wpa_printf(MSG_DEBUG, "%s: station not found", __func__);
		return -EINVAL;
	}

	/* WNM-Sleep Mode IE */
	os_memset(&wnmsleep_ie, 0, sizeof(struct wnm_sleep_element));
	wnmsleep_ie_len = sizeof(struct wnm_sleep_element);
	wnmsleep_ie.eid = WLAN_EID_WNMSLEEP;
	wnmsleep_ie.len = wnmsleep_ie_len - 2;
	wnmsleep_ie.action_type = action_type;
	wnmsleep_ie.status = WNM_STATUS_SLEEP_ACCEPT;
	wnmsleep_ie.intval = host_to_le16(intval);

	/* TFS IE(s) */
	wnmtfs_ie = os_zalloc(MAX_TFS_IE_LEN);
	if (wnmtfs_ie == NULL)
		return -1;
	if (ieee80211_11_get_tfs_ie(hapd, addr, wnmtfs_ie, &wnmtfs_ie_len,
				    tfs_oper)) {
		wnmtfs_ie_len = 0;
		os_free(wnmtfs_ie);
		wnmtfs_ie = NULL;
	}

	oci_ie = NULL;
	oci_ie_len = 0;
#ifdef CONFIG_OCV
	if (action_type == WNM_SLEEP_MODE_EXIT &&
	    wpa_auth_uses_ocv(sta->wpa_sm)) {
		struct wpa_channel_info ci;

		if (hostapd_drv_channel_info(hapd, &ci) != 0) {
			wpa_printf(MSG_WARNING,
				   "Failed to get channel info for OCI element in WNM-Sleep Mode frame");
			os_free(wnmtfs_ie);
			return -1;
		}
#ifdef CONFIG_TESTING_OPTIONS
		if (hapd->conf->oci_freq_override_wnm_sleep) {
			wpa_printf(MSG_INFO,
				   "TEST: Override OCI frequency %d -> %u MHz",
				   ci.frequency,
				   hapd->conf->oci_freq_override_wnm_sleep);
			ci.frequency = hapd->conf->oci_freq_override_wnm_sleep;
		}
#endif /* CONFIG_TESTING_OPTIONS */

		oci_ie_len = OCV_OCI_EXTENDED_LEN;
		oci_ie = os_zalloc(oci_ie_len);
		if (!oci_ie) {
			wpa_printf(MSG_WARNING,
				   "Failed to allocate buffer for OCI element in WNM-Sleep Mode frame");
			os_free(wnmtfs_ie);
			return -1;
		}

		if (ocv_insert_extended_oci(&ci, oci_ie) < 0) {
			os_free(wnmtfs_ie);
			os_free(oci_ie);
			return -1;
		}
	}
#endif /* CONFIG_OCV */

/* Subelement lengths as defined in 9.6.13.20 of IEEE P802.11be/D7.0 */
#define MAX_GTK_SUBELEM_LEN 46
#define MAX_IGTK_SUBELEM_LEN 11 + WPA_IGTK_MAX_LEN
#define MAX_BIGTK_SUBELEM_LEN 11 + WPA_BIGTK_MAX_LEN
	n_mld_affiliated_links = wpa_sta_sm_get_num_mld_links(sta->wpa_sm);
	if (ap_sta_is_mld(hapd, sta) && n_mld_affiliated_links)
		wnmsleep_subie_size = (MAX_GTK_SUBELEM_LEN +
					MAX_IGTK_SUBELEM_LEN +
					MAX_BIGTK_SUBELEM_LEN) *
					n_mld_affiliated_links;
	else
		wnmsleep_subie_size = MAX_GTK_SUBELEM_LEN +
					MAX_IGTK_SUBELEM_LEN +
					MAX_BIGTK_SUBELEM_LEN;

	mgmt = os_zalloc(sizeof(*mgmt) + wnmsleep_ie_len + wnmtfs_ie_len +
			 wnmsleep_subie_size + tfs_ie_len + oci_ie_len);
	if (mgmt == NULL) {
		wpa_printf(MSG_DEBUG, "MLME: Failed to allocate buffer for "
			   "WNM-Sleep Response action frame");
		res = -1;
		goto fail;
	}

	own_addr = wnm_ap_get_own_addr(hapd, sta);

	os_memcpy(mgmt->da, addr, ETH_ALEN);
	os_memcpy(mgmt->sa, own_addr, ETH_ALEN);
	os_memcpy(mgmt->bssid, own_addr, ETH_ALEN);
	mgmt->frame_control = IEEE80211_FC(WLAN_FC_TYPE_MGMT,
					   WLAN_FC_STYPE_ACTION);
	mgmt->u.action.category = WLAN_ACTION_WNM;
	mgmt->u.action.u.wnm_sleep_resp.action = WNM_SLEEP_MODE_RESP;
	mgmt->u.action.u.wnm_sleep_resp.dialogtoken = dialog_token;
	pos = (u8 *)mgmt->u.action.u.wnm_sleep_resp.variable;
	/* add key data if MFP is enabled */
	if (!wpa_auth_uses_mfp(sta->wpa_sm) ||
	    hapd->conf->wnm_sleep_mode_no_keys ||
	    action_type != WNM_SLEEP_MODE_EXIT) {
		mgmt->u.action.u.wnm_sleep_resp.keydata_len = 0;
	} else {
#ifdef CONFIG_IEEE80211BE
		if (ap_sta_is_mld(hapd, sta)) {
			res = wpa_wnmsleep_add_mlo_keys((void *)hapd, sta,
							&pos, &keydata_len);
			if (res < 0)
				goto fail;
		} else
#endif
		{
			gtk_elem_len = wpa_wnmsleep_gtk_subelem(sta->wpa_sm,
								pos);
			pos += gtk_elem_len;
			wpa_printf(MSG_DEBUG, "Pass 4, gtk_len = %d",
				   (int) gtk_elem_len);
			res = wpa_wnmsleep_igtk_subelem(sta->wpa_sm, pos);
			if (res < 0)
				goto fail;
			igtk_elem_len = res;
			pos += igtk_elem_len;
			wpa_printf(MSG_DEBUG, "Pass 4 igtk_len = %d",
				   (int) igtk_elem_len);
			if (hapd->conf->beacon_prot &&
			    (hapd->iface->drv_flags &
			     WPA_DRIVER_FLAGS_BEACON_PROTECTION)) {
				res = wpa_wnmsleep_bigtk_subelem(sta->wpa_sm,
								 pos);
				if (res < 0)
					goto fail;
				bigtk_elem_len = res;
				pos += bigtk_elem_len;
				wpa_printf(MSG_DEBUG, "Pass 4 bigtk_len = %d",
					   (int) bigtk_elem_len);
			}
			keydata_len = gtk_elem_len + igtk_elem_len +
				      bigtk_elem_len;
		}
		WPA_PUT_LE16((u8 *)
			     &mgmt->u.action.u.wnm_sleep_resp.keydata_len,
			     keydata_len);
	}
	os_memcpy(pos, &wnmsleep_ie, wnmsleep_ie_len);
	/* copy TFS IE here */
	pos += wnmsleep_ie_len;
	if (wnmtfs_ie) {
		os_memcpy(pos, wnmtfs_ie, wnmtfs_ie_len);
		pos += wnmtfs_ie_len;
	}
	/* copy TFS Response IEs (pre-built by caller) */
	if (tfs_ie && tfs_ie_len) {
		os_memcpy(pos, tfs_ie, tfs_ie_len);
		pos += tfs_ie_len;
	}
#ifdef CONFIG_OCV
	/* copy OCV OCI here */
	if (oci_ie_len > 0)
		os_memcpy(pos, oci_ie, oci_ie_len);
#endif /* CONFIG_OCV */

	len = 1 + sizeof(mgmt->u.action.u.wnm_sleep_resp) + keydata_len +
		wnmsleep_ie_len + wnmtfs_ie_len + tfs_ie_len + oci_ie_len;

	/* In driver, response frame should be forced to sent when STA is in
	 * PS mode */
	res = hostapd_drv_send_action(hapd, hapd->iface->freq, 0,
				      mgmt->da, &mgmt->u.action.category, len);

	if (!res) {
		wpa_printf(MSG_DEBUG, "Successfully send WNM-Sleep Response "
			   "frame");

		/* when entering wnmsleep
		 * 1. pause the node in driver
		 * 2. mark the node so that AP won't update GTK/IGTK/BIGTK
		 * during WNM Sleep
		 */
		if (wnmsleep_ie.status == WNM_STATUS_SLEEP_ACCEPT &&
		    wnmsleep_ie.action_type == WNM_SLEEP_MODE_ENTER)
			wnmsleep_send_drv_evt(hapd, sta,
					      WNM_SLEEP_ENTER_CONFIRM);
		/* when exiting wnmsleep
		 * 1. unmark the node
		 * 2. start GTK/IGTK/BIGTK update if MFP is not used
		 * 3. unpause the node in driver
		 */
		if ((wnmsleep_ie.status == WNM_STATUS_SLEEP_ACCEPT ||
		     wnmsleep_ie.status ==
		     WNM_STATUS_SLEEP_EXIT_ACCEPT_GTK_UPDATE) &&
		    wnmsleep_ie.action_type == WNM_SLEEP_MODE_EXIT)
			wnmsleep_send_drv_evt(hapd, sta,
					      WNM_SLEEP_EXIT_CONFIRM);
	} else
		wpa_printf(MSG_DEBUG, "Fail to send WNM-Sleep Response frame");

#undef MAX_GTK_SUBELEM_LEN
#undef MAX_IGTK_SUBELEM_LEN
#undef MAX_BIGTK_SUBELEM_LEN
fail:
	os_free(wnmtfs_ie);
	os_free(oci_ie);
	os_free(mgmt);
	return res;
}


static void ieee802_11_rx_wnmsleep_req(struct hostapd_data *hapd,
				       const u8 *addr, const u8 *frm, int len)
{
	/* Dialog Token [1] | WNM-Sleep Mode IE | TFS Response IE */
	const u8 *pos = frm;
	u8 dialog_token;
	struct wnm_sleep_element *wnmsleep_ie = NULL;
	/* multiple TFS Req IE (assuming consecutive) */
	u8 *tfsreq_ie_start = NULL;
	u8 *tfsreq_ie_end = NULL;
	u16 tfsreq_ie_len = 0;
	u16 tfs_del_len = 0; /* used for NULL-buf TFS_IE_DEL calls */
	u8 *tfs_resp_ie;
	u16 tfs_resp_len;
#ifdef CONFIG_OCV
	struct sta_info *sta;
	const u8 *oci_ie = NULL;
	u8 oci_ie_len = 0;
#endif /* CONFIG_OCV */

	if (!hapd->conf->wnm_sleep_mode) {
		wpa_printf(MSG_DEBUG, "Ignore WNM-Sleep Mode Request from "
			   MACSTR " since WNM-Sleep Mode is disabled",
			   MAC2STR(addr));
		return;
	}

	if (len < 1) {
		wpa_printf(MSG_DEBUG,
			   "WNM: Ignore too short WNM-Sleep Mode Request from "
			   MACSTR, MAC2STR(addr));
		return;
	}

	dialog_token = *pos++;
	while (pos + 1 < frm + len) {
		u8 ie_len = pos[1];
		if (pos + 2 + ie_len > frm + len)
			break;
		if (*pos == WLAN_EID_WNMSLEEP &&
		    ie_len >= (int) sizeof(*wnmsleep_ie) - 2)
			wnmsleep_ie = (struct wnm_sleep_element *) pos;
		else if (*pos == WLAN_EID_TFS_REQ) {
			if (!tfsreq_ie_start)
				tfsreq_ie_start = (u8 *) pos;
			tfsreq_ie_end = (u8 *) pos;
#ifdef CONFIG_OCV
		} else if (*pos == WLAN_EID_EXTENSION && ie_len >= 1 &&
			   pos[2] == WLAN_EID_EXT_OCV_OCI) {
			oci_ie = pos + 3;
			oci_ie_len = ie_len - 1;
#endif /* CONFIG_OCV */
		} else
			wpa_printf(MSG_DEBUG, "WNM: EID %d not recognized",
				   *pos);
		pos += ie_len + 2;
	}

	if (!wnmsleep_ie) {
		wpa_printf(MSG_DEBUG, "No WNM-Sleep IE found");
		return;
	}

#ifdef CONFIG_OCV
	sta = ap_get_sta(hapd, addr);
	if (wnmsleep_ie->action_type == WNM_SLEEP_MODE_EXIT &&
	    sta && wpa_auth_uses_ocv(sta->wpa_sm)) {
		struct wpa_channel_info ci;

		if (hostapd_drv_channel_info(hapd, &ci) != 0) {
			wpa_printf(MSG_WARNING,
				   "Failed to get channel info to validate received OCI in WNM-Sleep Mode frame");
			return;
		}

		if (ocv_verify_tx_params(oci_ie, oci_ie_len, &ci,
					 channel_width_to_int(ci.chanwidth),
					 ci.seg1_idx) != OCI_SUCCESS) {
			wpa_msg(hapd, MSG_WARNING, "WNM: OCV failed: %s",
				ocv_errorstr);
			return;
		}
	}
#endif /* CONFIG_OCV */

	if (wnmsleep_ie->action_type == WNM_SLEEP_MODE_ENTER &&
	    tfsreq_ie_start && tfsreq_ie_end &&
	    tfsreq_ie_end - tfsreq_ie_start >= 0 &&
	    hapd->conf->wnm_tfs) {
		tfsreq_ie_len = (tfsreq_ie_end + tfsreq_ie_end[1] + 2) -
			tfsreq_ie_start;
		wpa_printf(MSG_DEBUG, "TFS Req IE(s) found");

		tfs_resp_ie = os_zalloc(MAX_TFS_IE_LEN);
		if (!tfs_resp_ie) {
			wpa_printf(MSG_ERROR, "WNM TFS: OOM for response buffer");
			return;
		}
		tfs_resp_len = MAX_TFS_IE_LEN;

		/* Driver returns per-rule status; build the response IE's */
		if (wnm_install_tfs_rules(hapd, addr, tfsreq_ie_start,
					  tfsreq_ie_len, tfs_resp_ie,
					  &tfs_resp_len) < 0) {
			wpa_printf(MSG_ERROR,
				   "WNM: TFS rule install failed for " MACSTR,
				   MAC2STR(addr));
			tfs_resp_len = 0;
		}

		ieee802_11_send_wnmsleep_resp(hapd, addr, dialog_token,
					      wnmsleep_ie->action_type,
					      le_to_host16(wnmsleep_ie->intval),
					      tfs_resp_ie, tfs_resp_len);
		os_free(tfs_resp_ie);
	} else {
		/* EXIT or no TFS IEs */
		ieee802_11_send_wnmsleep_resp(hapd, addr, dialog_token,
					      wnmsleep_ie->action_type,
					      le_to_host16(wnmsleep_ie->intval),
					      NULL, 0);
	}

	if (wnmsleep_ie->action_type == WNM_SLEEP_MODE_EXIT) {
		/* NULL buf forces the kernel to delete TFS rules unconditionally */
		ieee80211_11_set_tfs_ie(hapd, addr, NULL, &tfs_del_len,
					WNM_SLEEP_TFS_IE_DEL);
	}
}


static size_t wnm_candidate_list_nr_len(struct hostapd_data *hapd,
					const u8 *pos, const u8 *end)
{
	size_t nr_len = 0;

	while (end - pos >= 2) {
		u8 id = *pos++;
		u8 elen = *pos++;
		struct hostapd_neighbor_entry *nr;

		if (pos + elen > end) {
			wpa_printf(MSG_DEBUG,
				   "WNM: Truncated BSS TM candidate list");
			break;
		}

		if (id == WLAN_EID_NEIGHBOR_REPORT && elen >= 13) {
			nr = hostapd_neighbor_get(hapd, pos, NULL);
			if (nr && nr->nr)
				nr_len += wpabuf_len(nr->nr) + 2;
		}

		pos += elen;
	}

	return nr_len;
}


static int wnm_candidate_list_to_nr_buf(struct hostapd_data *hapd,
					const u8 *pos, const u8 *end,
					struct wpabuf *nrbuf)
{
	while (end - pos >= 2) {
		u8 id = *pos++;
		u8 elen = *pos++;
		u8 *nr_pos;
		struct hostapd_neighbor_entry *nr;

		if (pos + elen > end) {
			wpa_printf(MSG_DEBUG,
				   "WNM: Truncated BSS TM candidate list");
			return -1;
		}

		if (id == WLAN_EID_NEIGHBOR_REPORT && elen >= 13) {
			nr = hostapd_neighbor_get(hapd, pos, NULL);
			if (nr && nr->nr) {
				if (wpabuf_tailroom(nrbuf) <
				    wpabuf_len(nr->nr) + 2)
					return -1;

				wpabuf_put_u8(nrbuf,
					      WLAN_EID_NEIGHBOR_REPORT);
				nr_pos = (u8 *) wpabuf_put(nrbuf, 1);
				if (hostapd_prepare_neighbor_buf(hapd, pos,
								 nrbuf) < 0)
					return -1;
				*nr_pos = ((u8 *) wpabuf_put(nrbuf, 0) -
					   nr_pos - 1);
			}
		}

		pos += elen;
	}

	return 0;
}
#ifdef CONFIG_IEEE80211BN
struct hostapd_neighbor_entry *
wnm_get_first_neighbor(struct hostapd_data *hapd)
{
	struct hostapd_neighbor_entry *nr;

	dl_list_for_each(nr, &hapd->nr_db, struct hostapd_neighbor_entry,
			 list) {
		if (!nr->self_entry && nr->nr)
			return nr;
	}

	return NULL;
}


static const u8 * wnm_find_subelem(const u8 *pos, size_t len, u8 id,
				   u8 *sub_len_out)
{
	while (len >= 2) {
		u8 sub_id = pos[0];
		u8 sub_len = pos[1];

		if (2U + sub_len > len)
			return NULL;
		if (sub_id == id) {
			if (sub_len_out)
				*sub_len_out = sub_len;
			return pos + 2;
		}
		pos += 2 + sub_len;
		len -= 2 + sub_len;
	}

	return NULL;
}


static int wnm_copy_subelem(const u8 *pos, size_t len, u8 id,
			    u8 *out, size_t outlen)
{
	u8 sub_len;
	const u8 *sub = wnm_find_subelem(pos, len, id, &sub_len);

	if (!sub)
		return 0;
	if (!out)
		return 2 + sub_len;
	if (outlen < 2U + sub_len)
		return -1;
	os_memcpy(out, sub - 2, 2 + sub_len);
	return 2 + sub_len;
}


static int wnm_prepare_smd_neighbor(u8 *buf, size_t buflen,
				     const u8 *nr, size_t nr_len,
				     struct hostapd_neighbor_entry *db_nr)
{
	const u8 *pos, *db_pos = NULL;
	const u8 *mld_addr;
	u8 *out;
	size_t left, db_len = 0, copied = 0, extra = 11;
	bool has_ml = false, has_preference = false;
	static const u8 required[] = {
		WNM_NEIGHBOR_BSS_LOAD,
		WNM_NEIGHBOR_UHR_OPER,
		WNM_NEIGHBOR_UHR_CAPAB,
		WNM_NEIGHBOR_TX_POWER_INDICATION,
	};
	size_t i;

	if (nr_len < 15)
		return -1;

	pos = nr + 15;
	left = nr_len - 15;
	while (left >= 2) {
		u8 id = pos[0];
		u8 sub_len = pos[1];

		if (2U + sub_len > left)
			return -1;
		if (id == WNM_NEIGHBOR_MULTI_LINK) {
			mld_addr = get_basic_mle_mld_addr(pos + 2, sub_len);
			if (!mld_addr)
				return -1;
			has_ml = true;
		} else if (id == WNM_NEIGHBOR_BSS_TRANSITION_CANDIDATE &&
			   sub_len >= 1) {
			has_preference = true;
		}
		copied += id == WNM_NEIGHBOR_MULTI_LINK ? 0 : 2 + sub_len;
		pos += 2 + sub_len;
		left -= 2 + sub_len;
	}
	if (left)
		return -1;
	if (!has_preference)
		extra += 3;

	if (db_nr && db_nr->nr && wpabuf_len(db_nr->nr) >= 13) {
		db_pos = (const u8 *) wpabuf_head(db_nr->nr) + 13;
		db_len = wpabuf_len(db_nr->nr) - 13;
	}

	if (!has_ml) {
		u8 ml_len;
		const u8 *ml = db_pos ? wnm_find_subelem(
			db_pos, db_len, WNM_NEIGHBOR_MULTI_LINK, &ml_len) :
			NULL;

		mld_addr = ml ? get_basic_mle_mld_addr(ml, ml_len) : NULL;
		if (!mld_addr)
			return -1;
	}

	for (i = 0; i < ARRAY_SIZE(required); i++) {
		if (!wnm_find_subelem(nr + 15, nr_len - 15, required[i], NULL) &&
		    db_pos && wnm_find_subelem(db_pos, db_len, required[i], NULL)) {
			int sub_len = wnm_copy_subelem(db_pos, db_len, required[i],
						       NULL, 0);
			if (sub_len < 0)
				return -1;
			copied += sub_len;
		}
	}

	if (13 + copied + extra > 255 || buflen < 15 + copied + extra)
		return -1;

	out = buf + 2;
	os_memcpy(out, nr + 2, 13);
	out += 13;
	pos = nr + 15;
	left = nr_len - 15;
	while (left >= 2) {
		u8 id = pos[0];
		u8 sub_len = pos[1];

		if (id != WNM_NEIGHBOR_MULTI_LINK) {
			os_memcpy(out, pos, 2 + sub_len);
			if (id == WNM_NEIGHBOR_BSS_TRANSITION_CANDIDATE &&
			    sub_len >= 1)
				out[2] = 255;
			out += 2 + sub_len;
		}
		pos += 2 + sub_len;
		left -= 2 + sub_len;
	}
	if (!has_preference) {
		*out++ = WNM_NEIGHBOR_BSS_TRANSITION_CANDIDATE;
		*out++ = 1;
		*out++ = 255;
	}

	for (i = 0; i < ARRAY_SIZE(required); i++) {
		if (!wnm_find_subelem(nr + 15, nr_len - 15, required[i], NULL) &&
		    db_pos && wnm_find_subelem(db_pos, db_len, required[i], NULL)) {
			int sub_len = wnm_copy_subelem(db_pos, db_len, required[i],
						       out, buflen - (out - buf));
			if (sub_len < 0)
				return -1;
			out += sub_len;
		}
	}

	*out++ = WNM_NEIGHBOR_MULTI_LINK;
	*out++ = 9;
	WPA_PUT_LE16(out, MULTI_LINK_CONTROL_TYPE_BASIC);
	out += 2;
	/* Common Info Length includes itself: 1 + ETH_ALEN */
	*out++ = 1 + ETH_ALEN;
	os_memcpy(out, mld_addr, ETH_ALEN);
	out += ETH_ALEN;

	buf[0] = WLAN_EID_NEIGHBOR_REPORT;
	buf[1] = out - buf - 2;
	return out - buf;
}


int wnm_prepare_smd_candidate_list(struct hostapd_data *hapd, u8 *buf,
				   size_t buflen, size_t len, bool *is_smd)
{
	u8 out[1000];
	u8 *pos, *end, *out_pos = out;
	bool has_ml = false, all_ml = true;

	if (!buf || len > buflen)
		return -1;
	pos = buf;
	end = buf + len;

	if (is_smd)
		*is_smd = false;

	while ((size_t) (end - pos) >= 2) {
		u8 *sub;
		size_t elem_len;
		size_t sub_len;
		bool report_has_ml = false;

		elem_len = pos[1];
		if (pos[0] != WLAN_EID_NEIGHBOR_REPORT || elem_len < 13 ||
		    elem_len > (size_t) (end - pos - 2))
			return -1;
		sub = pos + 15;
		sub_len = elem_len - 13;
		while (sub_len >= 2) {
			size_t sub_elem_len = 2 + sub[1];

			if (2U + sub[1] > sub_len)
				return -1;
			if (sub[0] == WNM_NEIGHBOR_MULTI_LINK) {
				if (!get_basic_mle_mld_addr(sub + 2, sub[1]))
					return -1;
				report_has_ml = true;
			}
			sub += sub_elem_len;
			sub_len -= sub_elem_len;
		}
		if (sub_len)
			return -1;
		if (!report_has_ml) {
			struct hostapd_neighbor_entry *db_nr;

			db_nr = hostapd_neighbor_get(hapd, pos + 2, NULL);
			if (db_nr && db_nr->nr &&
			    wpabuf_len(db_nr->nr) >= 13 &&
			    wnm_find_subelem(
				    (const u8 *) wpabuf_head(db_nr->nr) + 13,
				    wpabuf_len(db_nr->nr) - 13,
				    WNM_NEIGHBOR_MULTI_LINK, NULL))
				report_has_ml = true;
		}
		if (report_has_ml)
			has_ml = true;
		else
			all_ml = false;
		pos += 2 + elem_len;
	}

	if (pos != end)
		return -1;
	if (!has_ml || !all_ml)
		return len;
	if (is_smd)
		*is_smd = true;

	pos = buf;

	while ((size_t) (end - pos) >= 2) {
		u8 id = pos[0];
		size_t elem_len = pos[1];
		struct hostapd_neighbor_entry *db_nr;
		int report_len;

		if (elem_len < 13 ||
		    elem_len > (size_t) (end - pos - 2) ||
		    id != WLAN_EID_NEIGHBOR_REPORT)
			return -1;

		db_nr = hostapd_neighbor_get(hapd, pos + 2, NULL);
		report_len = wnm_prepare_smd_neighbor(out_pos, sizeof(out) -
							(out_pos - out), pos,
							2 + elem_len, db_nr);
		if (report_len < 0)
			return -1;
		out_pos += report_len;
		pos += 2 + elem_len;
	}

	if (pos != end || out_pos - out > (ptrdiff_t) buflen)
		return -1;

	os_memcpy(buf, out, out_pos - out);
	return out_pos - out;
}
#endif /* CONFIG_IEEE80211BN */


static int ieee802_11_send_bss_trans_mgmt_request(struct hostapd_data *hapd,
						  const u8 *addr,
						  u8 dialog_token,
						  u8 reason,
						  const u8 *query_cand_list,
						  size_t query_cand_list_len)
{
	struct ieee80211_mgmt *mgmt;
	const u8 *own_addr;
	struct sta_info *sta;
	size_t len, nr_len = 0;
	u8 *pos;
	int res;
	u8 req_mode = 0;
	u8 *nr_pos;
	struct hostapd_neighbor_entry *nr;
	struct hostapd_neighbor_entry *recommended_nr = NULL;
	struct wpabuf *nrbuf = NULL;
	int include_nr = 0;
	int recommendation_requested = 0;

#ifdef CONFIG_MBO
	size_t extra_len = 0, mbo_attrs_len = 0, mbo_ie_len;
	u8 mbo_attrs[16];
	u8 *end;

	if (hapd->conf->mbo_enabled)
		include_nr = 1;
#endif
#ifdef CONFIG_IEEE80211BN
	if (hapd->conf->smd.enabled)
		include_nr = 1;
	if (hapd->conf->smd.enabled &&
	    reason == WNM_TRANSITION_REASON_ST_CANDIDATE_AP_RECOMMENDATION) {
		recommendation_requested = 1;
		recommended_nr = wnm_get_first_neighbor(hapd);
		if (!recommended_nr)
			return -1;
	}
#endif

	if (include_nr) {
		if (recommended_nr) {
			nr_len = wpabuf_len(recommended_nr->nr) + 2;
		} else if (recommendation_requested) {
			nr_len = 0;
		} else if (query_cand_list && query_cand_list_len) {
			nr_len = wnm_candidate_list_nr_len(
				hapd, query_cand_list,
				query_cand_list + query_cand_list_len);
		} else {
			dl_list_for_each(nr, &hapd->nr_db,
					 struct hostapd_neighbor_entry, list)
				/* ID and length */
				nr_len += wpabuf_len(nr->nr) + 1 + 1;
		}

		if (nr_len) {
			nrbuf = wpabuf_alloc(nr_len);
			if (nrbuf == NULL)
				return -1;
		}
	}

#ifdef CONFIG_MBO
	if (hapd->conf->mbo_enabled) {
		/* MBO element (6 bytes) + MBO attributes (10 bytes) */
		extra_len = 16;
	}
	mgmt = os_zalloc(sizeof(*mgmt) + nr_len + extra_len);
#else
	mgmt = os_zalloc(sizeof(*mgmt) + nr_len);
#endif
	if (mgmt == NULL) {
		wpabuf_free(nrbuf);
		return -1;
	}

	sta = ap_get_sta(hapd, addr);
	own_addr = wnm_ap_get_own_addr(hapd, sta);

	os_memcpy(mgmt->da, addr, ETH_ALEN);
	os_memcpy(mgmt->sa, own_addr, ETH_ALEN);
	os_memcpy(mgmt->bssid, own_addr, ETH_ALEN);
	mgmt->frame_control = IEEE80211_FC(WLAN_FC_TYPE_MGMT,
					   WLAN_FC_STYPE_ACTION);
	mgmt->u.action.category = WLAN_ACTION_WNM;
	mgmt->u.action.u.bss_tm_req.action = WNM_BSS_TRANS_MGMT_REQ;
	mgmt->u.action.u.bss_tm_req.dialog_token = dialog_token;
	if (include_nr && nr_len)
		req_mode |= WNM_BSS_TM_REQ_PREF_CAND_LIST_INCLUDED;
	mgmt->u.action.u.bss_tm_req.req_mode = req_mode;
	mgmt->u.action.u.bss_tm_req.disassoc_timer = host_to_le16(0);
	mgmt->u.action.u.bss_tm_req.validity_interval = 1;
	pos = mgmt->u.action.u.bss_tm_req.variable;

	hapd->openwrt_stats.wnm.bss_transition_request_tx++;
	wpa_printf(MSG_DEBUG, "WNM: Send BSS Transition Management Request to "
		   MACSTR " dialog_token=%u req_mode=0x%x disassoc_timer=%u "
		   "validity_interval=%u",
		   MAC2STR(addr), dialog_token,
		   mgmt->u.action.u.bss_tm_req.req_mode,
		   le_to_host16(mgmt->u.action.u.bss_tm_req.disassoc_timer),
		   mgmt->u.action.u.bss_tm_req.validity_interval);
	if (include_nr && nr_len) {
		if (recommended_nr) {
			wpabuf_put_u8(nrbuf, WLAN_EID_NEIGHBOR_REPORT);
			nr_pos = (u8 *) wpabuf_put(nrbuf, 1);
			wpabuf_put_buf(nrbuf, recommended_nr->nr);
			*nr_pos = ((u8 *) wpabuf_put(nrbuf, 0) - nr_pos - 1);
		} else if (query_cand_list && query_cand_list_len) {
			if (wnm_candidate_list_to_nr_buf(
				    hapd, query_cand_list,
				    query_cand_list + query_cand_list_len,
				    nrbuf) < 0)
				res = -1;
		} else {
			dl_list_for_each(nr, &hapd->nr_db,
					 struct hostapd_neighbor_entry,
					 list) {
				wpabuf_put_u8(nrbuf,
					      WLAN_EID_NEIGHBOR_REPORT);
				/* Length to be filled */
				nr_pos = (u8 *) wpabuf_put(nrbuf, 1);
				if (hostapd_prepare_neighbor_buf(
					    hapd, nr->bssid, nrbuf) < 0) {
					res = -1;
				}
				/* Fill in the length field */
				*nr_pos = ((u8 *) wpabuf_put(nrbuf, 0) -
					   nr_pos - 1);
			}
		}
		os_memcpy(pos, nrbuf->buf, nr_len);
		pos += nr_len;
		wpabuf_free(nrbuf);
	}

#ifdef CONFIG_MBO
	if (hapd->conf->mbo_enabled) {
		 /* Build and append MBO IE */
		 mbo_attrs[mbo_attrs_len++] = MBO_ATTR_ID_TRANSITION_REASON;
		 mbo_attrs[mbo_attrs_len++] = 1;
		 mbo_attrs[mbo_attrs_len++] = hapd->mbo_trans_reason;

		 if (hapd->mbo_assoc_retry) {
			 mbo_attrs[mbo_attrs_len++] = MBO_ATTR_ID_ASSOC_RETRY_DELAY;
			 mbo_attrs[mbo_attrs_len++] = 2;
			 WPA_PUT_LE16(&mbo_attrs[mbo_attrs_len], hapd->mbo_assoc_retry);
			 mbo_attrs_len += 2;
		 }

		 if (hapd->conf->mbo_cell_data_conn_pref >= 0 &&
		     sta && sta->cell_capa) {
			 mbo_attrs[mbo_attrs_len++] = MBO_ATTR_ID_CELL_DATA_PREF;
			 mbo_attrs[mbo_attrs_len++] = 1;
			 mbo_attrs[mbo_attrs_len++] = (u8)hapd->conf->mbo_cell_data_conn_pref;
		 }

		 if (mbo_attrs_len) {
			 end = (u8 *) mgmt + sizeof(*mgmt) + nr_len + extra_len;
			 mbo_ie_len = mbo_add_ie(pos, end - pos,
						 mbo_attrs, mbo_attrs_len);
			 if (!mbo_ie_len) {
				 os_free(mgmt);
				 return -1;
			 }
			 pos += mbo_ie_len;
		 }
	 }
#endif

	len = pos - &mgmt->u.action.category;
	res = hostapd_drv_send_action(hapd, hapd->iface->freq, 0,
				      mgmt->da, &mgmt->u.action.category, len);
	os_free(mgmt);
	return res;
}


static void ieee802_11_rx_bss_trans_mgmt_query(struct hostapd_data *hapd,
					       const u8 *addr, const u8 *frm,
					       size_t len)
{
	u8 dialog_token, reason;
	const u8 *pos, *end;
	int enabled = hapd->conf->bss_transition;
	char *hex = NULL;
	size_t hex_len;

#ifdef CONFIG_MBO
	if (hapd->conf->mbo_enabled)
		enabled = 1;
#endif /* CONFIG_MBO */
	if (!enabled) {
		wpa_printf(MSG_DEBUG,
			   "Ignore BSS Transition Management Query from "
			   MACSTR
			   " since BSS Transition Management is disabled",
			   MAC2STR(addr));
		return;
	}

	if (len < 2) {
		wpa_printf(MSG_DEBUG, "WNM: Ignore too short BSS Transition Management Query from "
			   MACSTR, MAC2STR(addr));
		return;
	}

	pos = frm;
	end = pos + len;
	dialog_token = *pos++;
	reason = *pos++;

	wpa_printf(MSG_DEBUG, "WNM: BSS Transition Management Query from "
		   MACSTR " dialog_token=%u reason=%u",
		   MAC2STR(addr), dialog_token, reason);

	wpa_hexdump(MSG_DEBUG, "WNM: BSS Transition Candidate List Entries",
		    pos, end - pos);

	hex_len = 2 * (end - pos) + 1;
	if (hex_len > 1) {
		hex = os_malloc(hex_len);
		if (hex)
			wpa_snprintf_hex(hex, hex_len, pos, end - pos);
	}
	wpa_msg(hapd->msg_ctx, MSG_INFO,
		BSS_TM_QUERY MACSTR " reason=%u%s%s",
		MAC2STR(addr), reason, hex ? " neighbor=" : "", hex ? hex : "");
	os_free(hex);

	if (!hostapd_ubus_notify_bss_transition_query(hapd, addr, dialog_token,
						      reason, pos, end - pos)) {
		const u8 *query_list = NULL;
		size_t query_list_len = 0;

#ifdef CONFIG_IEEE80211BN
		if (hapd->conf->smd.enabled &&
		    reason == WNM_TRANSITION_REASON_ST_NEIGHBORHOOD_DISCOVERY) {
			query_list = pos;
			query_list_len = end - pos;
		}
#endif
		ieee802_11_send_bss_trans_mgmt_request(hapd, addr, dialog_token,
						       reason,
						       query_list, query_list_len);
	}
}


void ap_sta_reset_steer_flag_timer(void *eloop_ctx, void *timeout_ctx)
{
	struct hostapd_data *hapd = eloop_ctx;
	struct sta_info *sta = timeout_ctx;

	if (sta->agreed_to_steer) {
		wpa_printf(MSG_DEBUG, "%s: Reset steering flag for STA " MACSTR,
			   hapd->conf->iface, MAC2STR(sta->addr));
		sta->agreed_to_steer = 0;
	}
}


static void ieee802_11_rx_bss_trans_mgmt_resp(struct hostapd_data *hapd,
					      const u8 *addr, const u8 *frm,
					      size_t len)
{
	u8 dialog_token, status_code, bss_termination_delay;
	const u8 *pos, *end, *target_bssid = NULL;
	int enabled = hapd->conf->bss_transition;
	struct sta_info *sta;

#ifdef CONFIG_MBO
	if (hapd->conf->mbo_enabled)
		enabled = 1;
#endif /* CONFIG_MBO */
	if (!enabled) {
		wpa_printf(MSG_DEBUG,
			   "Ignore BSS Transition Management Response from "
			   MACSTR
			   " since BSS Transition Management is disabled",
			   MAC2STR(addr));
		return;
	}

	if (len < 3) {
		wpa_printf(MSG_DEBUG, "WNM: Ignore too short BSS Transition Management Response from "
			   MACSTR, MAC2STR(addr));
		return;
	}

	pos = frm;
	end = pos + len;
	dialog_token = *pos++;
	status_code = *pos++;
	bss_termination_delay = *pos++;

	wpa_printf(MSG_DEBUG, "WNM: BSS Transition Management Response from "
		   MACSTR " dialog_token=%u status_code=%u "
		   "bss_termination_delay=%u", MAC2STR(addr), dialog_token,
		   status_code, bss_termination_delay);

	sta = ap_get_sta(hapd, addr);
	if (!sta) {
		wpa_printf(MSG_DEBUG, "Station " MACSTR
			   " not found for received BSS TM Response",
			   MAC2STR(addr));
		return;
	}

	if (status_code == WNM_BSS_TM_ACCEPT) {
		if (end - pos < ETH_ALEN) {
			wpa_printf(MSG_DEBUG, "WNM: not enough room for Target BSSID field");
			return;
		}
		target_bssid = pos;
		sta->agreed_to_steer = 1;
		eloop_cancel_timeout(ap_sta_reset_steer_flag_timer, hapd, sta);
		eloop_register_timeout(2, 0, ap_sta_reset_steer_flag_timer,
				       hapd, sta);
		wpa_printf(MSG_DEBUG, "WNM: Target BSSID: " MACSTR,
			   MAC2STR(pos));
		wpa_msg(hapd->msg_ctx, MSG_INFO, BSS_TM_RESP MACSTR
			" status_code=%u bss_termination_delay=%u target_bssid="
			MACSTR,
			MAC2STR(addr), status_code, bss_termination_delay,
			MAC2STR(pos));
		pos += ETH_ALEN;
	} else {
		sta->agreed_to_steer = 0;
		wpa_msg(hapd->msg_ctx, MSG_INFO, BSS_TM_RESP MACSTR
			" status_code=%u bss_termination_delay=%u",
			MAC2STR(addr), status_code, bss_termination_delay);
	}

	hostapd_ubus_notify_bss_transition_response(hapd, sta->addr, dialog_token,
						    status_code, bss_termination_delay,
						    target_bssid, pos, end - pos);

	wpa_hexdump(MSG_DEBUG, "WNM: BSS Transition Candidate List Entries",
		    pos, end - pos);
}


static void wnm_beacon_protection_failure(struct hostapd_data *hapd,
					  const u8 *addr)
{
	struct sta_info *sta;

	if (!hapd->conf->beacon_prot ||
	    !(hapd->iface->drv_flags & WPA_DRIVER_FLAGS_BEACON_PROTECTION))
		return;

	sta = ap_get_sta(hapd, addr);
	if (!sta || !(sta->flags & WLAN_STA_AUTHORIZED)) {
		wpa_printf(MSG_DEBUG, "Station " MACSTR
			   " not found for received WNM-Notification Request",
			   MAC2STR(addr));
		return;
	}

	hostapd_logger(hapd, sta->addr, HOSTAPD_MODULE_IEEE80211,
		       HOSTAPD_LEVEL_INFO,
		       "Beacon protection failure reported");
	wpa_msg(hapd->msg_ctx, MSG_INFO, WPA_EVENT_UNPROT_BEACON "reporter="
		MACSTR, MAC2STR(addr));
}


static void ieee802_11_rx_wnm_notification_req(struct hostapd_data *hapd,
					       const u8 *addr, const u8 *buf,
					       size_t len)
{
	u8 dialog_token, type;

	if (len < 2)
		return;
	dialog_token = *buf++;
	type = *buf++;
	len -= 2;

	wpa_printf(MSG_DEBUG,
		   "WNM: Received WNM Notification Request frame from "
		   MACSTR " (dialog_token=%u type=%u)",
		   MAC2STR(addr), dialog_token, type);
	wpa_hexdump(MSG_MSGDUMP, "WNM: Notification Request subelements",
		    buf, len);
	switch (type) {
	case WNM_NOTIF_TYPE_BEACON_PROTECTION_FAILURE:
		wnm_beacon_protection_failure(hapd, addr);
		break;
	case WNM_NOTIF_TYPE_VENDOR_SPECIFIC:
		mbo_ap_wnm_notification_req(hapd, addr, buf, len);
		break;
	}
}


static void ieee802_11_rx_wnm_coloc_intf_report(struct hostapd_data *hapd,
						const u8 *addr, const u8 *buf,
						size_t len)
{
	u8 dialog_token;
	char *hex;
	size_t hex_len;

	if (!hapd->conf->coloc_intf_reporting) {
		wpa_printf(MSG_DEBUG,
			   "WNM: Ignore unexpected Collocated Interference Report from "
			   MACSTR, MAC2STR(addr));
		return;
	}

	if (len < 1) {
		wpa_printf(MSG_DEBUG,
			   "WNM: Ignore too short Collocated Interference Report from "
			   MACSTR, MAC2STR(addr));
		return;
	}
	dialog_token = *buf++;
	len--;

	wpa_printf(MSG_DEBUG,
		   "WNM: Received Collocated Interference Report frame from "
		   MACSTR " (dialog_token=%u)",
		   MAC2STR(addr), dialog_token);
	wpa_hexdump(MSG_MSGDUMP, "WNM: Collocated Interference Report Elements",
		    buf, len);

	hex_len = 2 * len + 1;
	hex = os_malloc(hex_len);
	if (!hex)
		return;
	wpa_snprintf_hex(hex, hex_len, buf, len);
	wpa_msg_ctrl(hapd->msg_ctx, MSG_INFO, COLOC_INTF_REPORT MACSTR " %d %s",
		     MAC2STR(addr), dialog_token, hex);
	os_free(hex);
}



static const char * wnm_event_type2str(enum wnm_event_report_type wtype)
{
#define W2S(wtype) case WNM_EVENT_TYPE_ ## wtype: return #wtype;
	switch (wtype) {
	W2S(TRANSITION)
	W2S(RSNA)
	W2S(P2P_LINK)
	W2S(WNM_LOG)
	W2S(BSS_COLOR_COLLISION)
	W2S(BSS_COLOR_IN_USE)
	}
	return "UNKNOWN";
#undef W2S
}


static void ieee802_11_rx_wnm_event_report(struct hostapd_data *hapd,
					   const u8 *addr, const u8 *buf,
					   size_t len)
{
	struct sta_info *sta;
	u8 dialog_token;
	struct wnm_event_report_element *report_ie;
	const u8 *pos = buf, *end = buf + len;
	const size_t fixed_field_len = 3; /* Event Token/Type/Report Status */
#ifdef CONFIG_IEEE80211AX
	const size_t tsf_len = 8;
	u8 color;
	u64 bitmap;
#endif /* CONFIG_IEEE80211AX */

	if (end - pos < 1 + 2) {
		wpa_printf(MSG_DEBUG,
			   "WNM: Ignore too short WNM Event Report frame from "
			   MACSTR, MAC2STR(addr));
		return;
	}

	dialog_token = *pos++;
	report_ie = (struct wnm_event_report_element *) pos;

	if (end - pos < 2 + report_ie->len ||
	    report_ie->len < fixed_field_len) {
		wpa_printf(MSG_DEBUG,
			   "WNM: Ignore truncated WNM Event Report frame from "
			   MACSTR, MAC2STR(addr));
		return;
	}

	if (report_ie->eid != WLAN_EID_EVENT_REPORT ||
	    report_ie->status != WNM_STATUS_SUCCESSFUL)
		return;

	wpa_printf(MSG_DEBUG, "WNM: Received WNM Event Report frame from "
		   MACSTR " dialog_token=%u event_token=%u type=%d (%s)",
		   MAC2STR(addr), dialog_token, report_ie->token,
		   report_ie->type, wnm_event_type2str(report_ie->type));

	pos += 2 + fixed_field_len;
	wpa_hexdump(MSG_MSGDUMP, "WNM: Event Report", pos, end - pos);

	sta = ap_get_sta(hapd, addr);
	if (!sta || !(sta->flags & WLAN_STA_ASSOC)) {
		wpa_printf(MSG_DEBUG, "Station " MACSTR
			   " not found for received WNM Event Report",
			   MAC2STR(addr));
		return;
	}

	switch (report_ie->type) {
#ifdef CONFIG_IEEE80211AX
	case WNM_EVENT_TYPE_BSS_COLOR_COLLISION:
		if (!hostapd_is_he_enabled(hapd))
			return;
		if (report_ie->len <
		    fixed_field_len + tsf_len + 8) {
			wpa_printf(MSG_DEBUG,
				   "WNM: Too short BSS color collision event report from "
				   MACSTR, MAC2STR(addr));
			return;
		}
		bitmap = WPA_GET_LE64(report_ie->u.bss_color_collision.color_bitmap);
		wpa_printf(MSG_DEBUG,
			   "WNM: BSS color collision bitmap 0x%llx reported by "
			   MACSTR, (unsigned long long) bitmap, MAC2STR(addr));
		hostapd_switch_color(hapd->iface->bss[0], bitmap);
		break;
	case WNM_EVENT_TYPE_BSS_COLOR_IN_USE:
		if (!hostapd_is_he_enabled(hapd))
			return;
		if (report_ie->len < fixed_field_len + tsf_len + 1) {
			wpa_printf(MSG_DEBUG,
				   "WNM: Too short BSS color in use event report from "
				   MACSTR, MAC2STR(addr));
			return;
		}
		color = report_ie->u.bss_color_in_use.color;
		if (color > 63) {
			wpa_printf(MSG_DEBUG,
				   "WNM: Invalid BSS color %u report from "
				   MACSTR, color, MAC2STR(addr));
			return;
		}
		if (color == 0) {
			wpa_printf(MSG_DEBUG,
				   "WNM: BSS color use report canceled by "
				   MACSTR, MAC2STR(addr));
			/* TODO: Clear stored color from the collision bitmap
			 * if there are no other users for it. */
			return;
		}
		wpa_printf(MSG_DEBUG, "WNM: BSS color %u use report by "
			   MACSTR, color, MAC2STR(addr));
		hapd->color_collision_bitmap |= 1ULL << color;
		break;
#endif /* CONFIG_IEEE80211AX */
	default:
		wpa_printf(MSG_DEBUG,
			   "WNM Event Report type=%d (%s) not supported",
			   report_ie->type,
			   wnm_event_type2str(report_ie->type));
		break;
	}
}


static int ieee802_11_send_wnm_tim_bcast_resp(struct hostapd_data *hapd,
					       const u8 *addr,
					       u8 dialog_token,
					       u8 status,
					       u8 interval,
					       u8 offset,
					       u8 high_rate,
					       u8 low_rate)
{
	struct ieee80211_mgmt *mgmt;
	struct sta_info *sta;
	const u8 *own_addr;
	u8 *pos;
	int res;
	size_t buf_len = IEEE80211_HDRLEN + 3 + 7;

	sta = ap_get_sta(hapd, addr);
	if (!sta)
		return -1;

	mgmt = os_zalloc(buf_len);
	if (!mgmt)
		return -1;

	own_addr = wnm_ap_get_own_addr(hapd, sta);

	os_memcpy(mgmt->da, addr, ETH_ALEN);
	os_memcpy(mgmt->sa, own_addr, ETH_ALEN);
	os_memcpy(mgmt->bssid, own_addr, ETH_ALEN);
	mgmt->frame_control = IEEE80211_FC(WLAN_FC_TYPE_MGMT,
					   WLAN_FC_STYPE_ACTION);
	mgmt->u.action.category = WLAN_ACTION_WNM;
	pos = (u8 *) &mgmt->u.action.u.public_action.action;
	*pos++ = WNM_TIM_BROADCAST_RESP;
	*pos++ = dialog_token;
	*pos++ = WLAN_EID_TIM_BROADCAST_RESPONSE;
	*pos++ = 5;
	*pos++ = status;
	*pos++ = interval;
	*pos++ = offset;
	*pos++ = high_rate;
	*pos++ = low_rate;

	res = hostapd_drv_send_action(hapd, hapd->iface->freq, 0,
				      mgmt->da,
				      &mgmt->u.action.category,
				      pos - &mgmt->u.action.category);
	if (res)
		wpa_printf(MSG_DEBUG,
			   "WNM: Failed to send TIM Broadcast Response to "
			   MACSTR, MAC2STR(addr));
	else
		wpa_printf(MSG_DEBUG,
			   "WNM: Sent TIM Broadcast Response to " MACSTR
			   " status=%u interval=%u offset=%u",
			   MAC2STR(addr), status, interval, offset);

	os_free(mgmt);
	return res;
}


static void ieee802_11_rx_wnm_tim_bcast_req(struct hostapd_data *hapd,
					     const u8 *addr,
					     const u8 *frm, int len)
{
	const u8 *pos = frm;
	u8 dialog_token, req_interval = 0;
	u8 negotiated, offset;
	struct sta_info *sta;

	if (!hapd->conf->wnm_tim_bcast) {
		wpa_printf(MSG_DEBUG,
			   "WNM: TIM Broadcast not enabled, ignoring request from "
			   MACSTR, MAC2STR(addr));
		return;
	}

	if (len < 1)
		return;

	dialog_token = *pos++;
	len--;

	while (len >= 2) {
		u8 eid = *pos++;
		u8 elen = *pos++;
		len -= 2;
		if (len < elen)
			break;
		if (eid == WLAN_EID_TIM_BROADCAST_REQUEST && elen >= 1)
			req_interval = pos[0];
		pos += elen;
		len -= elen;
	}

	sta = ap_get_sta(hapd, addr);
	if (!sta) {
		wpa_printf(MSG_DEBUG,
			   "WNM: TIM Broadcast Request from unknown STA "
			   MACSTR, MAC2STR(addr));
		return;
	}

	wpa_printf(MSG_DEBUG,
		   "WNM: TIM Broadcast Request from " MACSTR
		   " dialog_token=%u req_interval=%u",
		   MAC2STR(addr), dialog_token, req_interval);

	if (req_interval == 0) {
		sta->tim_bcast_enabled = 0;
		sta->tim_bcast_interval = 0;
		wpa_printf(MSG_DEBUG,
			   "WNM: TIM Broadcast cancelled by " MACSTR,
			   MAC2STR(addr));
		ieee802_11_send_wnm_tim_bcast_resp(hapd, addr, dialog_token,
						   0, 0, 0, 0, 0);
		if (hostapd_drv_wnm_tim_bcast_set(hapd, addr, 0, 0, 0, 0, 0))
			wpa_printf(MSG_DEBUG,
				   "WNM: Failed to clear TIM Broadcast in driver for "
				   MACSTR, MAC2STR(addr));
		return;
	}

	negotiated = req_interval;
	if (hapd->conf->wnm_tim_bcast_high_rate &&
	    negotiated > hapd->conf->wnm_tim_bcast_high_rate)
		negotiated = hapd->conf->wnm_tim_bcast_high_rate;

	offset = (u8) (sta->aid % negotiated);

	sta->tim_bcast_enabled   = 1;
	sta->tim_bcast_interval  = negotiated;
	sta->tim_bcast_offset    = offset;
	sta->tim_bcast_high_rate = hapd->conf->wnm_tim_bcast_high_rate;
	sta->tim_bcast_low_rate  = hapd->conf->wnm_tim_bcast_low_rate;

	wpa_printf(MSG_DEBUG,
		   "WNM: TIM Broadcast negotiated for " MACSTR
		   " req=%u negotiated=%u offset=%u high_rate=%u low_rate=%u",
		   MAC2STR(addr), req_interval, negotiated, offset,
		   sta->tim_bcast_high_rate, sta->tim_bcast_low_rate);

	ieee802_11_send_wnm_tim_bcast_resp(hapd, addr, dialog_token,
					   0 /* accept */,
					   negotiated, offset,
					   sta->tim_bcast_high_rate,
					   sta->tim_bcast_low_rate);

	if (hostapd_drv_wnm_tim_bcast_set(hapd, addr,
					   negotiated, offset,
					   sta->tim_bcast_high_rate,
					   sta->tim_bcast_low_rate,
					   1 /* enable */))
		wpa_printf(MSG_DEBUG,
			   "WNM: Failed to set TIM Broadcast in driver for "
			   MACSTR, MAC2STR(addr));
	else
		wpa_printf(MSG_DEBUG,
			   "WNM: TIM Broadcast set in driver for " MACSTR,
			   MAC2STR(addr));
}


/* Standalone TFS Request action frame (Category=10, Action=13). */
static void ieee802_11_rx_tfs_req(struct hostapd_data *hapd, const u8 *addr,
				   const u8 *payload, size_t plen)
{
	u8 dialog_token;
	u8 *tfs_resp_ie;
	u16 tfs_resp_len;
	u16 tfs_del_len = 0; /* used for NULL-buf TFS_IE_DEL calls */
	u8 *buf;
	struct ieee80211_mgmt *mgmt;
	u8 *pos;
	struct sta_info *sta;

	if (plen < 1) {
		wpa_printf(MSG_DEBUG, "WNM: Too short TFS Request from " MACSTR,
			   MAC2STR(addr));
		return;
	}

	if (!hapd->conf->wnm_tfs) {
		wpa_printf(MSG_DEBUG, "WNM: Ignore TFS Request from " MACSTR
			   " - wnm_tfs not enabled", MAC2STR(addr));
		return;
	}

	sta = ap_get_sta(hapd, addr);
	if (!sta) {
		wpa_printf(MSG_DEBUG,
			   "WNM: TFS Request from unknown STA " MACSTR,
			   MAC2STR(addr));
		return;
	}

	dialog_token = *payload++;
	plen--;

	wpa_printf(MSG_DEBUG, "WNM: TFS Request from " MACSTR
		   " dialog_token=%u ie_bytes=%zu",
		   MAC2STR(addr), dialog_token, plen);

	tfs_resp_ie = os_zalloc(MAX_TFS_IE_LEN);
	if (!tfs_resp_ie) {
		wpa_printf(MSG_ERROR, "WNM TFS: OOM for response IE buffer");
		return;
	}

	buf = os_zalloc(IEEE80211_HDRLEN + WNM_TFS_RESP_ACTION_HDR_LEN + MAX_TFS_IE_LEN);
	if (!buf) {
		wpa_printf(MSG_ERROR, "WNM TFS: OOM for response frame buffer");
		os_free(tfs_resp_ie);
		return;
	}

	tfs_resp_len = 0;

	if (plen == 0) {
		/* Zero TFS Request elements cancels all existing agreements. */
		wpa_printf(MSG_DEBUG, "WNM: TFS cancel-all from " MACSTR,
			   MAC2STR(addr));
		ieee80211_11_set_tfs_ie(hapd, addr, NULL, &tfs_del_len,
					WNM_SLEEP_TFS_IE_DEL);
	} else if (plen > 0xFFFF) {
		wpa_printf(MSG_ERROR,
			   "WNM: TFS Request IE length too large from "
			   MACSTR " (%zu)", MAC2STR(addr), plen);
		os_free(tfs_resp_ie);
		os_free(buf);
		return;
	} else {
		/* Driver returns per-rule status; build the response IE's */
		tfs_resp_len = MAX_TFS_IE_LEN;
		if (wnm_install_tfs_rules(hapd, addr, payload, (u16)plen,
					  tfs_resp_ie, &tfs_resp_len) < 0) {
			wpa_printf(MSG_ERROR,
				   "WNM: TFS rule install failed for " MACSTR,
				   MAC2STR(addr));
			tfs_resp_len = 0;
		}
	}

	/* Build and send TFS Response action frame */
	mgmt = (struct ieee80211_mgmt *)buf;
	mgmt->frame_control = IEEE80211_FC(WLAN_FC_TYPE_MGMT,
					   WLAN_FC_STYPE_ACTION);
	os_memcpy(mgmt->da, addr, ETH_ALEN);
	os_memcpy(mgmt->sa, wnm_ap_get_own_addr(hapd, sta), ETH_ALEN);
	os_memcpy(mgmt->bssid, wnm_ap_get_own_addr(hapd, sta), ETH_ALEN);
	pos = buf + IEEE80211_HDRLEN;
	*pos++ = WLAN_ACTION_WNM;
	*pos++ = WNM_TFS_RESP;
	*pos++ = dialog_token;

	if (tfs_resp_len > 0) {
		os_memcpy(pos, tfs_resp_ie, tfs_resp_len);
		pos += tfs_resp_len;
	}

	wpa_printf(MSG_DEBUG, "WNM: Sending TFS Response to " MACSTR
		   " dialog_token=%u", MAC2STR(addr), dialog_token);
	if (hostapd_drv_send_mlme(hapd, buf, pos - buf, 0, NULL, 0, 0, 0, 0) < 0)
		wpa_printf(MSG_DEBUG,
			   "WNM: Failed to send TFS Response to " MACSTR,
			   MAC2STR(addr));

	os_free(tfs_resp_ie);
	os_free(buf);
}


int ieee802_11_rx_wnm_action_ap(struct hostapd_data *hapd,
				const struct ieee80211_mgmt *mgmt, size_t len)
{
	u8 action;
	const u8 *payload;
	size_t plen;

	if (len < IEEE80211_HDRLEN + 2)
		return -1;

	payload = ((const u8 *) mgmt) + IEEE80211_HDRLEN + 1;
	action = *payload++;
	plen = len - IEEE80211_HDRLEN - 2;

	switch (action) {
	case WNM_EVENT_REPORT:
		ieee802_11_rx_wnm_event_report(hapd, mgmt->sa, payload,
					       plen);
		return 0;
	case WNM_BSS_TRANS_MGMT_QUERY:
		hapd->openwrt_stats.wnm.bss_transition_query_rx++;
		ieee802_11_rx_bss_trans_mgmt_query(hapd, mgmt->sa, payload,
						   plen);
		return 0;
	case WNM_BSS_TRANS_MGMT_RESP:
		hapd->openwrt_stats.wnm.bss_transition_response_rx++;
		ieee802_11_rx_bss_trans_mgmt_resp(hapd, mgmt->sa, payload,
						  plen);
		return 0;
	case WNM_SLEEP_MODE_REQ:
		ieee802_11_rx_wnmsleep_req(hapd, mgmt->sa, payload, plen);
		return 0;
	case WNM_NOTIFICATION_REQ:
		ieee802_11_rx_wnm_notification_req(hapd, mgmt->sa, payload,
						   plen);
		return 0;
	case WNM_COLLOCATED_INTERFERENCE_REPORT:
		ieee802_11_rx_wnm_coloc_intf_report(hapd, mgmt->sa, payload,
						    plen);
		return 0;
	case WNM_TIM_BROADCAST_REQ:
		ieee802_11_rx_wnm_tim_bcast_req(hapd, mgmt->sa, payload,
					        (int) plen);
		return 0;
	case WNM_TFS_REQ:
		ieee802_11_rx_tfs_req(hapd, mgmt->sa, payload, plen);
		return 0;
	}

	wpa_printf(MSG_DEBUG, "WNM: Unsupported WNM Action %u from " MACSTR,
		   action, MAC2STR(mgmt->sa));
	return -1;
}


int wnm_send_disassoc_imminent(struct hostapd_data *hapd,
			       struct sta_info *sta, int disassoc_timer)
{
	u8 buf[1000], *pos;
	struct ieee80211_mgmt *mgmt;
	const u8 *own_addr = wnm_ap_get_own_addr(hapd, sta);

	os_memset(buf, 0, sizeof(buf));
	mgmt = (struct ieee80211_mgmt *) buf;
	mgmt->frame_control = IEEE80211_FC(WLAN_FC_TYPE_MGMT,
					   WLAN_FC_STYPE_ACTION);
	os_memcpy(mgmt->da, sta->addr, ETH_ALEN);
	os_memcpy(mgmt->sa, own_addr, ETH_ALEN);
	os_memcpy(mgmt->bssid, own_addr, ETH_ALEN);
	mgmt->u.action.category = WLAN_ACTION_WNM;
	mgmt->u.action.u.bss_tm_req.action = WNM_BSS_TRANS_MGMT_REQ;
	mgmt->u.action.u.bss_tm_req.dialog_token = 1;
	mgmt->u.action.u.bss_tm_req.req_mode =
		WNM_BSS_TM_REQ_DISASSOC_IMMINENT;
	mgmt->u.action.u.bss_tm_req.disassoc_timer =
		host_to_le16(disassoc_timer);
	mgmt->u.action.u.bss_tm_req.validity_interval = 0;

	pos = mgmt->u.action.u.bss_tm_req.variable;

	hapd->openwrt_stats.wnm.bss_transition_request_tx++;
	wpa_printf(MSG_DEBUG, "WNM: Send BSS Transition Management Request frame to indicate imminent disassociation (disassoc_timer=%d) to "
		   MACSTR, disassoc_timer, MAC2STR(sta->addr));
	if (hostapd_drv_send_mlme(hapd, buf, pos - buf, 0, NULL, 0, 0, 0, 0) < 0) {
		wpa_printf(MSG_DEBUG, "Failed to send BSS Transition "
			   "Management Request frame");
		return -1;
	}

	return 0;
}


static void set_disassoc_timer(struct hostapd_data *hapd, struct sta_info *sta,
			       int disassoc_timer)
{
	int timeout, beacon_int;

	/*
	 * Prevent STA from reconnecting using cached PMKSA to force
	 * full authentication with the authentication server (which may
	 * decide to reject the connection),
	 */
	wpa_auth_pmksa_remove(hapd->wpa_auth, sta->addr);

	beacon_int = hapd->iconf->beacon_int;
	if (beacon_int < 1)
		beacon_int = 100; /* best guess */
	/* Calculate timeout in ms based on beacon_int in TU */
	timeout = disassoc_timer * beacon_int * 128 / 125;
	wpa_printf(MSG_DEBUG, "Disassociation timer for " MACSTR
		   " set to %d ms", MAC2STR(sta->addr), timeout);

	sta->timeout_next = STA_DISASSOC_FROM_CLI;
	eloop_cancel_timeout(ap_handle_timer, hapd, sta);
	eloop_register_timeout(timeout / 1000,
			       timeout % 1000 * 1000,
			       ap_handle_timer, hapd, sta);
}


int wnm_send_ess_disassoc_imminent(struct hostapd_data *hapd,
				   struct sta_info *sta, const char *url,
				   int disassoc_timer)
{
	u8 buf[1000], *pos;
	struct ieee80211_mgmt *mgmt;
	size_t url_len;
	const u8 *own_addr = wnm_ap_get_own_addr(hapd, sta);

	os_memset(buf, 0, sizeof(buf));
	mgmt = (struct ieee80211_mgmt *) buf;
	mgmt->frame_control = IEEE80211_FC(WLAN_FC_TYPE_MGMT,
					   WLAN_FC_STYPE_ACTION);
	os_memcpy(mgmt->da, sta->addr, ETH_ALEN);
	os_memcpy(mgmt->sa, own_addr, ETH_ALEN);
	os_memcpy(mgmt->bssid, own_addr, ETH_ALEN);
	mgmt->u.action.category = WLAN_ACTION_WNM;
	mgmt->u.action.u.bss_tm_req.action = WNM_BSS_TRANS_MGMT_REQ;
	mgmt->u.action.u.bss_tm_req.dialog_token = 1;
	mgmt->u.action.u.bss_tm_req.req_mode =
		WNM_BSS_TM_REQ_DISASSOC_IMMINENT |
		WNM_BSS_TM_REQ_ESS_DISASSOC_IMMINENT;
	mgmt->u.action.u.bss_tm_req.disassoc_timer =
		host_to_le16(disassoc_timer);
	mgmt->u.action.u.bss_tm_req.validity_interval = 0x01;

	pos = mgmt->u.action.u.bss_tm_req.variable;

	/* Session Information URL */
	url_len = os_strlen(url);
	if (url_len > 255)
		return -1;
	*pos++ = url_len;
	os_memcpy(pos, url, url_len);
	pos += url_len;

	if (hostapd_drv_send_mlme(hapd, buf, pos - buf, 0, NULL, 0, 0, 0, 0) < 0) {
		wpa_printf(MSG_DEBUG, "Failed to send BSS Transition "
			   "Management Request frame");
		return -1;
	}

	hapd->openwrt_stats.wnm.bss_transition_request_tx++;
	if (disassoc_timer) {
		/* send disassociation frame after time-out */
		set_disassoc_timer(hapd, sta, disassoc_timer);
	}

	return 0;
}


int wnm_send_bss_tm_req(struct hostapd_data *hapd, struct sta_info *sta,
			u8 req_mode, int disassoc_timer, int disassoc_sta,
			u8 valid_int,
			const u8 *bss_term_dur, u8 dialog_token,
			const char *url, const u8 *nei_rep, size_t nei_rep_len,
			const u8 *mbo_attrs, size_t mbo_len)
{
	u8 *buf, *pos;
	struct ieee80211_mgmt *mgmt;
	size_t url_len;
	const u8 *own_addr = wnm_ap_get_own_addr(hapd, sta);

	if (sta)
		wpa_printf(MSG_DEBUG, "WNM: Send BSS Transition Management Request to "
			   MACSTR
			   " req_mode=0x%x disassoc_timer=%d valid_int=0x%x dialog_token=%u",
			   MAC2STR(sta->addr), req_mode, disassoc_timer, valid_int,
			   dialog_token);
	else
		wpa_printf(MSG_DEBUG, "WNM: broadcast BSS Transition Management Request"
			   "req_mode=0x%x disassoc_timer=%d valid_int=0x%x dialog_token=%u",
			   req_mode, disassoc_timer, valid_int, dialog_token);

	buf = os_zalloc(1000 + nei_rep_len + mbo_len);
	if (buf == NULL)
		return -1;
	mgmt = (struct ieee80211_mgmt *) buf;
	mgmt->frame_control = IEEE80211_FC(WLAN_FC_TYPE_MGMT,
					   WLAN_FC_STYPE_ACTION);
	if (sta)
		os_memcpy(mgmt->da, sta->addr, ETH_ALEN);
	else
		os_memcpy(mgmt->da, broadcast_ether_addr, ETH_ALEN);
	os_memcpy(mgmt->sa, own_addr, ETH_ALEN);
	os_memcpy(mgmt->bssid, own_addr, ETH_ALEN);
	mgmt->u.action.category = WLAN_ACTION_WNM;
	mgmt->u.action.u.bss_tm_req.action = WNM_BSS_TRANS_MGMT_REQ;
	mgmt->u.action.u.bss_tm_req.dialog_token = dialog_token;
	mgmt->u.action.u.bss_tm_req.req_mode = req_mode;
	mgmt->u.action.u.bss_tm_req.disassoc_timer =
		host_to_le16(disassoc_timer);
	mgmt->u.action.u.bss_tm_req.validity_interval = valid_int;

	pos = mgmt->u.action.u.bss_tm_req.variable;

	if ((req_mode & WNM_BSS_TM_REQ_BSS_TERMINATION_INCLUDED) &&
	    bss_term_dur) {
		os_memcpy(pos, bss_term_dur, 12);
		pos += 12;
	}

	if (url) {
		/* Session Information URL */
		url_len = os_strlen(url);
		if (url_len > 255) {
			os_free(buf);
			return -1;
		}

		*pos++ = url_len;
		os_memcpy(pos, url, url_len);
		pos += url_len;
	}

	if (nei_rep) {
		os_memcpy(pos, nei_rep, nei_rep_len);
		pos += nei_rep_len;
	}

	if (mbo_len > 0) {
		pos += mbo_add_ie(pos, buf + sizeof(buf) - pos, mbo_attrs,
				  mbo_len);
	}

	if (hostapd_drv_send_mlme(hapd, buf, pos - buf, 0, NULL, 0, 0, 0, 0) < 0) {
		wpa_printf(MSG_DEBUG,
			   "Failed to send BSS Transition Management Request frame");
		os_free(buf);
		return -1;
	}
	os_free(buf);

	hapd->openwrt_stats.wnm.bss_transition_request_tx++;

#ifdef CONFIG_IEEE80211BE
	/*
	 * Optional ML reconfig path for STA-initiated reconfig via BTM:
	 * If DISASSOC_IMMINENT and Neighbor Report includes a Basic Multi-Link
	 * subelement, start per-link disassoc only on affiliated links NOT present
	 * in the union of Common-Info Own Link-ID and Per-STA Profile Link-IDs.
	 */
	if (disassoc_sta && ap_sta_is_mld(hapd, sta) &&
	    (req_mode & WNM_BSS_TM_REQ_DISASSOC_IMMINENT) &&
	    nei_rep && nei_rep_len) {
		u32 pref_links =
			wnm_neighbor_report_get_pref_link_mask(nei_rep, nei_rep_len);
		if (pref_links) {
			struct hostapd_data *hapd_ptr;

			for_each_mld_link(hapd_ptr, hapd) {
				int link_id = hapd_ptr->mld_link_id;
				struct sta_info *link_sta;

				if (!sta->mld_info.links[link_id].valid)
					continue;

				/* Keep links explicitly referenced by NR/BMLE */
				if (pref_links & BIT(link_id))
					continue;

				link_sta = ap_get_sta(hapd_ptr, sta->addr);
				if (!link_sta)
					continue;

				set_disassoc_timer(hapd_ptr, link_sta, disassoc_timer);
				wpa_printf(MSG_DEBUG,
					   "WNM: DISASSOC_IMMINENT + NR/BMLE: link_id=%d started per-link disassoc timer(s) for "
					   MACSTR, link_id, MAC2STR(sta->addr));
			}
			return 0;
		}
	}
#endif /* CONFIG_IEEE80211BE */

	if (disassoc_sta && disassoc_timer && sta) {
#ifdef CONFIG_IEEE80211BE
		/* Link removal is scheduled only when the Link Removal Imminent
		 * field is set to 1 in BTM as per IEEE Std 802.11be-2024,
		 * 9.6.13.9 (BSS Transition Management Request frame format);
		 * else schedule full disconnection.
		 */
		if (ap_sta_is_mld(hapd, sta) &&
		    (req_mode & WNM_BSS_TM_REQ_LINK_REMOVAL_IMMINENT)) {
			int i;
			unsigned int links = 0;

			for (i = 0; i < MAX_NUM_MLD_LINKS; i++) {
				if (sta->mld_info.links[i].valid)
					links++;
			}

			if (links > 1) {
				wpa_printf(MSG_DEBUG,
					   "WNM: Only terminating one link - other links remains associated for "
					   MACSTR,
					   MAC2STR(sta->mld_info.common_info.mld_addr));
				return 0;
			}
		}
#endif /* CONFIG_IEEE80211BE */

		/* send disassociation frame after time-out */
		set_disassoc_timer(hapd, sta, disassoc_timer);
	}

	return 0;
}


int wnm_send_coloc_intf_req(struct hostapd_data *hapd, struct sta_info *sta,
			    unsigned int auto_report, unsigned int timeout)
{
	u8 buf[100], *pos;
	struct ieee80211_mgmt *mgmt;
	u8 dialog_token = 1;
	const u8 *own_addr = wnm_ap_get_own_addr(hapd, sta);

	if (auto_report > 3 || timeout > 63)
		return -1;
	os_memset(buf, 0, sizeof(buf));
	mgmt = (struct ieee80211_mgmt *) buf;
	mgmt->frame_control = IEEE80211_FC(WLAN_FC_TYPE_MGMT,
					   WLAN_FC_STYPE_ACTION);
	os_memcpy(mgmt->da, sta->addr, ETH_ALEN);
	os_memcpy(mgmt->sa, own_addr, ETH_ALEN);
	os_memcpy(mgmt->bssid, own_addr, ETH_ALEN);
	mgmt->u.action.category = WLAN_ACTION_WNM;
	mgmt->u.action.u.coloc_intf_req.action =
		WNM_COLLOCATED_INTERFERENCE_REQ;
	mgmt->u.action.u.coloc_intf_req.dialog_token = dialog_token;
	mgmt->u.action.u.coloc_intf_req.req_info = auto_report | (timeout << 2);
	pos = &mgmt->u.action.u.coloc_intf_req.req_info;
	pos++;

	wpa_printf(MSG_DEBUG, "WNM: Sending Collocated Interference Request to "
		   MACSTR " (dialog_token=%u auto_report=%u timeout=%u)",
		   MAC2STR(sta->addr), dialog_token, auto_report, timeout);
	if (hostapd_drv_send_mlme(hapd, buf, pos - buf, 0, NULL, 0, 0, 0, 0) < 0) {
		wpa_printf(MSG_DEBUG,
			   "WNM: Failed to send Collocated Interference Request frame");
		return -1;
	}

	return 0;
}
