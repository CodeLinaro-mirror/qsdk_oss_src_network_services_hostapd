# 6 GHz repeater AFC power-mode tests
#Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
#SPDX-License-Identifier: BSD-3-Clause
import time

import hostapd
from utils import HwsimSkip, check_sae_capab, clear_regdom, he_6ghz_supported, wait_regdom_changes

AFC_EVENT_REQ = "TEST_AFC_EVENT status=0 hw_idx=0 server_status=0 req_id=1 " \
                 "exp_date=20990101 exp_time=0 freq_low=5925 freq_high=7125 " \
                 "psd=23 op_class=131 channel=5 eirp=36"


def _check_6ghz(dev):
    check_sae_capab(dev)
    dev.cmd_execute(['iw', 'reg', 'set', 'CA'])
    wait_regdom_changes(dev)
    if not he_6ghz_supported(5975):
        raise HwsimSkip("6 GHz channel 5975 MHz not supported after reg set CA")


def _he_6ghz_params(ssid, power_mode="2", bpm="0"):
    return {
        "ssid": ssid,
        "country_code": "CA",
        "hw_mode": "a",
        "channel": "5",
        "op_class": "131",
        "he_oper_centr_freq_seg0_idx": "5",
        "ieee80211ax": "1",
        "ieee80211d": "1",
        "ieee80211h": "1",
        "wpa": "2",
        "rsn_pairwise": "CCMP",
        "wpa_key_mgmt": "SAE",
        "sae_pwe": "1",
        "sae_password": "password",
        "ieee80211w": "2",
        "he_6ghz_reg_pwr_type": power_mode,
        "enable_best_power_mode": bpm,
    }


def _eht_6ghz_punctured_params(ssid, power_mode="2"):
    params = _he_6ghz_params(ssid, power_mode=power_mode, bpm="0")
    params["ieee80211be"] = "1"
    params["op_class"] = "133"
    params["channel"] = "5"
    params["he_oper_centr_freq_seg0_idx"] = "7"
    params["eht_oper_centr_freq_seg0_idx"] = "7"
    params["punct_bitmap"] = "0x0001"
    return params


def _add_6ghz_ap(apdev, params):
    try:
        return hostapd.add_ap(apdev, params, set_channel=False)
    except Exception as e:
        if str(e) == "AP startup failed":
            raise HwsimSkip("6 GHz AP startup failed in current regulatory setup")
        raise


def _connect_6ghz_sta(dev, ssid):
    dev.set("sae_pwe", "1")
    dev.set("sae_groups", "")
    dev.connect(ssid, sae_password="password", key_mgmt="SAE",
                ieee80211w="2", scan_freq="5975")


def _request_ok(hapd, cmd):
    res = hapd.request(cmd)
    if "OK" not in res:
        raise Exception("%s failed: %s" % (cmd, res))


def _wait_power_mode(hapd, mode, timeout=5):
    end = time.time() + timeout
    while time.time() < end:
        if hapd.get_status_field("he_6ghz_reg_pwr_type") == str(mode):
            return True
        time.sleep(0.1)
    return False


def _set_backhaul_state(hapd, state="COMPLETED", ifname=None):
    cmd = "TEST_AFC_BHSTA state=%s" % state
    if ifname:
        cmd += " ifname=%s" % ifname
    _request_ok(hapd, cmd)


def _clear_backhaul_state(hapd):
    _request_ok(hapd, "TEST_AFC_BHSTA clear")


def _set_power_mode_event(hapd, mode, expected_mode=None):
    cmd = "TEST_6GHZ_POWER_MODE_EVENT mode=%d" % mode
    if expected_mode is not None:
        cmd += " expected_mode=%d" % expected_mode
    _request_ok(hapd, cmd)


def test_6ghz_unsolicited_driver_power_mode_update(dev, apdev):
    """hostapd accepts unsolicited driver 6 GHz power-mode update"""
    _check_6ghz(dev[0])
    hapd = None
    try:
        hapd = _add_6ghz_ap(apdev[0], _he_6ghz_params("afc-unsol", "0"))
        if hapd.get_status_field("he_6ghz_reg_pwr_type") != "0":
            raise Exception("AP did not start in LPI")

        _set_power_mode_event(hapd, 2)
        if not _wait_power_mode(hapd, 2):
            raise Exception("Unsolicited VLP power-mode update was not accepted")
    finally:
        clear_regdom(hapd, dev)


def test_6ghz_pending_power_mode_mismatch_rejected(dev, apdev):
    """hostapd rejects mismatched completion for pending power-mode change"""
    _check_6ghz(dev[0])
    hapd = None
    try:
        hapd = _add_6ghz_ap(apdev[0], _he_6ghz_params("afc-pending", "2"))
        if hapd.get_status_field("he_6ghz_reg_pwr_type") != "2":
            raise Exception("AP did not start in VLP")

        _set_power_mode_event(hapd, 0, expected_mode=1)
        time.sleep(0.2)
        if hapd.get_status_field("he_6ghz_reg_pwr_type") != "2":
            raise Exception("Mismatched pending power-mode completion was accepted")
    finally:
        clear_regdom(hapd, dev)


def test_6ghz_connected_repeater_afc_success_no_immediate_csa(dev, apdev):
    """Connected repeater stores AFC success without immediate channel switch"""
    _check_6ghz(dev[0])
    root = None
    repeater = None
    try:
        root = _add_6ghz_ap(apdev[0], _he_6ghz_params("afc-root", "1"))
        repeater = _add_6ghz_ap(apdev[1], _he_6ghz_params("afc-re", "2", bpm="1"))
        _connect_6ghz_sta(dev[0], "afc-root")
        root.wait_sta()
        _set_backhaul_state(repeater, ifname=dev[0].ifname)

        freq = repeater.get_status_field("freq")
        _request_ok(repeater, AFC_EVENT_REQ)
        ev = repeater.wait_event(["AP-CSA-FINISHED",
                                  "CTRL-EVENT-CHANNEL-SWITCH"], timeout=6)
        if ev is not None:
            raise Exception("Connected repeater started channel switch: " + ev)
        if repeater.get_status_field("freq") != freq:
            raise Exception("Connected repeater changed channel on AFC success")
        if dev[0].get_status_field("wpa_state") != "COMPLETED":
            raise Exception("Backhaul STA disconnected on AFC success")
    finally:
        if repeater:
            _clear_backhaul_state(repeater)
            repeater.request("DISABLE")
        dev[0].request("DISCONNECT")
        dev[0].set("sae_pwe", "0")
        clear_regdom(root, dev)



def test_eht_6ghz_punctured_power_mode_state_preserved(dev, apdev):
    """Punctured 6 GHz AP keeps puncturing state across power-mode event"""
    _check_6ghz(dev[0])
    hapd = None
    try:
        hapd = _add_6ghz_ap(apdev[0], _eht_6ghz_punctured_params("afc-punct"))
        before = hapd.get_status()
        if before.get("he_6ghz_reg_pwr_type") != "2":
            raise Exception("AP did not start in VLP")
        if before.get("punct_bitmap") != "0x1":
            raise HwsimSkip("Puncturing override not active in this setup")

        _set_power_mode_event(hapd, 0)
        after = hapd.get_status()
        if after.get("he_6ghz_reg_pwr_type") != "0":
            raise Exception("Power-mode event did not update AP mode")
        if after.get("punct_bitmap") != "0x1":
            raise Exception("Puncturing bitmap changed across power-mode event")
    finally:
        clear_regdom(hapd, dev)
