"""Comprehensive local unit tests for NetPulse UXI codecs, storage, RCA, A/B & AI."""

import os
import struct
import tempfile
import time
import unittest

from netpulse.common.protocol_codecs import (
    DHCP_MAGIC_COOKIE,
    build_dhcp_discover,
    build_dns_query,
    compute_itu_g107_mos,
    decode_radiotap_80211,
    parse_80211_ies,
    parse_dhcp_packet,
    parse_dns_response,
)
from netpulse.server.ai_diag import generate_ai_diagnosis
from netpulse.server.rca import analyze_rca, compare_ab_snapshots, compute_health_score
from netpulse.server.storage import Storage


class TestProtocolCodecs(unittest.TestCase):
    def test_dhcp_discover_and_offer_parse(self):
        mac = bytes.fromhex("026e70aabbcc")
        xid, pkt = build_dhcp_discover(mac)
        self.assertGreaterEqual(len(pkt), 300)

        # Build a synthetic DHCP OFFER matching xid
        hdr = struct.pack("!BBBBIHHIIII", 2, 1, 6, 0, xid, 0, 0x8000, 0, 0xAC100264, 0xAC100201, 0)
        chaddr = mac + b"\x00" * 10
        body = b"\x00" * 192
        opts = (
            DHCP_MAGIC_COOKIE
            + b"\x35\x01\x02"  # OFFER
            + b"\x36\x04\xac\x10\x02\x01"  # Server ID 172.16.2.1
            + b"\x01\x04\xff\xff\xff\x00"  # Mask 255.255.255.0
            + b"\x03\x04\xac\x10\x02\xfe"  # Router 172.16.2.254
            + b"\x06\x04\xdf\x05\x05\x05"  # DNS 223.5.5.5
            + b"\x33\x04\x00\x00\x0e\x10"  # Lease 3600
            + b"\xff"
        )
        parsed = parse_dhcp_packet(hdr + chaddr + body + opts)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["msg_type"], "OFFER")
        self.assertEqual(parsed["server_id"], "172.16.2.1")
        self.assertEqual(parsed["yiaddr"], "172.16.2.100")
        self.assertEqual(parsed["routers"], ["172.16.2.254"])
        self.assertEqual(parsed["lease_time"], 3600)

    def test_dns_wire_build_and_parse(self):
        txid, q = build_dns_query("www.baidu.com", "A", edns=True)
        self.assertGreater(len(q), 20)
        # Synthetic DNS response with 1 A record 1.2.3.4 TTL 120
        hdr = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0)
        qsec = b"\x03www\x05baidu\x03com\x00" + struct.pack("!HH", 1, 1)
        ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 120, 4) + b"\x01\x02\x03\x04"
        parsed = parse_dns_response(hdr + qsec + ans)
        self.assertEqual(parsed["rcode"], "NOERROR")
        self.assertEqual(parsed["answers"], ["1.2.3.4"])
        self.assertEqual(parsed["min_ttl"], 120)

    def test_80211_ie_and_radiotap_decode(self):
        # Build IEs: SSID="leo_home", QBSS (5 STAs, util=128 -> ~50.2%), 11k, 11v, 11r, VHT 80MHz, HE (Wi-Fi 6)
        ies = (
            b"\x00\x08leo_home"
            + b"\x0b\x05\x05\x00\x80\x00\x00"  # QBSS
            + b"\x36\x03\x01\x02\x00"  # 802.11r Mobility Domain
            + b"\x46\x05\x00\x00\x00\x00\x00"  # 802.11k RM
            + b"\x7f\x04\x00\x00\x08\x00"  # 802.11v BSS Transition
            + b"\xc0\x05\x01\x00\x00\x00\x00"  # VHT Op 80MHz
            + b"\xff\x04\x23\x00\x00\x00"  # HE Caps (Wi-Fi 6)
        )
        info = parse_80211_ies(ies)
        self.assertEqual(info["ssid"], "leo_home")
        self.assertTrue(info["dot11k"])
        self.assertTrue(info["dot11v"])
        self.assertTrue(info["dot11r"])
        self.assertEqual(info["channel_width_mhz"], 80)
        self.assertIn("Wi-Fi 6", info["wifi_gen"])
        self.assertEqual(info["qbss_stations"], 5)
        self.assertAlmostEqual(info["qbss_util_pct"], 50.2, places=1)

        # Wrap into Radiotap + 802.11 Beacon frame
        # Present: Channel (bit 3) + Antenna signal (bit 5) = 0x28
        rt = struct.pack("<BBHIHHb", 0, 0, 13, 0x28, 5745, 0x0140, -45)
        fc = struct.pack("<HH", 0x0080, 0)  # Beacon
        addrs = b"\xff" * 6 + bytes.fromhex("ccd083e70e33") * 2 + b"\x00\x00"
        fixed = b"\x00" * 12
        dec = decode_radiotap_80211(rt + fc + addrs + fixed + ies)
        self.assertEqual(dec["kind"], "beacon")
        self.assertEqual(dec["channel"], 149)
        self.assertEqual(dec["rssi_dbm"], -45)
        self.assertEqual(dec["ssid"], "leo_home")

    def test_voip_mos(self):
        self.assertGreater(compute_itu_g107_mos(15.0, 2.0, 0.0), 4.2)
        self.assertLess(compute_itu_g107_mos(300.0, 50.0, 15.0), 2.5)


class TestStorageAndRCA(unittest.TestCase):
    def test_storage_tiered_rollup_and_ttl(self):
        with tempfile.TemporaryDirectory() as td:
            db = Storage(os.path.join(td, "test.db"))
            now = time.time()
            samples = [
                (now - 120 + i * 10, "p1", "wired", "gw_rtt_ms", "", 2.0 + i * 0.5, "ms", "{}")
                for i in range(6)
            ]
            # Add an expired raw point (>24h ago)
            samples.append((now - 90000, "p1", "wired", "gw_rtt_ms", "", 99.0, "ms", "{}"))
            db.insert_samples(samples)
            stats = db.run_compaction(now=now)
            self.assertGreaterEqual(stats["rolled_1m"], 1)
            self.assertGreaterEqual(stats["rolled_1h"], 1)
            self.assertEqual(stats["pruned_raw"], 1)
            res = db.query_timeseries("p1", "gw_rtt_ms", iface_role="wired", start_ts=now - 3600, end_ts=now)
            self.assertEqual(len(res["points"]), 6)
            db.close()

    def test_rca_half_duplex_and_ab_compare(self):
        wired = {
            "iface": "eth1",
            "available": True,
            "l1": {"iface": "eth1", "speed": "1000Mb/s", "duplex": "Half", "link_up": True},
            "lldp": {"sys_name": "Home-H3C-5130-HPWER", "port_id": "GigabitEthernet1/0/2", "mgmt_ip": "172.16.2.252"},
            "gw_rtt_ms": 1.2,
            "ext_loss_pct": 0.0,
        }
        wifi = {
            "iface": "wlan0",
            "available": True,
            "gw_rtt_ms": 3.5,
            "ext_loss_pct": 0.0,
            "rf": {"ssid": "leo_home", "signal_dbm": -45, "tx_retry_pct": 1.2},
        }
        score = compute_health_score(wired, wifi)
        self.assertLess(score, 85.0)
        rca = analyze_rca("edge-172-16-2-26", wired, wifi)
        self.assertEqual(rca["severity"], "critical")
        self.assertIn("双工", rca["fault_domain"])

        # Test Before/After A/B comparison
        before = {"id": "b1", "label": "Before", "metrics": {"health_score": 72.0, "wifi_gw_rtt_ms": 48.0, "wifi_ext_loss_pct": 8.0}}
        after = {"id": "a1", "label": "After", "metrics": {"health_score": 96.0, "wifi_gw_rtt_ms": 4.2, "wifi_ext_loss_pct": 0.0}}
        diff = compare_ab_snapshots(before, after)
        self.assertEqual(diff["verdict"], "IMPROVED")
        self.assertEqual(diff["improved_count"], 3)

        # Test AI deterministic fallback
        rep = generate_ai_diagnosis({"enabled": False}, {"rca": rca, "latest_snapshot": {"health_score": score, "wired": wired, "wireless": wifi}})
        self.assertEqual(rep["mode"], "heuristic")
        self.assertIn("Home-H3C-5130-HPWER", rep["report_md"])


if __name__ == "__main__":
    unittest.main()
