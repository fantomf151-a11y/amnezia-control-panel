"""Unit tests for Amnezia Control Panel core modules and server agent."""

from __future__ import annotations

import base64
import io
import json
import struct
import sys
import tarfile
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import zlib
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.awg_client_rewrite import (  # noqa: E402
    build_amnezia_vpn_uri,
    build_client_conf_from_server,
    derive_wg_public_key,
    generate_wg_keypair,
    patch_amnezia_config,
    patch_awg_conf_endpoint,
    patch_vpn_uri,
)
from core.qr import (  # noqa: E402
    AMNEZIA_QR_MAGIC,
    encode_amnezia_qr_chunks,
    make_amnezia_qr_svgs_from_vpn_uri,
    make_qr_svg,
)
from core.config_parsers import (  # noqa: E402
    build_singbox_config,
    build_singbox_config_multi,
    parse_any_profile,
    parse_openvpn_profile,
    parse_proxy_uri,
    parse_shadowsocks_uri,
    parse_trojan_uri,
    parse_vless_uri,
    parse_wireguard_conf,
)
from core.ddns import update_cloudflare, update_duckdns  # noqa: E402
from core.deployer import AgentClient, _read_tar_json, make_progress_logger  # noqa: E402
from core.ssh_client import SSHManager  # noqa: E402
from core.storage import Store  # noqa: E402
from server_agent import acp_agent  # noqa: E402


class TestConfigParsers(unittest.TestCase):
    def test_wireguard_with_warp_reserved(self) -> None:
        raw = """
        [Interface]
        PrivateKey = cHJpdmF0ZWtleQ==
        Address = 172.16.0.2/32, 2606:4700:110::2/128
        MTU = 1280
        # Reserved = 12, 34, 56

        [Peer]
        PublicKey = cHVibGlja2V5
        PresharedKey = cHNr
        AllowedIPs = 0.0.0.0/0
        Endpoint = engage.cloudflareclient.com:2408
        """
        ob = parse_wireguard_conf(raw)
        self.assertEqual(ob["type"], "wireguard")
        self.assertEqual(ob["server"], "engage.cloudflareclient.com")
        self.assertEqual(ob["server_port"], 2408)
        self.assertEqual(ob["local_address"], ["172.16.0.2/32", "2606:4700:110::2/128"])
        self.assertEqual(ob["reserved"], [12, 34, 56])
        self.assertEqual(ob["pre_shared_key"], "cHNr")
        self.assertEqual(ob["mtu"], 1280)

    def test_vless_reality(self) -> None:
        uri = (
            "vless://11111111-2222-3333-4444-555555555555@example.com:443"
            "?encryption=none&flow=xtls-rprx-vision&security=reality"
            "&sni=yahoo.com&fp=chrome&pbk=PUBKEY123&sid=ab12&type=tcp#Test"
        )
        ob = parse_vless_uri(uri)
        self.assertEqual(ob["type"], "vless")
        self.assertEqual(ob["server"], "example.com")
        self.assertEqual(ob["server_port"], 443)
        self.assertEqual(ob["flow"], "xtls-rprx-vision")
        self.assertTrue(ob["tls"]["reality"]["enabled"])
        self.assertEqual(ob["tls"]["reality"]["public_key"], "PUBKEY123")
        self.assertEqual(ob["tls"]["reality"]["short_id"], "ab12")

    def test_shadowsocks_sip002_and_legacy(self) -> None:
        creds = base64.urlsafe_b64encode(b"aes-256-gcm:secretpass").decode().rstrip("=")
        ob1 = parse_shadowsocks_uri(f"ss://{creds}@ss.example.com:8388#MySS")
        self.assertEqual(ob1["type"], "shadowsocks")
        self.assertEqual(ob1["method"], "aes-256-gcm")
        self.assertEqual(ob1["password"], "secretpass")
        self.assertEqual(ob1["server_port"], 8388)

        legacy = base64.urlsafe_b64encode(b"chacha20-ietf-poly1305:pw2@1.2.3.4:9000").decode().rstrip("=")
        ob2 = parse_shadowsocks_uri(f"ss://{legacy}")
        self.assertEqual(ob2["server"], "1.2.3.4")
        self.assertEqual(ob2["method"], "chacha20-ietf-poly1305")

    def test_trojan_and_proxy(self) -> None:
        ob_t = parse_trojan_uri("trojan://mypw@tr.example.com:8443?sni=tr.example.com&type=ws&path=/ws")
        self.assertEqual(ob_t["type"], "trojan")
        self.assertEqual(ob_t["transport"]["type"], "ws")
        self.assertEqual(ob_t["transport"]["path"], "/ws")

        ob_s = parse_proxy_uri("socks5://user:pass@10.0.0.5:1080")
        self.assertEqual(ob_s["type"], "socks")
        self.assertEqual(ob_s["username"], "user")
        self.assertEqual(ob_s["password"], "pass")

    def test_openvpn_and_autodetect(self) -> None:
        ovpn = "client\ndev tun\nproto udp\nremote free.proton.test 1194\n"
        ob, preview = parse_openvpn_profile(ovpn)
        self.assertEqual(ob["type"], "http")
        self.assertEqual(ob["server"], "172.29.172.251")
        self.assertEqual(ob["server_port"], 8888)
        self.assertEqual(preview, "free.proton.test:1194")

        det, _, _ = parse_any_profile(ovpn)
        self.assertEqual(det, "openvpn")

    def test_build_singbox_config_modes(self) -> None:
        proxy_ob = {"type": "socks", "server": "1.1.1.1", "server_port": 1080}

        cfg_direct = build_singbox_config("direct", proxy_ob, ["openai.com"])
        self.assertEqual(cfg_direct["route"]["final"], "direct")
        self.assertEqual(cfg_direct["inbounds"][0]["type"], "tun")
        self.assertEqual(cfg_direct["inbounds"][0]["mtu"], 1280)
        self.assertEqual(cfg_direct["dns"]["strategy"], "ipv4_only")
        self.assertTrue(cfg_direct["inbounds"][0]["sniff"])
        self.assertTrue(cfg_direct["route"]["rules"][0]["ip_is_private"])
        self.assertNotIn("proxy", [o["tag"] for o in cfg_direct["outbounds"]])
        quic_block = {"inbound": ["tun-in"], "network": "udp", "port": 443, "outbound": "block"}
        self.assertNotIn(quic_block, cfg_direct["route"]["rules"])

        cfg_sel = build_singbox_config("selective", proxy_ob, ["OpenAI.com", "https://chatgpt.com/foo"])
        self.assertEqual(cfg_sel["route"]["final"], "direct")
        self.assertEqual(cfg_sel["inbounds"][0]["mtu"], 1280)
        self.assertEqual(cfg_sel["dns"]["strategy"], "ipv4_only")
        self.assertIn(quic_block, cfg_sel["route"]["rules"])
        self.assertIn({"inbound": ["probe-in"], "outbound": "proxy"}, cfg_sel["route"]["rules"])
        self.assertIn({"domain_suffix": ["openai.com", "chatgpt.com"], "outbound": "proxy"}, cfg_sel["route"]["rules"])
        self.assertIn("probe-in", [i["tag"] for i in cfg_sel["inbounds"]])

        cfg_all = build_singbox_config("all", proxy_ob, [])
        self.assertEqual(cfg_all["route"]["final"], "proxy")
        self.assertEqual(cfg_all["inbounds"][0]["mtu"], 1280)
        self.assertEqual(cfg_all["dns"]["strategy"], "ipv4_only")
        self.assertIn(quic_block, cfg_all["route"]["rules"])
        self.assertIn("proxy", [o["tag"] for o in cfg_all["outbounds"]])
        self.assertIn("probe-in", [i["tag"] for i in cfg_all["inbounds"]])

    def test_build_singbox_config_multi(self) -> None:
        entries = [
            {
                "rp_id": "rp1",
                "rp_name": "AI",
                "mode": "selective",
                "profile_id": "p1",
                "profile_name": "WARP 1",
                "profile_type": "warp",
                "outbound": {"type": "socks", "server": "1.1.1.1", "server_port": 1080},
                "domains": ["openai.com", "claude.ai"],
            },
            {
                "rp_id": "rp2",
                "rp_name": "Social",
                "mode": "selective",
                "profile_id": "p2",
                "profile_name": "WARP 2",
                "profile_type": "warp",
                "outbound": {"type": "socks", "server": "2.2.2.2", "server_port": 1080},
                "domains": ["instagram.com"],
            },
        ]
        cfg, probes = build_singbox_config_multi(entries)
        self.assertEqual(cfg["route"]["final"], "direct")
        tags = [o["tag"] for o in cfg["outbounds"]]
        self.assertIn("proxy_0", tags)
        self.assertIn("proxy_1", tags)
        self.assertEqual(len(probes), 2)
        self.assertEqual(probes[0]["port"], 10808)
        self.assertEqual(probes[1]["port"], 10809)
        domain_rules = [r for r in cfg["route"]["rules"] if "domain_suffix" in r]
        self.assertEqual(domain_rules[0]["outbound"], "proxy_0")
        self.assertEqual(domain_rules[1]["outbound"], "proxy_1")

        # Selective + all sets final to 'all' tag
        entries[1]["mode"] = "all"
        cfg2, _ = build_singbox_config_multi(entries)
        self.assertEqual(cfg2["route"]["final"], "proxy_1")

        # Reject 2 distinct OpenVPN profiles
        with self.assertRaises(ValueError):
            build_singbox_config_multi([
                {**entries[0], "profile_id": "ov1", "profile_type": "openvpn"},
                {**entries[1], "profile_id": "ov2", "profile_type": "openvpn"},
            ])


class TestAwgRewrite(unittest.TestCase):
    def test_patch_preserves_all_obfuscation_params(self) -> None:
        conf = (
            "[Interface]\n"
            "Address = 10.8.1.2/32\n"
            "DNS = 172.29.172.254\n"
            "PrivateKey = PRIVKEY==\n"
            "Jc = 4\n"
            "Jmin = 40\n"
            "Jmax = 70\n"
            "S1 = 15\n"
            "S2 = 25\n"
            "S3 = 30\n"
            "S4 = 35\n"
            "H1 = 123456\n"
            "H2 = 234567\n"
            "H3 = 345678\n"
            "H4 = 456789\n"
            "I1 = <b 0x1122>\n"
            "I2 = <r 16>\n"
            "\n"
            "[Peer]\n"
            "PublicKey = PUBKEY==\n"
            "AllowedIPs = 0.0.0.0/0, ::/0\n"
            "Endpoint = 91.92.93.94:45678\n"
        )
        patched = patch_awg_conf_endpoint(conf, "myvpn.duckdns.org")
        self.assertIn("Endpoint = myvpn.duckdns.org:45678", patched)
        self.assertNotIn("91.92.93.94", patched)
        for token in ("Jc = 4", "Jmin = 40", "Jmax = 70", "S1 = 15", "S4 = 35", "H1 = 123456", "H4 = 456789", "I1 = <b 0x1122>", "I2 = <r 16>"):
            self.assertIn(token, patched)

    def test_build_client_conf_from_server(self) -> None:
        srv_priv, srv_pub = generate_wg_keypair()
        cli_priv, _ = generate_wg_keypair()
        self.assertEqual(derive_wg_public_key(srv_priv), srv_pub)

        server_wg0 = (
            "[Interface]\n"
            f"PrivateKey = {srv_priv}\n"
            "Address = 10.8.1.0/24\n"
            "ListenPort = 51820\n"
            "Jc = 5\n"
            "S1 = 20\n"
            "H1 = 99999\n"
            "I1 = <b 0xaa>\n"
            "HeaderProtectionKey = HPK_VALUE==\n"
            "ContentPaddingAddition = 16\n"
            "RandomTrailers = 1\n"
            "DisableCookies = 1\n"
        )
        cli_conf = build_client_conf_from_server(server_wg0, cli_priv, "10.8.1.3", "vpn.example.com", 51820)
        self.assertIn(f"PublicKey = {srv_pub}", cli_conf)
        self.assertIn(f"PrivateKey = {cli_priv}", cli_conf)
        self.assertIn("Endpoint = vpn.example.com:51820", cli_conf)
        self.assertIn("Jc = 5", cli_conf)
        self.assertIn("I1 = <b 0xaa>", cli_conf)
        self.assertIn("HeaderProtectionKey = HPK_VALUE==", cli_conf)
        self.assertIn("ContentPaddingAddition = 16", cli_conf)
        self.assertIn("RandomTrailers = 1", cli_conf)
        self.assertIn("DisableCookies = 1", cli_conf)

    def test_patch_vpn_uri_and_json_preserves_awg31(self) -> None:
        inner_conf = (
            "[Interface]\n"
            "PrivateKey = CLI==\n"
            "Jc = 4\n"
            "HeaderProtectionKey = HPK123==\n"
            "ContentPaddingAddition = 8\n"
            "[Peer]\n"
            "PublicKey = PUB==\n"
            "Endpoint = 203.0.113.10:43835\n"
        )
        payload = {
            "hostName": "203.0.113.10",
            "defaultContainer": "amnezia-awg2",
            "containers": [
                {
                    "container": "amnezia-awg2",
                    "awg": {
                        "port": "43835",
                        "last_config": json.dumps({
                            "hostName": "203.0.113.10",
                            "port": "43835",
                            "config": inner_conf,
                        }),
                    },
                }
            ],
        }
        raw_bytes = json.dumps(payload).encode("utf-8")
        packed = struct.pack(">I", len(raw_bytes)) + zlib.compress(raw_bytes)
        vpn_uri = "vpn://" + base64.urlsafe_b64encode(packed).decode("ascii").rstrip("=")

        patched_uri, fmt = patch_amnezia_config(vpn_uri, "myvpn.duckdns.org")
        self.assertEqual(fmt, "vpn_uri")
        self.assertTrue(patched_uri.startswith("vpn://"))

        b64 = patched_uri[6:]
        dec = base64.urlsafe_b64decode(b64 + "=" * ((-len(b64)) % 4))
        obj = json.loads(zlib.decompress(dec[4:]).decode("utf-8"))
        self.assertEqual(obj["hostName"], "myvpn.duckdns.org")
        lc = json.loads(obj["containers"][0]["awg"]["last_config"])
        self.assertEqual(lc["hostName"], "myvpn.duckdns.org")
        self.assertIn("Endpoint = myvpn.duckdns.org:43835", lc["config"])
        self.assertIn("HeaderProtectionKey = HPK123==", lc["config"])
        self.assertIn("ContentPaddingAddition = 8", lc["config"])

        patched_json, fmt_j = patch_amnezia_config(json.dumps(payload), "new.duckdns.org", new_port=51820)
        self.assertEqual(fmt_j, "json")
        obj_j = json.loads(patched_json)
        self.assertEqual(obj_j["hostName"], "new.duckdns.org")
        self.assertEqual(obj_j["containers"][0]["awg"]["port"], "51820")
        lc_j = json.loads(obj_j["containers"][0]["awg"]["last_config"])
        self.assertIn("Endpoint = new.duckdns.org:51820", lc_j["config"])

    def test_build_amnezia_vpn_uri_and_qr(self) -> None:
        srv_priv, srv_pub = generate_wg_keypair()
        cli_priv, cli_pub = generate_wg_keypair()
        server_wg0 = (
            "[Interface]\n"
            f"PrivateKey = {srv_priv}\n"
            "Address = 10.8.1.0/24\n"
            "ListenPort = 43835\n"
            "Jc = 4\n"
            "Jmin = 40\n"
            "Jmax = 70\n"
            "S1 = 15\n"
            "H1 = 123456\n"
            "HeaderProtectionKey = HPK_31==\n"
            "ContentPaddingAddition = 12\n"
        )
        vpn_uri, conf = build_amnezia_vpn_uri(
            server_wg0_conf=server_wg0,
            client_private_key=cli_priv,
            client_public_key=cli_pub,
            client_ip="10.8.1.13",
            endpoint_host="myvpn.duckdns.org",
            endpoint_port=43835,
            container_name="amnezia-awg2",
            description="TestVPS",
            preshared_key="PSK_KEY==",
        )
        self.assertTrue(vpn_uri.startswith("vpn://"))
        self.assertIn("Endpoint = myvpn.duckdns.org:43835", conf)
        self.assertIn("HeaderProtectionKey = HPK_31==", conf)

        # Decode back and inspect exact AmneziaVPN structure
        b64 = vpn_uri[6:]
        raw = base64.urlsafe_b64decode(b64 + "=" * ((-len(b64)) % 4))
        expected_len = struct.unpack(">I", raw[:4])[0]
        decompressed = zlib.decompress(raw[4:])
        self.assertEqual(len(decompressed), expected_len)
        obj = json.loads(decompressed.decode("utf-8"))
        self.assertEqual(obj["defaultContainer"], "amnezia-awg2")
        self.assertEqual(obj["hostName"], "myvpn.duckdns.org")
        awg = obj["containers"][0]["awg"]
        self.assertEqual(awg["protocol_version"], "3.1")
        self.assertEqual(awg["HeaderProtectionKey"], "HPK_31==")
        lc = json.loads(awg["last_config"])
        self.assertEqual(lc["protocol_version"], "3.1")
        self.assertEqual(lc["server_pub_key"], srv_pub)
        self.assertEqual(lc["client_priv_key"], cli_priv)
        self.assertEqual(lc["client_pub_key"], cli_pub)
        self.assertEqual(lc["psk_key"], "PSK_KEY==")
        self.assertEqual(lc["ContentPaddingAddition"], "12")
        self.assertIn("Endpoint = myvpn.duckdns.org:43835", lc["config"])

        # Re-patch with patch_vpn_uri
        repatched = patch_vpn_uri(vpn_uri, "other.duckdns.org")
        rb64 = repatched[6:]
        robj = json.loads(zlib.decompress(base64.urlsafe_b64decode(rb64 + "=" * ((-len(rb64)) % 4))[4:]).decode())
        self.assertEqual(robj["hostName"], "other.duckdns.org")

        # QR generation for both long vpn:// URI and .conf
        svg_vpn = make_qr_svg(vpn_uri)
        svg_conf = make_qr_svg(conf)
        self.assertIn("<svg", svg_vpn)
        self.assertIn("viewBox=", svg_vpn)
        self.assertIn("#fff", svg_vpn.lower())
        self.assertIn("#000", svg_vpn.lower())
        self.assertIn("<svg", svg_conf)

        # Official AmneziaVPN QR chunk protocol (magic 1984, QDataStream BigEndian)
        for sample in (b"A" * 400, b"B" * 1150, raw):
            chunks = encode_amnezia_qr_chunks(sample)
            reassembled = bytearray()
            for idx, b64_chunk in enumerate(chunks):
                padded = b64_chunk + "=" * ((-len(b64_chunk)) % 4)
                frame = base64.urlsafe_b64decode(padded)
                magic, total, cur_idx, part_len = struct.unpack(">hBBI", frame[:8])
                self.assertEqual(magic, AMNEZIA_QR_MAGIC)
                self.assertEqual(total, len(chunks))
                self.assertEqual(cur_idx, idx)
                part = frame[8:]
                self.assertEqual(len(part), part_len)
                reassembled.extend(part)
            self.assertEqual(bytes(reassembled), sample)

        series = make_amnezia_qr_svgs_from_vpn_uri(vpn_uri)
        self.assertGreaterEqual(len(series), 1)
        self.assertIn("viewBox=", series[0])


class TestStoreAndDDNS(unittest.TestCase):
    def test_store_crud_and_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            st = Store(tmp)
            srv = st.add_server({
                "name": "Main",
                "host": "1.2.3.4",
                "domain": "https://MyVpn.duckdns.org/",
                "ddns_token": "  tok-123  ",
                "domains": ["ChatGPT.com"],
            })
            self.assertTrue(srv["agent_token"])
            self.assertEqual(srv["domain"], "myvpn.duckdns.org")
            self.assertEqual(srv["ddns_token"], "tok-123")
            self.assertEqual(srv["domains"], ["chatgpt.com"])

            prof = st.add_profile({"name": "WARP", "type": "warp", "parsed_outbound": {"type": "wireguard"}})
            self.assertEqual(len(st.list_profiles()), 1)

            st2 = Store(tmp)
            self.assertEqual(st2.get_server(srv["id"])["host"], "1.2.3.4")
            self.assertTrue(st2.delete_profile(prof["id"]))
            self.assertEqual(len(st2.list_profiles()), 0)
            self.assertTrue(st2.delete_server(srv["id"]))

    def test_routing_profiles_crud_and_default_seeding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            st = Store(tmp)
            p = st.add_profile({"name": "Cloudflare WARP #1", "type": "warp", "parsed_outbound": {"type": "wireguard"}})
            st.ensure_default_routing_profiles()
            rps = st.list_routing_profiles()
            self.assertEqual(len(rps), 2)
            self.assertEqual(rps[0]["mode"], "selective")
            self.assertEqual(rps[1]["mode"], "all")

            # Custom CRUD
            custom = st.add_routing_profile({"name": "My Sites", "mode": "selective", "profile_id": p["id"], "domains": ["YouTube.com"]})
            self.assertEqual(custom["domains"], ["youtube.com"])
            updated = st.update_routing_profile(custom["id"], {"name": "Video", "domains": ["twitch.tv"]})
            self.assertEqual(updated["name"], "Video")
            self.assertEqual(updated["domains"], ["twitch.tv"])

            # Delete all -> reload must NOT re-seed defaults
            for rp in st.list_routing_profiles():
                self.assertTrue(st.delete_routing_profile(rp["id"]))
            st2 = Store(tmp)
            st2.ensure_default_routing_profiles()
            self.assertEqual(len(st2.list_routing_profiles()), 0)

    def test_routing_profiles_per_server_and_migration(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            st = Store(tmp)
            s1 = st.add_server({"name": "Srv1", "host": "1.2.3.4"})
            s2 = st.add_server({"name": "Srv2", "host": "5.6.7.8"})
            p = st.add_profile({"name": "WARP", "type": "warp", "parsed_outbound": {"type": "wireguard"}})
            rp1 = st.add_routing_profile({"name": "RP1", "mode": "selective", "profile_id": p["id"], "domains": ["openai.com"]})
            rp2 = st.add_routing_profile({"name": "RP2", "mode": "selective", "profile_id": p["id"], "domains": ["gemini.google.com"]})
            st.update_server(s2["id"], {"active_routing_profile_ids": [rp2["id"]]})

            # Reload migrates legacy server_id="" profiles to their owning server
            st2 = Store(tmp)
            by_id = {rp["id"]: rp for rp in st2.list_routing_profiles()}
            self.assertEqual(by_id[rp1["id"]]["server_id"], s1["id"])
            self.assertEqual(by_id[rp2["id"]]["server_id"], s2["id"])

            # Explicit server_id update and cascade cleanup on delete_server
            st2.update_routing_profile(rp1["id"], {"server_id": s2["id"]})
            self.assertEqual(st2.get_routing_profile(rp1["id"])["server_id"], s2["id"])
            self.assertTrue(st2.delete_server(s2["id"]))
            self.assertEqual(len(st2.list_routing_profiles()), 0)

    def test_auto_backup_settings_and_smart_rotation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            st = Store(tmp)
            ab = st.update_auto_backup({"enabled": True, "interval_hours": 12, "keep_last": 2, "mode": "keys"})
            self.assertTrue(ab["enabled"])
            self.assertEqual(ab["interval_hours"], 12)
            self.assertEqual(ab["keep_last"], 2)

            def mk(bid: str, has_images: bool, source: str):
                fn = f"{bid}.tar.gz"
                (st.backups_dir / fn).write_bytes(b"data")
                st.add_backup({"id": bid, "server_id": "s1", "server_name": "S1", "filename": fn, "has_images": has_images, "source": source})

            # Oldest first (add_backup inserts newest at index 0)
            mk("full_manual", True, "manual")
            mk("auto_1", False, "auto")
            mk("auto_2", False, "auto")
            mk("auto_3", False, "auto")
            mk("auto_full", True, "auto")

            removed = st.prune_auto_backups("s1", keep_last=2)
            remaining_ids = {b["id"] for b in st.list_backups()}
            self.assertEqual(removed, ["auto_1"])
            self.assertIn("full_manual", remaining_ids)
            self.assertIn("auto_full", remaining_ids)
            self.assertIn("auto_3", remaining_ids)
            self.assertIn("auto_2", remaining_ids)
            self.assertFalse((st.backups_dir / "auto_1.tar.gz").exists())

    def test_duckdns_and_cloudflare(self) -> None:
        mock_resp = MagicMock()
        mock_resp.read.return_value = b"OK"
        mock_resp.__enter__.return_value = mock_resp
        with patch("core.ddns.urllib.request.urlopen", return_value=mock_resp) as m_open:
            res = update_duckdns("myvpn.duckdns.org", "tok123", "5.6.7.8")
            self.assertTrue(res["ok"])
            self.assertEqual(res["domain"], "myvpn.duckdns.org")
            called_url = m_open.call_args[0][0].full_url
            self.assertIn("domains=myvpn", called_url)
            self.assertIn("ip=5.6.7.8", called_url)

            res2 = update_duckdns("https://MyVpn.duckdns.org/", " tok123 ", "1.2.3.4")
            self.assertTrue(res2["ok"])
            self.assertEqual(res2["domain"], "myvpn.duckdns.org")
            called_url2 = m_open.call_args[0][0].full_url
            self.assertIn("domains=myvpn&", called_url2)
            self.assertIn("ip=1.2.3.4", called_url2)

        r1 = MagicMock()
        r1.read.return_value = json.dumps({"success": True, "result": [{"id": "rec1"}]}).encode()
        r1.__enter__.return_value = r1
        r2 = MagicMock()
        r2.read.return_value = json.dumps({"success": True, "result": {"id": "rec1"}}).encode()
        r2.__enter__.return_value = r2
        with patch("core.ddns.urllib.request.urlopen", side_effect=[r1, r2]) as m_cf:
            res = update_cloudflare("vpn.example.com", "cftok", "zone1", "9.9.9.9")
            self.assertTrue(res["ok"])
            put_req = m_cf.call_args_list[1][0][0]
            self.assertEqual(put_req.get_method(), "PUT")
            body = json.loads(put_req.data.decode())
            self.assertEqual(body["content"], "9.9.9.9")
            self.assertFalse(body["proxied"])


class TestServerAgent(unittest.TestCase):
    def test_agent_http_api_and_auth(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            commands: list[list[str]] = []

            def fake_runner(cmd: list[str], timeout: int = 60):
                commands.append(cmd)
                if cmd[:3] == ["docker", "inspect", "-f"]:
                    return 0, "true\n", ""
                if cmd[:4] == ["docker", "exec", "amnezia-awg", "ip"] and "rule" in cmd:
                    return 0, "100:\tfrom all iif wg0 lookup 200\n", ""
                if cmd[:4] == ["docker", "exec", "amnezia-awg", "cat"]:
                    return 0, "[Interface]\nPrivateKey = AAAA\nAddress = 10.8.1.0/24\nListenPort = 51820\n", ""
                if "ip -o link show" in " ".join(cmd):
                    return 0, "1: lo: <LOOPBACK>\n2: eth0: <UP>\n3: wg0: <UP>\n", ""
                return 0, "", ""

            ctrl = acp_agent.AgentController(
                config={"token": "secret123", "awg_container": "amnezia-awg", "dns_container": "amnezia-dns"},
                base_dir=Path(tmp),
                runner=fake_runner,
            )
            srv = ThreadingHTTPServer(("127.0.0.1", 0), acp_agent.make_handler(ctrl))
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                # /health needs no auth
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    self.assertTrue(json.loads(r.read().decode())["ok"])

                # /status without auth -> 401
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(f"http://127.0.0.1:{port}/status", timeout=5)
                self.assertEqual(ctx.exception.code, 401)

                # /status with auth -> 200
                with patch.object(acp_agent, "_fetch_url_text", return_value="203.0.113.10"):
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{port}/status",
                        headers={"Authorization": "Bearer secret123"},
                    )
                    with urllib.request.urlopen(req, timeout=5) as r:
                        data = json.loads(r.read().decode())
                        self.assertTrue(data["ok"])
                        self.assertTrue(data["containers"]["awg"]["running"])
                        self.assertEqual(data["direct_ip"], "203.0.113.10")

                # /routing/apply direct
                req_d = urllib.request.Request(
                    f"http://127.0.0.1:{port}/routing/apply",
                    data=json.dumps({"mode": "direct"}).encode(),
                    method="POST",
                    headers={"Authorization": "Bearer secret123", "Content-Type": "application/json"},
                )
                with urllib.request.urlopen(req_d, timeout=5) as r:
                    self.assertEqual(json.loads(r.read().decode())["mode"], "direct")

                # /clients/add
                mock_proc = MagicMock(returncode=0, stdout="", stderr="")
                with patch("server_agent.acp_agent.subprocess.run", return_value=mock_proc):
                    req_c = urllib.request.Request(
                        f"http://127.0.0.1:{port}/clients/add",
                        data=json.dumps({"client_name": "Phone", "public_key": "PUBKEY_CLI"}).encode(),
                        method="POST",
                        headers={"Authorization": "Bearer secret123", "Content-Type": "application/json"},
                    )
                    with urllib.request.urlopen(req_c, timeout=5) as r:
                        res_c = json.loads(r.read().decode())
                        self.assertTrue(res_c["ok"])
                        self.assertEqual(res_c["client_ip"], "10.8.1.2")
                        self.assertEqual(res_c["awg_port"], 51820)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_awg2_policy_rule_and_add_client_with_psk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            def fake_runner(cmd: list[str], timeout: int = 60):
                joined = " ".join(cmd)
                if cmd[:4] == ["docker", "exec", "amnezia-awg2", "ip"] and "rule" in cmd:
                    return 0, "100:\tfrom all iif awg0 lookup 200\n", ""
                if "/opt/amnezia/awg/awg0.conf" in joined:
                    return 0, "[Interface]\nPrivateKey = AAAA\nAddress = 10.8.1.0/24\nListenPort = 43835\n", ""
                if "/opt/amnezia/awg/wireguard_psk.key" in joined:
                    return 0, "PSK_SECRET_123==\n", ""
                return 0, "", ""

            ctrl = acp_agent.AgentController(
                config={"token": "secret", "awg_container": "amnezia-awg2", "dns_container": "amnezia-dns"},
                base_dir=Path(tmp),
                runner=fake_runner,
            )
            self.assertTrue(ctrl._is_policy_rule_active())

            mock_proc = MagicMock(returncode=0, stdout="", stderr="")
            with patch("server_agent.acp_agent.subprocess.run", return_value=mock_proc) as m_run:
                res = ctrl.add_client({"client_name": "iPhone", "public_key": "CLI_PUB_KEY"})
                self.assertTrue(res["ok"])
                self.assertEqual(res["interface"], "awg0")
                self.assertEqual(res["awg_port"], 43835)
                self.assertEqual(res["preshared_key"], "PSK_SECRET_123==")
                self.assertIn("PresharedKey = PSK_SECRET_123==", res["server_wg0_conf"])
                self.assertEqual(len(m_run.call_args_list), 2)
                cmd_str_conf = " ".join(m_run.call_args_list[0][0][0])
                cmd_str_table = " ".join(m_run.call_args_list[1][0][0])
                self.assertIn("awg0", cmd_str_conf)
                self.assertIn("clientsTable", cmd_str_table)

    def test_clients_list_rename_remove_and_status_counts(self) -> None:
        import time

        now = int(time.time())
        recent_hs = now - 30   # online
        old_hs = now - 900     # offline

        iface_line = "\t".join(["x"] * 29)
        peer1 = "\t".join(["PUB_ONLINE", "psk", "1.2.3.4:55555", "10.8.1.2/32", str(recent_hs), "1000", "5000", "25"])
        peer2 = "\t".join(["PUB_OLD", "psk", "(none)", "10.8.1.3/32", str(old_hs), "200", "300", "off"])
        peer3 = "\t".join(["PUB_COMMENT", "psk", "(none)", "10.8.1.4/32", "0", "0", "0", "off"])
        dump_text = "\n".join([iface_line, peer1, peer2, peer3]) + "\n"

        awg0_conf = (
            "[Interface]\nPrivateKey = AAAA\nAddress = 10.8.1.0/24\nListenPort = 43835\n\n"
            "[Peer]\nPublicKey = PUB_ONLINE\nAllowedIPs = 10.8.1.2/32\n\n"
            "# CommentPhone\n[Peer]\nPublicKey = PUB_COMMENT\nAllowedIPs = 10.8.1.4/32\n"
        )
        clients_table = [
            {"clientId": "PUB_ONLINE", "userData": {"clientName": "My iPhone", "creationDate": "2026-01-01"}},
            {"clientId": "PUB_OLD", "userData": {"clientName": "Old Tablet", "creationDate": "2025-12-01"}},
        ]
        state_holder = {"conf": awg0_conf, "table": list(clients_table)}

        def fake_runner(cmd: list[str], timeout: int = 60):
            joined = " ".join(cmd)
            if cmd[:3] == ["docker", "inspect", "-f"]:
                return 0, "true\n", ""
            if "dump" in joined:
                return 0, dump_text, ""
            if "/opt/amnezia/awg/awg0.conf" in joined:
                return 0, state_holder["conf"], ""
            if "/opt/amnezia/awg/clientsTable" in joined:
                return 0, json.dumps(state_holder["table"]), ""
            return 0, "", ""

        def fake_subproc_run(cmd, input=None, **kwargs):
            joined = " ".join(cmd)
            if "clientsTable" in joined and input is not None:
                state_holder["table"] = json.loads(input)
            elif "awg0.conf" in joined and input is not None:
                state_holder["conf"] = input
            return MagicMock(returncode=0, stdout="", stderr="")

        with tempfile.TemporaryDirectory() as tmp:
            ctrl = acp_agent.AgentController(
                config={"token": "tok", "awg_container": "amnezia-awg2", "dns_container": "amnezia-dns"},
                base_dir=Path(tmp),
                runner=fake_runner,
            )
            srv = ThreadingHTTPServer(("127.0.0.1", 0), acp_agent.make_handler(ctrl))
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                with patch("server_agent.acp_agent.subprocess.run", side_effect=fake_subproc_run):
                    # GET /clients
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{port}/clients",
                        headers={"Authorization": "Bearer tok"},
                    )
                    with urllib.request.urlopen(req, timeout=5) as r:
                        data = json.loads(r.read().decode())
                    self.assertTrue(data["ok"])
                    self.assertEqual(data["total"], 3)
                    self.assertEqual(data["online_count"], 1)
                    self.assertEqual(data["total_rx_bytes"], 1200)
                    self.assertEqual(data["total_tx_bytes"], 5300)
                    self.assertEqual(data["clients"][0]["name"], "My iPhone")
                    self.assertTrue(data["clients"][0]["online"])
                    self.assertEqual(data["clients"][1]["name"], "Old Tablet")
                    self.assertFalse(data["clients"][1]["online"])
                    self.assertEqual(data["clients"][2]["name"], "CommentPhone")

                    # GET /status includes client counts
                    with patch.object(acp_agent, "_fetch_url_text", return_value="203.0.113.10"):
                        req_s = urllib.request.Request(
                            f"http://127.0.0.1:{port}/status",
                            headers={"Authorization": "Bearer tok"},
                        )
                        with urllib.request.urlopen(req_s, timeout=5) as r:
                            st = json.loads(r.read().decode())
                        self.assertEqual(st["clients_total"], 3)
                        self.assertEqual(st["clients_online"], 1)

                    # POST /clients/rename
                    req_r = urllib.request.Request(
                        f"http://127.0.0.1:{port}/clients/rename",
                        data=json.dumps({"public_key": "PUB_ONLINE", "client_name": "iPhone 16 Pro"}).encode(),
                        method="POST",
                        headers={"Authorization": "Bearer tok", "Content-Type": "application/json"},
                    )
                    with urllib.request.urlopen(req_r, timeout=5) as r:
                        self.assertTrue(json.loads(r.read().decode())["ok"])
                    self.assertEqual(state_holder["table"][0]["userData"]["clientName"], "iPhone 16 Pro")

                    # POST /clients/remove
                    req_rm = urllib.request.Request(
                        f"http://127.0.0.1:{port}/clients/remove",
                        data=json.dumps({"public_key": "PUB_COMMENT"}).encode(),
                        method="POST",
                        headers={"Authorization": "Bearer tok", "Content-Type": "application/json"},
                    )
                    with urllib.request.urlopen(req_rm, timeout=5) as r:
                        self.assertTrue(json.loads(r.read().decode())["ok"])
                    self.assertNotIn("PUB_COMMENT", state_holder["conf"])
                    self.assertNotIn("CommentPhone", state_holder["conf"])
                    self.assertIn("PUB_ONLINE", state_holder["conf"])
            finally:
                srv.shutdown()
                srv.server_close()

    def test_agent_multi_probe_active_exits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            def fake_runner(cmd: list[str], timeout: int = 60):
                if cmd[:3] == ["docker", "inspect", "-f"]:
                    return 0, "true\n", ""
                return 0, "", ""

            ctrl = acp_agent.AgentController(
                config={"token": "t", "awg_container": "amnezia-awg2", "dns_container": "amnezia-dns"},
                base_dir=Path(tmp),
                runner=fake_runner,
            )
            ctrl._save_state({
                "mode": "selective",
                "profile_name": "AI + Social",
                "probes": [
                    {"rp_id": "rp1", "rp_name": "AI", "profile_name": "W1", "mode": "selective", "port": 10808},
                    {"rp_id": "rp2", "rp_name": "Social", "profile_name": "W2", "mode": "selective", "port": 10809},
                ],
            })

            def fake_probe(port: int, timeout: int = 6) -> str:
                return "104.28.1.1" if port == 10808 else "104.28.2.2"

            with patch.object(ctrl, "_detect_public_ip", return_value="203.0.113.10"), \
                 patch.object(ctrl, "_probe_port_ip", side_effect=fake_probe):
                st = ctrl.get_status()
            self.assertEqual(len(st["active_exits"]), 2)
            self.assertTrue(all(e["ok"] and e["changed"] for e in st["active_exits"]))
            self.assertEqual(st["active_exits"][0]["ip"], "104.28.1.1")
            self.assertEqual(st["active_exits"][1]["ip"], "104.28.2.2")


class TestDeployerAndSFTP(unittest.TestCase):
    def test_read_tar_json_handles_dot_slash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tar_path = Path(tmp) / "test.tar.gz"
            payload = json.dumps({"container_name": "amnezia-awg2", "awg_port": 43835}).encode("utf-8")
            with tarfile.open(tar_path, "w:gz") as tf:
                ti = tarfile.TarInfo(name="./metadata.json")
                ti.size = len(payload)
                tf.addfile(ti, io.BytesIO(payload))
            meta = _read_tar_json(tar_path, "metadata.json")
            self.assertEqual(meta["container_name"], "amnezia-awg2")
            self.assertEqual(meta["awg_port"], 43835)

    def test_download_file_deletes_partial_on_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "partial.tar.gz"
            fake_sftp = MagicMock()
            fake_sftp.get_channel.return_value = MagicMock()

            def failing_get(remote, local, **kwargs):
                Path(local).write_bytes(b"partial")
                raise RuntimeError("SFTP timeout")

            fake_sftp.get.side_effect = failing_get
            mgr = SSHManager({"host": "127.0.0.1"})
            mgr.client = MagicMock()
            mgr.client.open_sftp.return_value = fake_sftp

            with self.assertRaises(RuntimeError):
                mgr.download_file("/tmp/a.tar.gz", dest)
            self.assertFalse(dest.exists())
            fake_sftp.get_channel.return_value.settimeout.assert_called_once_with(60)
            fake_sftp.close.assert_called_once()

    def test_make_progress_logger_throttles_and_formats(self) -> None:
        logs: list[str] = []
        cb = make_progress_logger("Скачивание", logs.append)
        total = 100 * 1024 * 1024
        cb(1 * 1024 * 1024, total)   # initial (1%) -> emit
        cb(2 * 1024 * 1024, total)   # +1%, <2s -> skip
        cb(15 * 1024 * 1024, total)  # +14% -> emit
        cb(total, total)             # done -> emit
        cb(total, total)             # duplicate done -> skip
        self.assertEqual(len(logs), 3)
        self.assertIn("Скачивание: 1.0 / 100.0 МБ (1%)", logs[0])
        self.assertIn("15%", logs[1])
        self.assertIn("100.0 / 100.0 МБ (100%)", logs[2])

    def test_agent_client_falls_back_to_ssh_on_401(self) -> None:
        client = AgentClient({"host": "198.51.100.10", "agent_token": "tok_server_b"})
        err_401 = urllib.error.HTTPError(
            "http://172.29.172.1:8788/status",
            401,
            "Unauthorized",
            hdrs=None,
            fp=io.BytesIO(b'{"error":"Unauthorized"}'),
        )
        with patch.object(client, "_request_direct", side_effect=err_401) as m_dir, \
             patch.object(client, "_request_via_ssh", return_value=(200, {"ok": True, "via": "ssh"})) as m_ssh:
            res = client.request("GET", "/status")
        self.assertEqual(res, {"ok": True, "via": "ssh"})
        m_dir.assert_called_once()
        m_ssh.assert_called_once()


if __name__ == "__main__":
    unittest.main()
