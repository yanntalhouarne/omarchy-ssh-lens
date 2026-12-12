#!/usr/bin/env python3
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HELPER_PATH = Path(__file__).resolve().parent.parent / "helpers" / "ssh_helper.py"
spec = importlib.util.spec_from_file_location("ssh_helper", HELPER_PATH)
assert spec and spec.loader
SH = importlib.util.module_from_spec(spec)
spec.loader.exec_module(SH)


class SshHelperTest(unittest.TestCase):
    def test_host_validation_and_network_classification(self) -> None:
        self.assertFalse(SH.is_valid_host("-oProxyCommand=evil"))
        self.assertFalse(SH.is_valid_host("bad host"))
        self.assertTrue(SH.is_valid_host("pve-lab"))
        self.assertTrue(SH.is_valid_host("100.88.14.22"))

        self.assertEqual(SH.classify_network("192.168.1.10"), "lan")
        self.assertEqual(SH.classify_network("100.88.14.22"), "vpn")
        self.assertEqual(SH.classify_network("10.243.120.130"), "vpn")
        self.assertEqual(SH.classify_network("10.0.4.18", "bastion"), "jump")
        self.assertEqual(SH.classify_network("example.com"), "public")

    def test_parse_ssh_config_includes_duplicates_forwards_and_key_lint(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ssh_dir = Path(td)
            os.chmod(ssh_dir, 0o700)
            conf_d = ssh_dir / "config.d"
            conf_d.mkdir()

            bad_key = ssh_dir / "id_open"
            bad_key.write_text("dummy")
            os.chmod(bad_key, 0o644)

            (ssh_dir / "config").write_text(
                f"# @group Homelab\n"
                f"Host pve-lab\n"
                f"  HostName 192.168.1.10\n"
                f"  User root\n"
                f"  LocalForward 8006 127.0.0.1:8006\n"
                f"  IdentityFile {bad_key}\n\n"
                f"Include config.d/*.conf\n\n"
                f"Host *\n"
                f"  ServerAliveInterval 60\n"
            )
            (conf_d / "work.conf").write_text(
                "Host prod-api\n"
                "  HostName 100.88.14.22\n"
                "  Port 2222\n"
                "  DynamicForward 1080\n"
                "  IdentityFile ~/.ssh/definitely_missing_key_12345\n\n"
                "Host pve-lab\n"
                "  HostName 10.9.9.9\n"
            )

            hosts, lint = SH.parse_ssh_config_files(str(ssh_dir / "config"), str(ssh_dir))
            aliases = [h["alias"] for h in hosts]
            self.assertEqual(aliases, ["pve-lab", "prod-api"])

            by_alias = {h["alias"]: h for h in hosts}
            self.assertEqual(by_alias["pve-lab"]["group"], "Homelab")
            self.assertEqual(by_alias["prod-api"]["group"], "Work")
            self.assertEqual(by_alias["prod-api"]["port"], 2222)
            self.assertEqual(by_alias["prod-api"]["forwards"][0]["mode"], "dynamic")
            self.assertEqual(by_alias["pve-lab"]["forwards"][0]["localPort"], 8006)

            lint_codes = {item["code"] for item in lint}
            self.assertIn("duplicate_host", lint_codes)
            self.assertIn("missing_identity", lint_codes)
            self.assertIn("open_key_perms", lint_codes)

    def test_parse_ssh_cmdline_distinguishes_sessions_tunnels_and_probes(self) -> None:
        # Interactive session
        s = SH.parse_ssh_cmdline(["ssh", "-p", "2222", "--", "deploy@prod-api"])
        assert s is not None
        self.assertEqual(s["kind"], "session")
        self.assertEqual(s["target"], "prod-api")
        self.assertEqual(s["user"], "deploy")
        self.assertEqual(s["port"], 2222)

        # Port-forward tunnel
        t = SH.parse_ssh_cmdline(["ssh", "-N", "-T", "-L", "127.0.0.1:8006:127.0.0.1:8006", "--", "pve-lab"])
        assert t is not None
        self.assertEqual(t["kind"], "tunnel")
        self.assertEqual(t["target"], "pve-lab")
        self.assertEqual(t["forwards"][0]["localPort"], 8006)

        # Ignore our own `ssh -G` or BatchMode doctor dry-runs
        self.assertIsNone(SH.parse_ssh_cmdline(["ssh", "-G", "--", "pve-lab"]))
        self.assertIsNone(SH.parse_ssh_cmdline(["ssh", "-o", "BatchMode=yes", "-T", "--", "pve-lab", "true"]))

    def test_doctor_stderr_classification(self) -> None:
        self.assertEqual(SH.classify_doctor_stderr("", 0, 1)[0], "auth_ok")
        self.assertEqual(SH.classify_doctor_stderr("Permission denied (publickey).", 255, 0)[0], "key_not_loaded")
        self.assertEqual(SH.classify_doctor_stderr("Permission denied (publickey).", 255, 2)[0], "permission_denied")
        self.assertEqual(SH.classify_doctor_stderr("REMOTE HOST IDENTIFICATION HAS CHANGED!", 255, 1)[0], "host_key_changed")
        self.assertEqual(SH.classify_doctor_stderr("Host key verification failed.", 255, 1)[0], "host_key_unknown")
        self.assertEqual(SH.classify_doctor_stderr("ssh: connect to host x port 22: Connection refused", 255, 1)[0], "connection_refused")
        self.assertEqual(SH.classify_doctor_stderr("Operation timed out", 255, 1)[0], "timed_out")

    def test_guarded_disconnect_only_signals_matching_user_ssh_process(self) -> None:
        my_uid = os.getuid()
        with tempfile.TemporaryDirectory() as td:
            proc = Path(td)

            def add_proc(pid: int, comm: str, uid: int, start_time: int) -> None:
                d = proc / str(pid)
                d.mkdir(parents=True, exist_ok=True)
                rest = ["0"] * 22
                rest[0] = "S"
                rest[1] = "1"
                rest[19] = str(start_time)
                (d / "stat").write_text(f"{pid} ({comm}) " + " ".join(rest) + "\n")
                (d / "status").write_text(f"Name:\t{comm}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")

            add_proc(500, "ssh", 0, 5000)          # root ssh -> blocked
            add_proc(600, "Hyprland", my_uid, 6000) # non-ssh user proc -> blocked
            add_proc(700, "ssh", my_uid, 7000)      # valid user ssh -> allowed

            calls: list[tuple[int, int]] = []
            fn = lambda p, s: calls.append((p, s))

            self.assertFalse(SH.disconnect_ssh_pid(1, 1, str(proc), my_uid, fn)["ok"])
            self.assertFalse(SH.disconnect_ssh_pid(500, 5000, str(proc), my_uid, fn)["ok"])
            self.assertFalse(SH.disconnect_ssh_pid(600, 6000, str(proc), my_uid, fn)["ok"])
            self.assertFalse(SH.disconnect_ssh_pid(700, 9999, str(proc), my_uid, fn)["ok"])  # PID reuse mismatch
            self.assertEqual(calls, [])

            ok = SH.disconnect_ssh_pid(700, 7000, str(proc), my_uid, fn)
            self.assertTrue(ok["ok"])
            self.assertEqual(calls, [(700, 15)])

    def test_network_discovery_parsers_filter_online_only_and_exclude_self(self) -> None:
        self_ips = {"10.243.219.151", "100.88.1.1", "10.0.0.175"}

        # ZeroTier Central members: keep only authorized + online + non-self
        zt_members = [
            {"nodeId": "aaaa111111", "name": "ha-coap-pi", "online": True, "config": {"authorized": True, "ipAssignments": ["10.243.120.130"]}},
            {"nodeId": "bbbb222222", "name": "offline-box", "online": False, "lastOnline": 1000, "clock": 999999999, "config": {"authorized": True, "ipAssignments": ["10.243.1.9"]}},
            {"nodeId": "cccc333333", "name": "unauth-box", "online": True, "config": {"authorized": False, "ipAssignments": ["10.243.1.8"]}},
            {"nodeId": "dddd444444", "name": "my-laptop", "online": True, "config": {"authorized": True, "ipAssignments": ["10.243.219.151"]}},
        ]
        zt_devs = SH.parse_zerotier_members("Home ZT", zt_members, self_ips)
        self.assertEqual(len(zt_devs), 1)
        self.assertEqual(zt_devs[0]["name"], "ha-coap-pi")
        self.assertEqual(zt_devs[0]["ip"], "10.243.120.130")

        # Tailscale peers: online + non-self only
        ts_json = json.dumps({
            "Peer": {
                "k1": {"HostName": "prod-api", "Online": True, "OS": "linux", "TailscaleIPs": ["100.88.14.22", "fd7a::1"]},
                "k2": {"HostName": "sleep-mac", "Online": False, "OS": "macos", "TailscaleIPs": ["100.88.14.99"]},
                "k3": {"HostName": "self", "Online": True, "OS": "linux", "TailscaleIPs": ["100.88.1.1"]},
            }
        })
        ts_devs = SH.parse_tailscale_peers(ts_json, self_ips)
        self.assertEqual(len(ts_devs), 1)
        self.assertEqual(ts_devs[0]["name"], "prod-api")
        self.assertEqual(ts_devs[0]["ip"], "100.88.14.22")

        # Kernel ip neighbors: skip FAILED, self, and STALE LAN; allow ZeroTier REACHABLE/STALE and LAN REACHABLE
        neigh_json = json.dumps([
            {"dst": "10.243.120.130", "dev": "ztrfygvgqj", "state": ["STALE"]},
            {"dst": "10.0.0.116", "dev": "wlP4p1s0", "state": ["REACHABLE"]},
            {"dst": "10.0.0.99", "dev": "wlP4p1s0", "state": ["STALE"]},
            {"dst": "10.0.0.55", "dev": "wlP4p1s0", "state": ["FAILED"]},
            {"dst": "10.0.0.175", "dev": "wlP4p1s0", "state": ["REACHABLE"]},
        ])
        neigh = SH.parse_ip_neighbors(neigh_json, self_ips)
        self.assertEqual([n["ip"] for n in neigh], ["10.243.120.130", "10.0.0.116"])

        # Avahi _ssh._tcp output
        avahi_raw = "=;wlP4p1s0;IPv4;homelab-ssh;_ssh._tcp;local;homelab.local;10.0.0.42;2222;\n"
        av_devs = SH.parse_avahi_ssh_output(avahi_raw, self_ips)
        self.assertEqual(len(av_devs), 1)
        self.assertEqual(av_devs[0]["port"], 2222)

        # NetBird peers: connected-only, CIDR stripped, self excluded
        nb_json = json.dumps({
            "fqdn": "laptop.netbird.cloud",
            "netbirdIp": "100.64.0.2/16",
            "peers": {
                "total": 3,
                "connected": 1,
                "details": [
                    {"fqdn": "dev-vm.netbird.cloud", "netbirdIp": "100.64.0.5/32", "status": "Connected", "connectionType": "P2P"},
                    {"fqdn": "offline-vm.netbird.cloud", "netbirdIp": "100.64.0.8", "status": "Disconnected", "connectionType": "-"},
                    {"fqdn": "laptop.netbird.cloud", "netbirdIp": "100.64.0.2", "status": "Connected", "connectionType": "P2P"},
                ],
            },
        })
        nb_devs = SH.parse_netbird_peers(nb_json, self_ips)
        self.assertEqual(len(nb_devs), 1)
        self.assertEqual(nb_devs[0]["name"], "dev-vm")
        self.assertEqual(nb_devs[0]["ip"], "100.64.0.5")
        self.assertEqual(nb_devs[0]["source"], "netbird")

        # WireGuard /32 routes: wg* single-host peers only
        wg_json = json.dumps([
            {"dst": "10.8.0.2", "dev": "wg0"},
            {"dst": "10.8.0.3/32", "dev": "wg0"},
            {"dst": "10.8.0.0/24", "dev": "wg0"},
            {"dst": "192.168.1.5", "dev": "wlP4p1s0"},
        ])
        wg_devs = SH.parse_wireguard_routes(wg_json, self_ips)
        self.assertEqual([w["ip"] for w in wg_devs], ["10.8.0.2", "10.8.0.3"])
        self.assertTrue(all(w["source"] == "wireguard" for w in wg_devs))

        # Per-device custom port parsing rejects bad hosts and out-of-range ports
        ports = SH.parse_device_ports_arg(json.dumps({
            "10.243.120.130": 2222,
            "-evil": 2222,
            "10.0.0.5": 99999,
            "10.0.0.6": "notaport",
        }))
        self.assertEqual(ports, {"10.243.120.130": 2222})

    def test_zt_token_private_file_safety_and_redirect_blocking(self) -> None:
        import urllib.error
        import urllib.request

        tok = "AbCdEfGhIjKlMnOpQrStUvWxYz012345"
        with tempfile.TemporaryDirectory() as td:
            tpath = os.path.join(td, "zerotier.token")
            SH._write_zt_token(tok, token_path=tpath)
            self.assertEqual(stat.S_IMODE(os.stat(tpath).st_mode), 0o600)
            self.assertEqual(SH._read_zt_token(token_path=tpath), tok)

            # Group/world-readable token file must be refused AND immediately tightened to 0600
            os.chmod(tpath, 0o644)
            self.assertEqual(SH._read_zt_token(token_path=tpath), "")
            self.assertEqual(stat.S_IMODE(os.stat(tpath).st_mode), 0o600)

            # Named pipe (FIFO) at token path must NOT block and must be rejected
            fifo = os.path.join(td, "fifo.token")
            os.mkfifo(fifo, 0o600)
            self.assertEqual(SH._read_zt_token(token_path=fifo), "")

            # Symlink target must be refused on read
            link = os.path.join(td, "link.token")
            os.symlink(tpath, link)
            self.assertEqual(SH._read_zt_token(token_path=link), "")

            # Symlinked parent directory must be refused on write
            real_sub = os.path.join(td, "real")
            os.mkdir(real_sub, 0o700)
            sym_sub = os.path.join(td, "sym")
            os.symlink(real_sub, sym_sub)
            with self.assertRaises(OSError):
                SH._write_zt_token(tok, token_path=os.path.join(sym_sub, "zerotier.token"))

        # Redirect handler must refuse 302 so Authorization header cannot leak
        handler = SH._NoRedirectHandler()
        req = urllib.request.Request("https://api.zerotier.com/api/v1/network")
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            handler.redirect_request(req, None, 302, "Found", {}, "https://evil.example/steal")
        self.assertEqual(ctx.exception.code, 302)

    def test_live_cli_status_and_invalid_tunnel_rejected(self) -> None:
        res = subprocess.run(
            [sys.executable, "-B", str(HELPER_PATH), "status"],
            capture_output=True, text=True, timeout=10, check=True,
        )
        data = json.loads(res.stdout.strip())
        self.assertTrue(data["ok"])

        bad = subprocess.run(
            [sys.executable, "-B", str(HELPER_PATH), "tunnel-start", "--host=-oProxyCommand=x", "--mode", "local", "--local-port", "8080", "--remote-port", "80"],
            capture_output=True, text=True, timeout=10, check=True,
        )
        self.assertFalse(json.loads(bad.stdout.strip())["ok"])


if __name__ == "__main__":
    unittest.main()
