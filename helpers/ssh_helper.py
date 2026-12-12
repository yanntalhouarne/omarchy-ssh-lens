#!/usr/bin/env python3
"""
SSHLens helper for Omarchy.

Pure Python 3 stdlib only. Strictly read-only on ~/.ssh/config and ~/.ssh/*
(never reads private key contents, never prompts/stores passwords, never modifies
OpenSSH configuration). Uses the real system `ssh` and `ssh-add` binaries.

Subcommands:
  status
  discover [--probe] [--timeout-ms 1200] [--bookmarks-json JSON]
  network-scan [--timeout-ms 900] [--bookmarks-json JSON] [--device-ports-json JSON]
  zt-token (--status | --save | --clear)
  doctor <target> [--user USER] [--port PORT] [--timeout-ms 4000]
  tunnel-start --host HOST --mode local|remote|dynamic --local-port PORT
               [--remote-host HOST] [--remote-port PORT] [--user USER] [--port PORT]
  disconnect --pid PID --start-time TICKS
"""

from __future__ import annotations

import argparse
import concurrent.futures
import getpass
import glob
import ipaddress
import json
import os
import re
import shlex
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from typing import Any, Callable

MAX_HOSTS = 80
MAX_INCLUDE_DEPTH = 4
MAX_CONFIG_BYTES = 262144
MAX_BOOKMARKS = 40
MAX_TUNNELS = 40
MAX_NETWORK_DEVICES = 80
MAX_ZT_RESPONSE_BYTES = 2 * 1024 * 1024

HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$")
USER_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
REMOTE_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
ZT_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.-]{8,128}$")
ZT_NWID_RE = re.compile(r"^[0-9a-fA-F]{16}$")
WILDCARD_RE = re.compile(r"[*?\[\]!]")
GROUP_COMMENT_RE = re.compile(r"^\s*#\s*(?:@group|group:)\s+(.+)$", re.IGNORECASE)

ZT_API_BASE = "https://api.zerotier.com/api/v1"
TOKEN_DIR = os.path.expanduser("~/.config/omarchy/ssh-lens")
ZT_TOKEN_PATH = os.path.join(TOKEN_DIR, "zerotier.token")


def clean_text(raw: Any, max_len: int = 120) -> str:
    s = re.sub(r"[\x00-\x1f\x7f]+", " ", str(raw or "")).strip()
    s = re.sub(r"\s+", " ", s)
    return s[:max_len]


def is_valid_host(raw: str) -> bool:
    s = str(raw or "").strip()
    if not s or s.startswith("-") or len(s) > 128:
        return False
    return bool(HOST_RE.match(s))


def is_valid_user(raw: str) -> bool:
    s = str(raw or "").strip()
    if not s or s.startswith("-"):
        return False
    return bool(USER_RE.match(s))


def is_valid_remote_host(raw: str) -> bool:
    s = str(raw or "").strip()
    if not s or s.startswith("-"):
        return False
    return bool(REMOTE_HOST_RE.match(s))


def classify_network(hostname: str, proxy_jump: str = "") -> str:
    if proxy_jump and proxy_jump.lower() != "none":
        return "jump"
    h = str(hostname or "").strip().lower()
    if not h:
        return "other"
    if h in ("localhost", "::1") or h.endswith(".local") or h.endswith(".lan") or h.endswith(".home"):
        return "lan"
    if h.endswith(".ts.net"):
        return "vpn"
    try:
        ip = ipaddress.ip_address(h)
        if ip.is_loopback or ip.is_link_local:
            return "lan"
        if isinstance(ip, ipaddress.IPv4Address):
            # Tailscale CGNAT 100.64.0.0/10
            if ip in ipaddress.ip_network("100.64.0.0/10"):
                return "vpn"
            # Common ZeroTier managed subnets (10.243/16, 10.147/16, 172.22-30/16) or wg
            if ip in ipaddress.ip_network("10.243.0.0/16") or ip in ipaddress.ip_network("10.147.0.0/16"):
                return "vpn"
            if ip.is_private:
                return "lan"
        elif ip.is_private:
            return "lan"
        return "public"
    except ValueError:
        return "public"


def _read_text(path: str, max_bytes: int = MAX_CONFIG_BYTES) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read(max_bytes)
    except OSError:
        return ""


def _read_proc_stat(proc_root: str, pid: int) -> tuple[str, int, int] | None:
    raw = _read_text(os.path.join(proc_root, str(pid), "stat"), 1024)
    if not raw:
        return None
    lp = raw.find("(")
    rp = raw.rfind(")")
    if lp < 0 or rp <= lp:
        return None
    comm = clean_text(raw[lp + 1 : rp], 36)
    rest = raw[rp + 2 :].split()
    if len(rest) < 20:
        return None
    try:
        ppid = int(rest[1])
        start_time = int(rest[19])
    except ValueError:
        return None
    return comm, ppid, start_time


def _read_proc_uid(proc_root: str, pid: int) -> int | None:
    proc_dir = os.path.join(proc_root, str(pid))
    raw = _read_text(os.path.join(proc_dir, "status"), 4096)
    for line in raw.splitlines():
        if line.startswith("Uid:"):
            parts = line.split()
            if len(parts) >= 2:
                try:
                    return int(parts[1])
                except ValueError:
                    return None
    try:
        return os.stat(proc_dir).st_uid
    except OSError:
        return None


def _read_proc_cmdline(proc_root: str, pid: int) -> list[str]:
    try:
        with open(os.path.join(proc_root, str(pid), "cmdline"), "rb") as f:
            raw = f.read(8192)
    except OSError:
        return []
    if not raw:
        return []
    return [part.decode("utf-8", errors="replace") for part in raw.split(b"\x00") if part]


def _read_proc_exe_name(proc_root: str, pid: int) -> str:
    try:
        target = os.readlink(os.path.join(proc_root, str(pid), "exe"))
    except OSError:
        return ""
    if target.endswith(" (deleted)"):
        target = target[:-10]
    return os.path.basename(target).strip()


def _system_uptime_sec(proc_root: str = "/proc") -> float:
    raw = _read_text(os.path.join(proc_root, "uptime"), 128).strip()
    if not raw:
        return 0.0
    try:
        return float(raw.split()[0])
    except (ValueError, IndexError):
        return 0.0


def parse_ssh_cmdline(argv: list[str]) -> dict[str, Any] | None:
    """Parse an active `ssh` client argv into target host, forwards, and session kind."""
    if not argv:
        return None
    exe = os.path.basename(argv[0]).lower()
    if exe not in ("ssh", "sftp"):
        return None

    # Flags that consume the next argument in OpenSSH client
    arg_flags = set("BbcDEeFIiJLlmOopQRSWw")
    is_tunnel_flag = False
    is_probe = False
    forwards: list[dict[str, Any]] = []
    login_user = ""
    port = 0
    positional: list[str] = []

    i = 1
    end_opts = False
    while i < len(argv):
        tok = argv[i]
        if end_opts:
            positional.append(tok)
            i += 1
            continue
        if tok == "--":
            end_opts = True
            i += 1
            continue
        if tok.startswith("-") and len(tok) > 1:
            # Ignore `ssh -G` / `ssh -V` / BatchMode probe invocations
            if tok in ("-G", "-V"):
                return None
            if tok == "-o" and i + 1 < len(argv):
                opt = argv[i + 1].lower()
                if "batchmode=yes" in opt:
                    is_probe = True
                i += 2
                continue
            if tok.startswith("-o"):
                if "batchmode=yes" in tok.lower():
                    is_probe = True
                i += 1
                continue

            # Handle short option clusters
            j = 1
            while j < len(tok):
                ch = tok[j]
                if ch == "N":
                    is_tunnel_flag = True
                elif ch == "G":
                    return None
                elif ch in arg_flags:
                    val = tok[j + 1 :] if (j + 1 < len(tok)) else (argv[i + 1] if i + 1 < len(argv) else "")
                    if j + 1 >= len(tok):
                        i += 1
                    if ch in ("L", "R", "D") and val:
                        fwd = _parse_forward_flag(ch, val)
                        if fwd:
                            forwards.append(fwd)
                    elif ch == "l" and val:
                        login_user = val
                    elif ch == "p" and val.isdigit():
                        port = int(val)
                    break
                j += 1
            i += 1
            continue

        positional.append(tok)
        i += 1

    if not positional:
        return None

    raw_target = positional[0]
    remote_cmd = positional[1:] if len(positional) > 1 else []
    # Skip our own short-lived doctor dry-runs (`ssh -o BatchMode=yes ... true`)
    if is_probe and not forwards and not is_tunnel_flag and remote_cmd == ["true"]:
        return None

    target_user = login_user
    target_host = raw_target
    if "@" in raw_target:
        u_part, h_part = raw_target.split("@", 1)
        if u_part:
            target_user = u_part
        target_host = h_part

    if not target_host:
        return None

    kind = "tunnel" if (is_tunnel_flag or (len(forwards) > 0 and len(remote_cmd) == 0)) else ("sftp" if exe == "sftp" else "session")
    return {
        "kind": kind,
        "target": clean_text(target_host, 96),
        "user": clean_text(target_user, 48),
        "port": port,
        "forwards": forwards,
    }


def _parse_forward_flag(mode_ch: str, spec: str) -> dict[str, Any] | None:
    s = spec.strip()
    if not s:
        return None
    if mode_ch == "D":
        # [bind_address:]port
        parts = s.rsplit(":", 1)
        pstr = parts[-1]
        if pstr.isdigit():
            return {"mode": "dynamic", "localPort": int(pstr), "remoteHost": "", "remotePort": 0, "spec": f"SOCKS :{pstr}"}
        return None
    mode = "local" if mode_ch == "L" else "remote"
    # [bind_addr:]port:host:hostport
    parts = s.split(":")
    if len(parts) == 3 and parts[0].isdigit() and parts[2].isdigit():
        lp, rh, rp = int(parts[0]), parts[1], int(parts[2])
        return {"mode": mode, "localPort": lp, "remoteHost": clean_text(rh, 64), "remotePort": rp, "spec": f"{mode_ch} :{lp} → {rh}:{rp}"}
    if len(parts) == 4 and parts[1].isdigit() and parts[3].isdigit():
        lp, rh, rp = int(parts[1]), parts[2], int(parts[3])
        return {"mode": mode, "localPort": lp, "remoteHost": clean_text(rh, 64), "remotePort": rp, "spec": f"{mode_ch} :{lp} → {rh}:{rp}"}
    return None


def scan_active_ssh(proc_root: str = "/proc", my_uid: int | None = None) -> dict[str, Any]:
    """Scan local /proc for user-owned active ssh sessions & tunnels (zero network traffic)."""
    uid = os.getuid() if my_uid is None else my_uid
    self_pid = os.getpid()
    uptime = _system_uptime_sec(proc_root)
    try:
        clk_tck = float(os.sysconf("SC_CLK_TCK"))
    except (AttributeError, ValueError, OSError):
        clk_tck = 100.0

    sessions: list[dict[str, Any]] = []
    tunnels: list[dict[str, Any]] = []

    try:
        entries = list(os.scandir(proc_root))
    except OSError:
        return {"sessions": [], "tunnels": []}

    for ent in entries:
        if not ent.name.isdigit():
            continue
        pid = int(ent.name)
        if pid <= 1 or pid == self_pid:
            continue
        stat_info = _read_proc_stat(proc_root, pid)
        if stat_info is None:
            continue
        comm, _ppid, start_time = stat_info
        if comm.lower() not in ("ssh", "sftp"):
            continue
        puid = _read_proc_uid(proc_root, pid)
        if puid != uid:
            continue
        argv = _read_proc_cmdline(proc_root, pid)
        parsed = parse_ssh_cmdline(argv)
        if not parsed:
            continue
        age_sec = max(0, int(uptime - (start_time / clk_tck))) if uptime > 0 else 0
        rec = {
            "pid": pid,
            "startTime": start_time,
            "kind": parsed["kind"],
            "target": parsed["target"],
            "user": parsed["user"],
            "port": parsed["port"],
            "forwards": parsed["forwards"],
            "uptimeSec": age_sec,
        }
        if parsed["kind"] == "tunnel":
            tunnels.append(rec)
        else:
            sessions.append(rec)

    sessions.sort(key=lambda x: x["pid"])
    tunnels.sort(key=lambda x: x["pid"])
    return {"sessions": sessions, "tunnels": tunnels}


def _strip_ssh_comment(line: str) -> str:
    in_quote = False
    for idx, ch in enumerate(line):
        if ch == '"':
            in_quote = not in_quote
        elif ch == "#" and not in_quote:
            return line[:idx]
    return line


def _split_ssh_directive(line: str) -> tuple[str, list[str]]:
    cleaned = _strip_ssh_comment(line).strip()
    if not cleaned:
        return "", []
    # OpenSSH allows either `Key value` or `Key=value`
    if "=" in cleaned and (cleaned.find("=") < cleaned.find(" ") or " " not in cleaned):
        k, v = cleaned.split("=", 1)
        key = k.strip().lower()
        rest = v.strip()
    else:
        parts = cleaned.split(None, 1)
        key = parts[0].strip().lower()
        rest = parts[1].strip() if len(parts) > 1 else ""
    if not rest:
        return key, []
    try:
        vals = shlex.split(rest)
    except ValueError:
        vals = rest.split()
    return key, vals


def parse_ssh_config_files(
    config_path: str,
    ssh_dir: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """
    Read-only parser for ~/.ssh/config + Include directives.
    Returns (declared_hosts, lint_warnings).
    Never reads private key files; only stats paths for existence & mode lint.
    """
    visited: set[str] = set()
    declared: list[dict[str, Any]] = []
    seen_alias_loc: dict[str, str] = {}
    lint: list[dict[str, Any]] = []
    seen_lint: set[str] = set()

    def add_lint(severity: str, code: str, message: str, host: str = "") -> None:
        key = f"{code}:{host}:{message}"
        if key in seen_lint or len(lint) >= 24:
            return
        seen_lint.add(key)
        lint.append({
            "severity": severity,
            "code": code,
            "host": clean_text(host, 48),
            "message": clean_text(message, 160),
        })

    # Check ~/.ssh directory permissions (read-only stat)
    try:
        st_dir = os.stat(ssh_dir)
        if stat.S_ISDIR(st_dir.st_mode) and (st_dir.st_mode & 0o077):
            add_lint("warn", "ssh_dir_perms", f"{ssh_dir} has open permissions ({oct(stat.S_IMODE(st_dir.st_mode))}); recommended 0700")
    except OSError:
        pass

    def walk_file(fpath: str, depth: int) -> None:
        if depth > MAX_INCLUDE_DEPTH:
            return
        real = os.path.realpath(fpath)
        if real in visited or not os.path.isfile(real):
            return
        visited.add(real)
        short_file = fpath.replace(os.path.expanduser("~"), "~")
        content = _read_text(real, MAX_CONFIG_BYTES)
        if not content:
            return

        current_aliases: list[str] = []
        current_entries: list[dict[str, Any]] = []
        file_group = _format_include_group(fpath) if depth > 0 else ""
        current_group = file_group

        for lineno, raw_line in enumerate(content.splitlines(), 1):
            gm = GROUP_COMMENT_RE.match(raw_line)
            if gm:
                gval = clean_text(gm.group(1), 32)
                current_group = file_group if gval.lower() in ("", "none", "-") else gval
                continue

            key, vals = _split_ssh_directive(raw_line)
            if not key or not vals:
                continue

            if key == "include":
                for pat in vals:
                    expanded = os.path.expanduser(pat)
                    if not os.path.isabs(expanded):
                        expanded = os.path.join(ssh_dir, expanded)
                    for inc_path in sorted(glob.glob(expanded)):
                        walk_file(inc_path, depth + 1)
                continue

            if key == "match":
                current_aliases = []
                current_entries = []
                continue

            if key == "host":
                current_aliases = []
                current_entries = []
                for pattern in vals:
                    if WILDCARD_RE.search(pattern):
                        continue
                    if not is_valid_host(pattern):
                        continue
                    loc = f"{short_file}:{lineno}"
                    if pattern in seen_alias_loc:
                        add_lint(
                            "warn",
                            "duplicate_host",
                            f"Duplicate Host '{pattern}' at {loc} (shadowed by {seen_alias_loc[pattern]})",
                            host=pattern,
                        )
                        continue
                    seen_alias_loc[pattern] = loc
                    entry = {
                        "alias": pattern,
                        "source": "config",
                        "sourceFile": loc,
                        "group": current_group,
                        "hostname": "",
                        "user": "",
                        "port": 22,
                        "proxyJump": "",
                        "identityFiles": [],
                        "forwards": [],
                    }
                    declared.append(entry)
                    current_aliases.append(pattern)
                    current_entries.append(entry)
                    if len(declared) >= MAX_HOSTS:
                        return
                continue

            if not current_entries:
                continue

            if key == "hostname":
                for e in current_entries:
                    if not e["hostname"]:
                        e["hostname"] = vals[0]
            elif key == "user":
                for e in current_entries:
                    if not e["user"]:
                        e["user"] = vals[0]
            elif key == "port" and vals[0].isdigit():
                pnum = int(vals[0])
                if 1 <= pnum <= 65535:
                    for e in current_entries:
                        e["port"] = pnum
            elif key == "proxyjump":
                for e in current_entries:
                    if not e["proxyJump"]:
                        e["proxyJump"] = ",".join(vals)
            elif key == "identityfile":
                id_path = os.path.expanduser(vals[0])
                for e in current_entries:
                    if id_path not in e["identityFiles"]:
                        e["identityFiles"].append(id_path)
                # Only stat non-token paths (skip %r/%h/%n runtime tokens)
                if "%" not in id_path:
                    if not os.path.exists(id_path):
                        add_lint(
                            "warn",
                            "missing_identity",
                            f"IdentityFile missing for '{current_aliases[0]}': {vals[0]}",
                            host=current_aliases[0],
                        )
                    else:
                        try:
                            st_k = os.stat(id_path)
                            if stat.S_ISREG(st_k.st_mode) and (st_k.st_mode & 0o077):
                                add_lint(
                                    "crit",
                                    "open_key_perms",
                                    f"Key '{vals[0]}' has unsafe permissions ({oct(stat.S_IMODE(st_k.st_mode))}); OpenSSH requires 0600",
                                    host=current_aliases[0],
                                )
                        except OSError:
                            pass
            elif key in ("localforward", "remoteforward") and len(vals) >= 2:
                fwd = _parse_config_forward("local" if key == "localforward" else "remote", vals[0], vals[1])
                if fwd:
                    for e in current_entries:
                        e["forwards"].append(fwd)
            elif key == "dynamicforward" and len(vals) >= 1:
                fwd = _parse_forward_flag("D", vals[0])
                if fwd:
                    for e in current_entries:
                        e["forwards"].append(fwd)

    walk_file(config_path, 0)
    return declared, lint


def _format_include_group(fpath: str) -> str:
    base = os.path.basename(fpath or "")
    for ext in (".conf", ".cfg", ".ssh", ".config"):
        if base.lower().endswith(ext):
            base = base[: -len(ext)]
            break
    base = re.sub(r"[-_]+", " ", base).strip()
    if not base or base.lower() == "config":
        return ""
    words = [w.upper() if len(w) <= 3 and w.isalpha() else w.capitalize() for w in base.split()]
    return clean_text(" ".join(words), 32)


def _parse_config_forward(mode: str, bind_part: str, dest_part: str) -> dict[str, Any] | None:
    lp_str = bind_part.rsplit(":", 1)[-1]
    if not lp_str.isdigit():
        return None
    if ":" not in dest_part:
        return None
    rh, rp_str = dest_part.rsplit(":", 1)
    rh = rh.strip("[]")
    if not rp_str.isdigit() or not rh:
        return None
    lp, rp = int(lp_str), int(rp_str)
    if not (1 <= lp <= 65535 and 1 <= rp <= 65535):
        return None
    ch = "L" if mode == "local" else "R"
    return {
        "mode": mode,
        "localPort": lp,
        "remoteHost": clean_text(rh, 64),
        "remotePort": rp,
        "spec": f"{ch} :{lp} → {rh}:{rp}",
    }


def resolve_with_ssh_g(alias: str, config_path: str | None = None) -> dict[str, Any] | None:
    """Resolve effective SSH parameters for an alias via real `ssh -G`."""
    ssh_bin = shutil.which("ssh")
    if not ssh_bin or not is_valid_host(alias):
        return None
    cmd = [ssh_bin, "-G"]
    if config_path:
        cmd.extend(["-F", config_path])
    cmd.extend(["--", alias])
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=2.5, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    if res.returncode != 0:
        return None

    out: dict[str, Any] = {
        "hostname": alias,
        "user": "",
        "port": 22,
        "proxyJump": "",
        "identityFiles": [],
        "forwards": [],
    }
    for line in res.stdout.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) < 2:
            continue
        k, v = parts[0].lower(), parts[1].strip()
        if k == "hostname":
            out["hostname"] = clean_text(v, 128)
        elif k == "user":
            out["user"] = clean_text(v, 64)
        elif k == "port" and v.isdigit():
            p = int(v)
            if 1 <= p <= 65535:
                out["port"] = p
        elif k == "proxyjump" and v.lower() != "none":
            out["proxyJump"] = clean_text(v, 128)
        elif k == "identityfile":
            expanded = os.path.expanduser(v)
            if expanded not in out["identityFiles"] and len(out["identityFiles"]) < 6:
                out["identityFiles"].append(expanded)
        elif k in ("localforward", "remoteforward"):
            toks = v.split(None, 1)
            if len(toks) == 2:
                fwd = _parse_config_forward("local" if k == "localforward" else "remote", toks[0], toks[1])
                if fwd and fwd not in out["forwards"]:
                    out["forwards"].append(fwd)
        elif k == "dynamicforward":
            fwd = _parse_forward_flag("D", v)
            if fwd and fwd not in out["forwards"]:
                out["forwards"].append(fwd)
    return out


def probe_ssh_banner(hostname: str, port: int, timeout_sec: float = 1.2) -> dict[str, Any]:
    """
    Lightweight non-intrusive TCP connect + SSH-2.0 banner read.
    Zero authentication attempt — never prompts for passwords or triggers fail2ban.
    """
    if not hostname or not (1 <= port <= 65535):
        return {"probed": True, "online": False, "latencyMs": -1, "banner": "", "error": "invalid_target"}
    t0 = time.monotonic()
    sock: socket.socket | None = None
    try:
        sock = socket.create_connection((hostname, port), timeout=timeout_sec)
        connect_ms = max(1, int(round((time.monotonic() - t0) * 1000)))
        sock.settimeout(min(0.6, timeout_sec))
        banner = ""
        try:
            raw = sock.recv(128)
            if raw:
                first_line = raw.splitlines()[0].decode("utf-8", errors="replace")
                banner = clean_text(first_line, 64)
        except (OSError, TimeoutError):
            pass
        return {
            "probed": True,
            "online": True,
            "latencyMs": connect_ms,
            "banner": banner,
            "error": "",
        }
    except socket.gaierror:
        return {"probed": True, "online": False, "latencyMs": -1, "banner": "", "error": "dns_failed"}
    except TimeoutError:
        return {"probed": True, "online": False, "latencyMs": -1, "banner": "", "error": "timed_out"}
    except ConnectionRefusedError:
        return {"probed": True, "online": False, "latencyMs": -1, "banner": "", "error": "connection_refused"}
    except OSError as exc:
        return {"probed": True, "online": False, "latencyMs": -1, "banner": "", "error": clean_text(exc.strerror or "unreachable", 48)}
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def query_ssh_agent() -> dict[str, Any]:
    """Query `ssh-add -l` for public key fingerprints & comments (never touches private keys)."""
    sock_path = os.environ.get("SSH_AUTH_SOCK", "").strip()
    if not sock_path:
        return {"available": False, "status": "no_socket", "keys": []}
    if not os.path.exists(sock_path):
        return {"available": False, "status": "missing_socket", "keys": []}
    ssh_add = shutil.which("ssh-add")
    if not ssh_add:
        return {"available": False, "status": "no_binary", "keys": []}
    try:
        res = subprocess.run([ssh_add, "-l"], capture_output=True, text=True, timeout=2.0, check=False)
    except (OSError, subprocess.SubprocessError):
        return {"available": False, "status": "error", "keys": []}

    if res.returncode == 1 and "no identities" in (res.stdout + res.stderr).lower():
        return {"available": True, "status": "empty", "keys": []}
    if res.returncode != 0:
        return {"available": False, "status": "unreachable", "keys": []}

    keys: list[dict[str, Any]] = []
    for line in res.stdout.splitlines():
        parts = line.strip().split()
        if len(parts) < 3:
            continue
        bits = parts[0]
        fp = parts[1]
        key_type = parts[-1].strip("()") if parts[-1].startswith("(") and parts[-1].endswith(")") else ""
        comment = " ".join(parts[2:-1]) if key_type else " ".join(parts[2:])
        keys.append({
            "bits": clean_text(bits, 12),
            "fingerprint": clean_text(fp, 64),
            "comment": clean_text(comment or "key", 64),
            "type": clean_text(key_type or "SSH", 24),
        })
        if len(keys) >= 16:
            break
    return {"available": True, "status": "ready" if keys else "empty", "keys": keys}


def detect_tools() -> dict[str, Any]:
    sftp_gui = ""
    for fm in ("nautilus", "dolphin", "thunar"):
        if shutil.which(fm):
            sftp_gui = fm
            break
    return {
        "ssh": bool(shutil.which("ssh")),
        "sftp": bool(shutil.which("sftp")),
        "sftpGui": sftp_gui,
        "sshCopyId": bool(shutil.which("ssh-copy-id")),
        "terminal": bool(shutil.which("xdg-terminal-exec")),
        "editor": bool(shutil.which("omarchy-launch-editor")),
    }


def parse_device_ports_arg(raw_json: str) -> dict[str, int]:
    if not raw_json:
        return {}
    try:
        obj = json.loads(raw_json)
    except ValueError:
        return {}
    if not isinstance(obj, dict):
        return {}
    out: dict[str, int] = {}
    for k, v in list(obj.items())[:80]:
        key = str(k or "").strip().lower()
        if not key or not is_valid_host(key):
            continue
        try:
            port = int(v)
        except (TypeError, ValueError):
            continue
        if 1 <= port <= 65535:
            out[key] = port
    return out


def parse_bookmarks_arg(raw_json: str) -> list[dict[str, Any]]:
    if not raw_json:
        return []
    try:
        arr = json.loads(raw_json)
    except ValueError:
        return []
    if not isinstance(arr, list):
        return []
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in arr[:MAX_BOOKMARKS]:
        if not isinstance(item, dict):
            continue
        host = str(item.get("host", "")).strip()
        if not is_valid_host(host):
            continue
        label = clean_text(item.get("label") or host, 48)
        user = str(item.get("user", "")).strip()
        if user and not is_valid_user(user):
            user = ""
        try:
            port = int(item.get("port", 22))
        except (TypeError, ValueError):
            port = 22
        if not (1 <= port <= 65535):
            port = 22
        pj = str(item.get("proxyJump", "")).strip()
        if pj and not is_valid_host(pj):
            pj = ""
        bid = clean_text(item.get("id") or f"bm:{label}:{host}", 64)
        if bid in seen:
            continue
        seen.add(bid)
        out.append({
            "id": bid,
            "alias": label,
            "source": "bookmark",
            "sourceFile": "bookmark",
            "hostname": host,
            "user": user,
            "port": port,
            "proxyJump": pj,
            "identityFiles": [],
            "forwards": [],
        })
    return out


def cmd_status() -> dict[str, Any]:
    active = scan_active_ssh()
    return {
        "ok": True,
        "tools": detect_tools(),
        "sessions": active["sessions"],
        "tunnels": active["tunnels"],
    }


def cmd_discover(probe: bool, timeout_ms: int, bookmarks_json: str, config_path: str | None = None) -> dict[str, Any]:
    ssh_dir = os.path.expanduser("~/.ssh")
    cfg = config_path or os.path.join(ssh_dir, "config")
    config_exists = os.path.isfile(cfg)
    declared, lint = parse_ssh_config_files(cfg, ssh_dir)
    bookmarks = parse_bookmarks_arg(bookmarks_json)
    active = scan_active_ssh()
    agent = query_ssh_agent()
    tools = detect_tools()

    # Resolve declared ~/.ssh/config aliases with real `ssh -G` in parallel
    resolved_map: dict[str, dict[str, Any]] = {}
    if declared and tools["ssh"]:
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            futs = {ex.submit(resolve_with_ssh_g, h["alias"], cfg): h["alias"] for h in declared}
            for fut in concurrent.futures.as_completed(futs):
                alias = futs[fut]
                try:
                    res = fut.result()
                    if res:
                        resolved_map[alias] = res
                except Exception:
                    pass

    hosts: list[dict[str, Any]] = []
    config_tunnels: list[dict[str, Any]] = []

    for h in declared:
        alias = h["alias"]
        eff = resolved_map.get(alias)
        hostname = (eff["hostname"] if eff else "") or h["hostname"] or alias
        user = (eff["user"] if eff else "") or h["user"]
        port = (eff["port"] if eff else h["port"]) or 22
        pj = (eff["proxyJump"] if eff else "") or h["proxyJump"]
        id_files = (eff["identityFiles"] if eff else []) or h["identityFiles"]
        fwds = (eff["forwards"] if eff else []) or h["forwards"]

        for idx, fw in enumerate(fwds):
            config_tunnels.append({
                "id": f"cfg:{alias}:{fw['mode']}:{fw['localPort']}:{idx}",
                "source": "config",
                "label": f"{alias} ({fw['spec']})",
                "host": alias,
                "user": "",
                "port": 0,
                "mode": fw["mode"],
                "localPort": fw["localPort"],
                "remoteHost": fw["remoteHost"],
                "remotePort": fw["remotePort"],
            })

        hosts.append({
            "id": f"cfg:{alias}",
            "alias": alias,
            "target": alias,
            "source": "config",
            "sourceFile": h["sourceFile"],
            "group": h.get("group", ""),
            "hostname": hostname,
            "user": user,
            "port": port,
            "proxyJump": pj,
            "identityCount": len([p for p in id_files if "%" in p or os.path.exists(p)]),
            "forwardCount": len(fwds),
            "netKind": classify_network(hostname, pj),
            "probed": False,
            "online": False,
            "latencyMs": -1,
            "banner": "",
            "probeError": "",
            "activeSessions": 0,
            "activeTunnels": 0,
        })

    for bm in bookmarks:
        hosts.append({
            "id": bm["id"],
            "alias": bm["alias"],
            "target": bm["hostname"],
            "source": "bookmark",
            "sourceFile": "bookmark",
            "group": "",
            "hostname": bm["hostname"],
            "user": bm["user"],
            "port": bm["port"],
            "proxyJump": bm["proxyJump"],
            "identityCount": 0,
            "forwardCount": 0,
            "netKind": classify_network(bm["hostname"], bm["proxyJump"]),
            "probed": False,
            "online": False,
            "latencyMs": -1,
            "banner": "",
            "probeError": "",
            "activeSessions": 0,
            "activeTunnels": 0,
        })

    # Optional concurrent TCP + SSH-2.0 banner reachability probe (ONLY when popup open / refresh!)
    if probe and hosts:
        timeout_sec = max(0.4, min(4.0, timeout_ms / 1000.0))
        # Map jump hosts so we can probe either the direct host or the first ProxyJump bastion
        by_alias = {h["alias"]: h for h in hosts}
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
            futs = {}
            for h in hosts:
                probe_host = h["hostname"]
                probe_port = h["port"]
                if h["proxyJump"]:
                    first_jump = h["proxyJump"].split(",")[0].strip()
                    if "@" in first_jump:
                        first_jump = first_jump.split("@", 1)[1]
                    j_port = 22
                    if ":" in first_jump and first_jump.rsplit(":", 1)[1].isdigit():
                        first_jump, jp = first_jump.rsplit(":", 1)
                        j_port = int(jp)
                    if first_jump in by_alias:
                        probe_host = by_alias[first_jump]["hostname"]
                        probe_port = by_alias[first_jump]["port"]
                    else:
                        probe_host = first_jump
                        probe_port = j_port
                futs[ex.submit(probe_ssh_banner, probe_host, probe_port, timeout_sec)] = h

            for fut in concurrent.futures.as_completed(futs):
                h = futs[fut]
                try:
                    pr = fut.result()
                    h["probed"] = pr["probed"]
                    h["online"] = pr["online"]
                    h["latencyMs"] = pr["latencyMs"]
                    h["banner"] = pr["banner"]
                    h["probeError"] = pr["error"]
                except Exception:
                    pass

    # Attach live session & tunnel counts from /proc
    for h in hosts:
        match_keys = {h["alias"].lower(), h["hostname"].lower(), h["target"].lower()}
        h["activeSessions"] = sum(1 for s in active["sessions"] if s["target"].lower() in match_keys)
        h["activeTunnels"] = sum(1 for t in active["tunnels"] if t["target"].lower() in match_keys)

    return {
        "ok": True,
        "configPath": cfg,
        "configExists": config_exists,
        "tools": tools,
        "agent": agent,
        "hosts": hosts,
        "configTunnels": config_tunnels[:MAX_TUNNELS],
        "sessions": active["sessions"],
        "tunnels": active["tunnels"],
        "lint": lint,
    }


def classify_doctor_stderr(stderr_text: str, returncode: int, agent_keys: int) -> tuple[str, str]:
    low = (stderr_text or "").lower()
    if returncode == 0:
        return "auth_ok", "Key authentication succeeded with zero prompts."
    if "remote host identification has changed" in low or "host key verification failed" in low:
        if "changed" in low:
            return "host_key_changed", "Remote host key changed in known_hosts (verify host identity before connecting)."
        return "host_key_unknown", "Host key not yet in ~/.ssh/known_hosts — connect once in a terminal to trust it."
    if "permission denied" in low:
        if agent_keys == 0:
            return "key_not_loaded", "Public key rejected and ssh-agent has no loaded keys (run ssh-add or verify IdentityFile)."
        return "permission_denied", "Server rejected available SSH keys (check authorized_keys, Username, or IdentityFile)."
    if "connection refused" in low:
        return "connection_refused", "TCP connection refused — sshd may be stopped or listening on a different port."
    if "operation timed out" in low or "connection timed out" in low:
        return "timed_out", "Connection timed out — host is offline, firewalled, or VPN/Tailscale/ZeroTier is disconnected."
    if "could not resolve hostname" in low or "name or service not known" in low:
        return "dns_failed", "DNS lookup failed — verify HostName or local/VPN DNS."
    if "proxyjump" in low or "stdio forwarding failed" in low:
        return "jump_failed", "ProxyJump bastion host could not forward the connection."
    if "does not provide shell" in low or "command not allowed" in low or "successfully authenticated" in low:
        return "ok_restricted", "Key authentication succeeded (remote account restricts shell commands)."
    first_line = clean_text(stderr_text.splitlines()[0] if stderr_text.strip() else f"SSH exited with code {returncode}", 140)
    return "error", first_line


def cmd_doctor(target: str, user: str, port: int, timeout_ms: int) -> dict[str, Any]:
    if not is_valid_host(target):
        return {"ok": False, "error": "Invalid SSH host target."}
    if user and not is_valid_user(user):
        return {"ok": False, "error": "Invalid username."}
    if port and not (1 <= port <= 65535):
        return {"ok": False, "error": "Invalid port."}

    ssh_bin = shutil.which("ssh")
    if not ssh_bin:
        return {"ok": False, "error": "OpenSSH client (ssh) is not installed."}

    eff = resolve_with_ssh_g(target) or {
        "hostname": target,
        "user": user,
        "port": port or 22,
        "proxyJump": "",
        "identityFiles": [],
        "forwards": [],
    }
    eff_host = eff["hostname"] or target
    eff_user = user or eff["user"]
    eff_port = port if port else (eff["port"] or 22)
    eff_pj = eff.get("proxyJump", "")

    agent = query_ssh_agent()
    timeout_sec = max(1.0, min(6.0, timeout_ms / 1000.0))

    # Stage 1: TCP / SSH banner probe (skipped as direct check if ProxyJump is set)
    if eff_pj:
        banner_probe = {"probed": False, "online": True, "latencyMs": -1, "banner": f"via {eff_pj}", "error": ""}
    else:
        banner_probe = probe_ssh_banner(eff_host, eff_port, min(2.5, timeout_sec))

    # Stage 2: Non-interactive BatchMode key-only dry-run (NEVER prompts for passwords)
    cmd = [
        ssh_bin,
        "-o", "BatchMode=yes",
        "-o", "PasswordAuthentication=no",
        "-o", "KbdInteractiveAuthentication=no",
        "-o", "PreferredAuthentications=publickey",
        "-o", "NumberOfPasswordPrompts=0",
        "-o", f"ConnectTimeout={max(2, int(round(timeout_sec)))}",
        "-T",
    ]
    if user:
        cmd.extend(["-l", user])
    if port:
        cmd.extend(["-p", str(port)])
    cmd.extend(["--", target, "true"])

    t0 = time.monotonic()
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec + 3.0, check=False)
        auth_ms = max(1, int(round((time.monotonic() - t0) * 1000)))
        diag_code, diag_msg = classify_doctor_stderr(res.stderr + "\n" + res.stdout, res.returncode, len(agent.get("keys", [])))
    except subprocess.TimeoutExpired:
        auth_ms = int(timeout_sec * 1000)
        diag_code, diag_msg = "timed_out", "Authentication check timed out."
    except OSError as exc:
        auth_ms = 0
        diag_code, diag_msg = "error", clean_text(str(exc), 140)

    return {
        "ok": True,
        "target": target,
        "effective": {
            "hostname": eff_host,
            "user": eff_user,
            "port": eff_port,
            "proxyJump": eff_pj,
            "identityFiles": [p.replace(os.path.expanduser("~"), "~") for p in eff.get("identityFiles", [])[:4]],
        },
        "banner": banner_probe,
        "auth": {
            "code": diag_code,
            "ok": diag_code in ("auth_ok", "ok_restricted"),
            "message": diag_msg,
            "elapsedMs": auth_ms,
        },
        "agentKeyCount": len(agent.get("keys", [])),
    }


def _local_port_in_use(port: int) -> bool:
    for family, addr in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
        s = socket.socket(family, socket.SOCK_STREAM)
        try:
            s.settimeout(0.15)
            if s.connect_ex((addr, port)) == 0:
                return True
        except OSError:
            pass
        finally:
            try:
                s.close()
            except OSError:
                pass
    return False


def cmd_tunnel_start(
    host: str,
    mode: str,
    local_port: int,
    remote_host: str,
    remote_port: int,
    user: str,
    port: int,
) -> dict[str, Any]:
    if not is_valid_host(host):
        return {"ok": False, "error": "Invalid SSH host."}
    if mode not in ("local", "remote", "dynamic"):
        return {"ok": False, "error": "Invalid tunnel mode."}
    if mode in ("local", "dynamic") and not (1024 <= local_port <= 65535):
        return {"ok": False, "error": "Local port must be between 1024 and 65535."}
    if mode == "remote" and not (1 <= local_port <= 65535):
        return {"ok": False, "error": "Remote bind port must be between 1 and 65535."}
    if mode in ("local", "remote"):
        if not is_valid_remote_host(remote_host):
            return {"ok": False, "error": "Invalid destination host."}
        if not (1 <= remote_port <= 65535):
            return {"ok": False, "error": "Destination port must be between 1 and 65535."}
    if user and not is_valid_user(user):
        return {"ok": False, "error": "Invalid username."}
    if port and not (1 <= port <= 65535):
        return {"ok": False, "error": "Invalid SSH port."}

    ssh_bin = shutil.which("ssh")
    if not ssh_bin:
        return {"ok": False, "error": "OpenSSH client (ssh) is not installed."}

    if mode in ("local", "dynamic") and _local_port_in_use(local_port):
        return {"ok": False, "error": f"Local port {local_port} is already in use."}

    cmd = [
        ssh_bin,
        "-N",
        "-T",
        "-o", "ExitOnForwardFailure=yes",
        "-o", "BatchMode=yes",
        "-o", "PasswordAuthentication=no",
        "-o", "KbdInteractiveAuthentication=no",
        "-o", "ServerAliveInterval=30",
        "-o", "ServerAliveCountMax=3",
        "-o", "ConnectTimeout=6",
    ]
    if user:
        cmd.extend(["-l", user])
    if port:
        cmd.extend(["-p", str(port)])

    if mode == "local":
        cmd.extend(["-L", f"127.0.0.1:{local_port}:{remote_host}:{remote_port}"])
    elif mode == "remote":
        cmd.extend(["-R", f"{local_port}:{remote_host}:{remote_port}"])
    else:
        cmd.extend(["-D", f"127.0.0.1:{local_port}"])

    cmd.extend(["--", host])

    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
    except OSError as exc:
        return {"ok": False, "error": clean_text(str(exc), 140)}

    # Wait briefly to catch immediate auth / forward failures vs live bind
    deadline = time.monotonic() + 2.4
    while time.monotonic() < deadline:
        rc = proc.poll()
        if rc is not None:
            err_raw = ""
            try:
                if proc.stderr:
                    err_raw = proc.stderr.read(1024).decode("utf-8", errors="replace")
            except OSError:
                pass
            _code, msg = classify_doctor_stderr(err_raw, rc, 1)
            return {"ok": False, "error": msg}
        if mode in ("local", "dynamic") and _local_port_in_use(local_port):
            break
        time.sleep(0.1)

    # Close our stderr read handle so detached ssh keeps running cleanly
    if proc.stderr:
        try:
            proc.stderr.close()
        except OSError:
            pass

    st = _read_proc_stat("/proc", proc.pid)
    return {
        "ok": True,
        "pid": proc.pid,
        "startTime": st[2] if st else 0,
        "host": host,
        "mode": mode,
        "localPort": local_port,
    }


def disconnect_ssh_pid(
    pid: int,
    expected_start_time: int,
    proc_root: str = "/proc",
    my_uid: int | None = None,
    signal_fn: Callable[[int, int], Any] = os.kill,
) -> dict[str, Any]:
    """Safely terminate ONLY a user-owned ssh/sftp process matching exact start_time."""
    if pid <= 1 or expected_start_time < 0:
        return {"ok": False, "error": "Invalid process target."}
    uid = os.getuid() if my_uid is None else my_uid
    st = _read_proc_stat(proc_root, pid)
    if st is None:
        return {"ok": True, "alreadyExited": True}
    comm, _ppid, live_start = st
    if live_start != expected_start_time:
        return {"ok": False, "error": "Process identity changed; refused to signal."}
    puid = _read_proc_uid(proc_root, pid)
    if puid != uid:
        return {"ok": False, "error": "Refused: process is not owned by current user."}
    exe = _read_proc_exe_name(proc_root, pid).lower()
    if comm.lower() not in ("ssh", "sftp") and exe not in ("ssh", "sftp"):
        return {"ok": False, "error": "Refused: target is not an SSH client process."}

    try:
        signal_fn(pid, signal.SIGTERM)
        return {"ok": True, "signaled": True, "pid": pid}
    except ProcessLookupError:
        return {"ok": True, "alreadyExited": True}
    except PermissionError:
        return {"ok": False, "error": "Permission denied."}
    except OSError as exc:
        return {"ok": False, "error": clean_text(str(exc), 120)}


def _read_zt_token(token_path: str = ZT_TOKEN_PATH) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(token_path, flags)
    except OSError:
        return ""
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_size > 4096:
            return ""
        if (st.st_mode & 0o077) != 0:
            # Immediately lock down insecure legacy token permissions on disk and refuse
            # to reuse a potentially exposed credential until replaced.
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
            return ""
        with os.fdopen(fd, "r", encoding="utf-8") as f:
            fd = -1
            tok = f.read(256).strip()
            return tok if ZT_TOKEN_RE.match(tok) else ""
    except OSError:
        return ""
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def _write_zt_token(token: str, token_path: str = ZT_TOKEN_PATH) -> None:
    d = os.path.dirname(token_path) or "."
    if os.path.islink(d):
        raise OSError("Refusing to write token into a symlinked directory.")
    os.makedirs(d, mode=0o700, exist_ok=True)
    pst = os.lstat(d)
    if not stat.S_ISDIR(pst.st_mode) or pst.st_uid != os.getuid():
        raise OSError("Refusing to write token into an untrusted directory.")
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    fd, tmp = tempfile.mkstemp(prefix=".zt-tok-", suffix=".tmp", dir=d)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, (token + "\n").encode("utf-8"))
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp, token_path)
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse all HTTP redirects so Authorization headers can never leave api.zerotier.com."""

    def redirect_request(self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            "Redirects are disabled for authenticated ZeroTier API requests.",
            headers,
            fp,
        )


def _zt_api_get_json(path: str, token: str, timeout: float = 5.0) -> tuple[Any, str]:
    """Fixed HTTPS GET against ZeroTier Central API with strict TLS verification and no redirects."""
    if not path.startswith("/"):
        return None, "Invalid API path."
    url = ZT_API_BASE + path
    req = urllib.request.Request(
        url,
        headers={
            "Authorization": f"token {token}",
            "Accept": "application/json",
            "User-Agent": "SSHLens/1.0",
        },
        method="GET",
    )
    ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        _NoRedirectHandler(),
    )
    deadline = time.monotonic() + max(0.5, float(timeout))
    try:
        with opener.open(req, timeout=timeout) as resp:
            chunks: list[bytes] = []
            total = 0
            while True:
                if time.monotonic() >= deadline:
                    return None, "ZeroTier API request timed out."
                want = min(16384, MAX_ZT_RESPONSE_BYTES + 1 - total)
                part = resp.read(want)
                if not part:
                    break
                total += len(part)
                if total > MAX_ZT_RESPONSE_BYTES:
                    return None, "ZeroTier API response exceeded size limit."
                chunks.append(part)
            return json.loads(b"".join(chunks).decode("utf-8", errors="replace")), ""
    except urllib.error.HTTPError as exc:
        if exc.code in (301, 302, 303, 307, 308):
            return None, "ZeroTier API redirect refused for token safety."
        if exc.code in (401, 403):
            return None, "ZeroTier API token was rejected (check token at my.zerotier.com)."
        return None, f"ZeroTier API HTTP {exc.code}."
    except (urllib.error.URLError, TimeoutError, OSError):
        return None, "Could not reach api.zerotier.com."
    except ValueError:
        return None, "Invalid JSON from ZeroTier API."


def parse_zerotier_members(
    network_name: str,
    members: list[Any],
    self_ips: set[str],
    now_ms: int | None = None,
) -> list[dict[str, Any]]:
    """Filter ZeroTier Central members strictly to authorized & online remote devices."""
    out: list[dict[str, Any]] = []
    if not isinstance(members, list):
        return out
    ref_ms = int(time.time() * 1000) if now_ms is None else now_ms
    for m in members:
        if not isinstance(m, dict):
            continue
        cfg = m.get("config") or {}
        if not isinstance(cfg, dict) or not cfg.get("authorized", False):
            continue
        # ZeroTier Central provides `online` boolean plus `lastOnline` epoch ms
        is_online = bool(m.get("online", False))
        if not is_online:
            last_online = int(m.get("lastOnline") or 0)
            clock_ms = int(m.get("clock") or ref_ms)
            if last_online > 0 and (clock_ms - last_online) <= 180_000:
                is_online = True
        if not is_online:
            continue

        ips = cfg.get("ipAssignments") or []
        if not isinstance(ips, list):
            continue
        chosen_ip = ""
        for cand in ips:
            s = str(cand or "").strip()
            try:
                ip_obj = ipaddress.ip_address(s)
                if isinstance(ip_obj, ipaddress.IPv4Address):
                    chosen_ip = s
                    break
                if not chosen_ip:
                    chosen_ip = s
            except ValueError:
                continue
        if not chosen_ip or chosen_ip in self_ips:
            continue

        node_id = clean_text(m.get("nodeId") or "", 24)
        dev_name = clean_text(m.get("name") or "", 48) or clean_text(m.get("description") or "", 48) or (f"zt-{node_id}" if node_id else chosen_ip)
        out.append({
            "id": f"zt:{chosen_ip}",
            "name": dev_name,
            "ip": chosen_ip,
            "port": 22,
            "source": "zerotier",
            "sourceDetail": clean_text(network_name or "ZeroTier", 40),
            "nodeId": node_id,
            "os": "",
            "online": True,
            "passive": False,
        })
    return out


def _get_local_ips_and_interfaces() -> tuple[set[str], bool, list[str]]:
    self_ips: set[str] = {"127.0.0.1", "::1"}
    has_zt = False
    wg_ifaces: list[str] = []
    ip_bin = shutil.which("ip")
    if not ip_bin:
        return self_ips, has_zt, wg_ifaces
    try:
        res = subprocess.run([ip_bin, "-j", "addr"], capture_output=True, text=True, timeout=2.0, check=False)
        if res.returncode == 0 and res.stdout.strip():
            ifaces = json.loads(res.stdout)
            for iface in ifaces if isinstance(ifaces, list) else []:
                ifname = str(iface.get("ifname", ""))
                if ifname.startswith("zt"):
                    has_zt = True
                elif ifname.startswith("wg"):
                    wg_ifaces.append(ifname)
                for info in iface.get("addr_info", []) or []:
                    loc = str(info.get("local", "")).strip()
                    if loc:
                        self_ips.add(loc)
    except (OSError, subprocess.SubprocessError, ValueError):
        pass
    return self_ips, has_zt, wg_ifaces


def parse_ip_neighbors(raw_json: str, self_ips: set[str]) -> list[dict[str, Any]]:
    """Parse `ip -j neigh show` into passive ZeroTier / LAN candidate IPv4 entries."""
    out: list[dict[str, Any]] = []
    try:
        arr = json.loads(raw_json or "[]")
    except ValueError:
        return out
    if not isinstance(arr, list):
        return out
    seen: set[str] = set()
    for item in arr:
        if not isinstance(item, dict):
            continue
        dst = str(item.get("dst", "")).strip()
        dev = str(item.get("dev", "")).strip()
        states = item.get("state") or []
        if not dst or dst in self_ips or dst in seen:
            continue
        try:
            ip_obj = ipaddress.ip_address(dst)
            if not isinstance(ip_obj, ipaddress.IPv4Address) or ip_obj.is_multicast or ip_obj.is_loopback:
                continue
        except ValueError:
            continue
        state_set = {str(s).upper() for s in states} if isinstance(states, list) else set()
        if state_set & {"FAILED", "INCOMPLETE"}:
            continue
        is_zt = dev.startswith("zt")
        # For LAN, only probe actively reachable neighbors; for ZeroTier, allow REACHABLE/STALE/DELAY
        if not is_zt and "REACHABLE" not in state_set:
            continue
        seen.add(dst)
        out.append({
            "id": f"{'zt' if is_zt else 'lan'}:{dst}",
            "name": dst,
            "ip": dst,
            "port": 22,
            "source": "zerotier" if is_zt else "lan",
            "sourceDetail": f"ZeroTier ({dev})" if is_zt else f"LAN ({dev})",
            "nodeId": "",
            "os": "",
            "online": True,
            "passive": True,
        })
    return out


def parse_avahi_ssh_output(raw: str, self_ips: set[str]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    for line in (raw or "").splitlines():
        if not line.startswith("=;"):
            continue
        parts = line.split(";")
        if len(parts) < 9:
            continue
        proto = parts[2]
        if proto != "IPv4":
            continue
        svc_name = clean_text(parts[3], 48)
        hostname = clean_text(parts[6].rstrip("."), 64)
        ip = parts[7].strip()
        port_s = parts[8].strip()
        if not ip or ip in self_ips or not port_s.isdigit():
            continue
        port = int(port_s)
        if not (1 <= port <= 65535) or (ip, port) in seen:
            continue
        seen.add((ip, port))
        out.append({
            "id": f"lan:{ip}:{port}",
            "name": svc_name or hostname or ip,
            "ip": ip,
            "port": port,
            "source": "lan",
            "sourceDetail": hostname or "mDNS _ssh._tcp",
            "nodeId": "",
            "os": "",
            "online": True,
            "passive": False,
        })
    return out


def parse_tailscale_peers(raw_json: str, self_ips: set[str]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    try:
        data = json.loads(raw_json or "{}")
    except ValueError:
        return out
    if not isinstance(data, dict):
        return out
    self_node = data.get("Self")
    local_ips = set(self_ips)
    if isinstance(self_node, dict):
        for s_ip in (self_node.get("TailscaleIPs") or []):
            s = str(s_ip or "").strip()
            if s:
                local_ips.add(s)
    tailnet = clean_text(data.get("MagicDNSSuffix") or "", 48)
    peers = data.get("Peer")
    if not isinstance(peers, dict):
        return out
    for peer in peers.values():
        if not isinstance(peer, dict) or not peer.get("Online", False):
            continue
        ips = peer.get("TailscaleIPs") or []
        chosen = ""
        for cand in ips if isinstance(ips, list) else []:
            s = str(cand or "").strip()
            try:
                if isinstance(ipaddress.ip_address(s), ipaddress.IPv4Address):
                    chosen = s
                    break
            except ValueError:
                continue
        if not chosen or chosen in local_ips:
            continue
        dns_short = str(peer.get("DNSName") or "").rstrip(".").split(".")[0]
        name = clean_text(peer.get("HostName") or dns_short or chosen, 48)
        os_name = clean_text(peer.get("OS") or "", 24)
        detail = f"Tailscale ({os_name})" if os_name else (tailnet or "Tailscale")
        out.append({
            "id": f"ts:{chosen}",
            "name": name,
            "ip": chosen,
            "port": 22,
            "source": "tailscale",
            "sourceDetail": detail,
            "nodeId": "",
            "os": os_name,
            "online": True,
            "passive": False,
        })
    return out


def parse_netbird_peers(raw_json: str, self_ips: set[str]) -> list[dict[str, Any]]:
    """Parse `netbird status --json` into online/connected NetBird mesh peers."""
    out: list[dict[str, Any]] = []
    try:
        data = json.loads(raw_json or "{}")
    except ValueError:
        return out
    if not isinstance(data, dict):
        return out
    local_ips = set(self_ips)
    self_nb = str(data.get("netbirdIp") or "").split("/", 1)[0].strip()
    if self_nb:
        local_ips.add(self_nb)

    peers_obj = data.get("peers")
    details = peers_obj.get("details") if isinstance(peers_obj, dict) else None
    if not isinstance(details, list):
        return out
    seen: set[str] = set()
    for peer in details:
        if not isinstance(peer, dict):
            continue
        status = str(peer.get("status") or "").strip().lower()
        if status != "connected":
            continue
        raw_ip = str(peer.get("netbirdIp") or "").split("/", 1)[0].strip()
        if not raw_ip or raw_ip in local_ips or raw_ip in seen:
            continue
        try:
            ipaddress.ip_address(raw_ip)
        except ValueError:
            continue
        seen.add(raw_ip)
        fqdn = clean_text(str(peer.get("fqdn") or "").rstrip("."), 64)
        short_name = clean_text(fqdn.split(".")[0] if fqdn else raw_ip, 48)
        conn_type = clean_text(peer.get("connectionType") or "", 16)
        detail = f"NetBird ({conn_type})" if (conn_type and conn_type != "-") else "NetBird"
        out.append({
            "id": f"nb:{raw_ip}",
            "name": short_name or raw_ip,
            "ip": raw_ip,
            "port": 22,
            "source": "netbird",
            "sourceDetail": detail,
            "nodeId": "",
            "os": "",
            "online": True,
            "passive": False,
        })
    return out


def parse_wireguard_routes(raw_json: str, self_ips: set[str]) -> list[dict[str, Any]]:
    """Extract passive /32 WireGuard peer host routes from `ip -j route show` (unprivileged)."""
    out: list[dict[str, Any]] = []
    try:
        arr = json.loads(raw_json or "[]")
    except ValueError:
        return out
    if not isinstance(arr, list):
        return out
    seen: set[str] = set()
    for route in arr:
        if not isinstance(route, dict):
            continue
        dev = str(route.get("dev") or "").strip()
        if not dev.startswith("wg"):
            continue
        dst = str(route.get("dst") or "").strip()
        # Accept explicit single-host peer routes (`10.8.0.2` or `10.8.0.2/32`)
        if "/" in dst:
            host_part, prefix = dst.split("/", 1)
            if prefix != "32":
                continue
            dst_ip = host_part
        else:
            dst_ip = dst
        if not dst_ip or dst_ip in self_ips or dst_ip in seen:
            continue
        try:
            ip_obj = ipaddress.ip_address(dst_ip)
            if not isinstance(ip_obj, ipaddress.IPv4Address) or ip_obj.is_multicast or ip_obj.is_loopback:
                continue
        except ValueError:
            continue
        seen.add(dst_ip)
        out.append({
            "id": f"wg:{dst_ip}",
            "name": dst_ip,
            "ip": dst_ip,
            "port": 22,
            "source": "wireguard",
            "sourceDetail": f"WireGuard ({dev})",
            "nodeId": "",
            "os": "",
            "online": True,
            "passive": True,
        })
    return out


def cmd_zt_token(action: str, token_path: str = ZT_TOKEN_PATH) -> dict[str, Any]:
    if action == "status":
        tok = _read_zt_token(token_path)
        return {"ok": True, "hasToken": bool(tok)}
    if action == "clear":
        try:
            if os.path.exists(token_path):
                os.remove(token_path)
        except OSError as exc:
            return {"ok": False, "error": clean_text(str(exc), 120)}
        return {"ok": True, "hasToken": False}
    if action == "save":
        raw = sys.stdin.read(512).strip()
        if not ZT_TOKEN_RE.match(raw):
            return {"ok": False, "error": "Invalid ZeroTier Central API token format."}
        nets, err = _zt_api_get_json("/network", raw, timeout=5.0)
        if err:
            return {"ok": False, "error": err}
        if not isinstance(nets, list):
            return {"ok": False, "error": "Unexpected response from ZeroTier API."}
        try:
            _write_zt_token(raw, token_path)
        except OSError as exc:
            return {"ok": False, "error": clean_text(str(exc), 120)}
        return {"ok": True, "hasToken": True, "networkCount": len(nets)}
    return {"ok": False, "error": "Unknown token action."}


def _read_etc_hosts_map(hosts_path: str = "/etc/hosts") -> dict[str, str]:
    mapping: dict[str, str] = {}
    raw = _read_text(hosts_path, 65536)
    for line in raw.splitlines():
        clean = line.split("#", 1)[0].strip()
        if not clean:
            continue
        parts = clean.split()
        if len(parts) < 2:
            continue
        ip = parts[0]
        if ip in ("127.0.0.1", "::1"):
            continue
        name = clean_text(parts[1], 48)
        if name and ip not in mapping:
            mapping[ip] = name
    return mapping


def _resolve_ip_hostname(ip: str, source: str, etc_hosts: dict[str, str]) -> str:
    """Best-effort fast reverse hostname lookup via /etc/hosts, PTR DNS, or Avahi mDNS."""
    if ip in etc_hosts:
        return etc_hosts[ip]
    # Try fast reverse DNS (only returns if local router / DNS / NSS knows this IP)
    try:
        host, _aliases, _addrs = socket.gethostbyaddr(ip)
        h = clean_text(host.rstrip("."), 48)
        if h and h != ip:
            return h[:-6] if h.endswith(".local") else h
    except (OSError, socket.herror, socket.gaierror):
        pass
    # Try quick Avahi mDNS reverse lookup for LAN IPs
    if source == "lan":
        avahi_res = shutil.which("avahi-resolve-address")
        if avahi_res:
            try:
                res = subprocess.run([avahi_res, ip], capture_output=True, text=True, timeout=0.6, check=False)
                if res.returncode == 0 and res.stdout.strip():
                    parts = res.stdout.strip().split()
                    if len(parts) >= 2:
                        h = clean_text(parts[1].rstrip("."), 48)
                        if h and h != ip:
                            return h[:-6] if h.endswith(".local") else h
            except (OSError, subprocess.SubprocessError):
                pass
    return ""


def cmd_network_scan(
    timeout_ms: int,
    bookmarks_json: str = "",
    device_ports_json: str = "",
    token_path: str = ZT_TOKEN_PATH,
) -> dict[str, Any]:
    """Discover online ZeroTier, Tailscale/Headscale, NetBird, WireGuard, and LAN devices."""
    self_ips, has_zt_iface, wg_ifaces = _get_local_ips_and_interfaces()
    zt_token = _read_zt_token(token_path)
    zt_meta = {
        "hasToken": bool(zt_token),
        "hasInterface": has_zt_iface,
        "hasBinary": bool(shutil.which("zerotier-cli")),
        "networkCount": 0,
        "error": "",
    }
    ts_meta = {"available": bool(shutil.which("tailscale")), "peerCount": 0}
    nb_meta = {"available": bool(shutil.which("netbird")), "peerCount": 0}
    wg_meta = {"available": len(wg_ifaces) > 0, "interfaces": wg_ifaces[:4], "peerCount": 0}

    devices_by_ip: dict[str, dict[str, Any]] = {}

    def add_device(dev: dict[str, Any]) -> None:
        ip = dev["ip"]
        existing = devices_by_ip.get(ip)
        # Prefer named / authoritative API sources over passive kernel neighbor/route IPs
        if existing is None or (existing.get("passive") and not dev.get("passive")):
            devices_by_ip[ip] = dev

    # 1. ZeroTier Central API (online authorized devices with real names)
    if zt_token:
        nets, err = _zt_api_get_json("/network", zt_token, timeout=5.0)
        if err:
            zt_meta["error"] = err
        elif isinstance(nets, list):
            zt_meta["networkCount"] = len(nets)
            for net in nets[:10]:
                if not isinstance(net, dict):
                    continue
                nwid = str(net.get("id", "")).strip()
                if not ZT_NWID_RE.match(nwid):
                    continue
                net_cfg = net.get("config") or {}
                net_name = clean_text(net_cfg.get("name") if isinstance(net_cfg, dict) else "", 40) or nwid
                members, merr = _zt_api_get_json(f"/network/{nwid}/member", zt_token, timeout=5.0)
                if merr:
                    if not zt_meta["error"]:
                        zt_meta["error"] = merr
                    continue
                for dev in parse_zerotier_members(net_name, members, self_ips):
                    add_device(dev)

    # 2. Tailscale / Headscale peers (zero-config when `tailscale` CLI is installed)
    ts_bin = shutil.which("tailscale")
    if ts_bin:
        try:
            res = subprocess.run([ts_bin, "status", "--json"], capture_output=True, text=True, timeout=2.5, check=False)
            if res.returncode == 0:
                ts_devs = parse_tailscale_peers(res.stdout, self_ips)
                ts_meta["peerCount"] = len(ts_devs)
                for dev in ts_devs:
                    add_device(dev)
        except (OSError, subprocess.SubprocessError):
            pass

    # 3. NetBird peers (zero-config when `netbird` CLI is installed)
    nb_bin = shutil.which("netbird")
    if nb_bin:
        try:
            res = subprocess.run([nb_bin, "status", "--json"], capture_output=True, text=True, timeout=2.5, check=False)
            if res.returncode == 0:
                nb_devs = parse_netbird_peers(res.stdout, self_ips)
                nb_meta["peerCount"] = len(nb_devs)
                for dev in nb_devs:
                    add_device(dev)
        except (OSError, subprocess.SubprocessError):
            pass

    # 4. WireGuard /32 peer routes (unprivileged via `ip -j route show`)
    ip_bin = shutil.which("ip")
    if ip_bin and wg_ifaces:
        try:
            res = subprocess.run([ip_bin, "-j", "route", "show"], capture_output=True, text=True, timeout=1.5, check=False)
            if res.returncode == 0:
                wg_devs = parse_wireguard_routes(res.stdout, self_ips)
                wg_meta["peerCount"] = len(wg_devs)
                for dev in wg_devs:
                    add_device(dev)
        except (OSError, subprocess.SubprocessError):
            pass

    # 5. Local Avahi mDNS `_ssh._tcp`
    avahi_bin = shutil.which("avahi-browse")
    if avahi_bin:
        try:
            res = subprocess.run([avahi_bin, "-tpr", "_ssh._tcp"], capture_output=True, text=True, timeout=1.6, check=False)
            if res.returncode == 0:
                for dev in parse_avahi_ssh_output(res.stdout, self_ips):
                    add_device(dev)
        except (OSError, subprocess.SubprocessError):
            pass

    # 6. Passive kernel neighbors (`ip -j neigh show`) for local LAN + ZeroTier fallback
    if ip_bin:
        try:
            res = subprocess.run([ip_bin, "-j", "neigh", "show"], capture_output=True, text=True, timeout=1.5, check=False)
            if res.returncode == 0:
                for dev in parse_ip_neighbors(res.stdout, self_ips):
                    add_device(dev)
        except (OSError, subprocess.SubprocessError):
            pass

    # Cross-match against ~/.ssh/config hosts and saved Quick Bookmarks by resolved IP
    ssh_dir = os.path.expanduser("~/.ssh")
    cfg_path = os.path.join(ssh_dir, "config")
    ip_to_cfg: dict[str, dict[str, Any]] = {}
    declared, _ = parse_ssh_config_files(cfg_path, ssh_dir)
    if declared and shutil.which("ssh"):
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            futs = {ex.submit(resolve_with_ssh_g, h["alias"], cfg_path): h["alias"] for h in declared}
            for fut in concurrent.futures.as_completed(futs):
                alias = futs[fut]
                try:
                    eff = fut.result()
                    if eff and eff.get("hostname"):
                        ip_to_cfg[eff["hostname"].lower()] = {
                            "alias": alias,
                            "user": eff.get("user", ""),
                            "port": eff.get("port", 22),
                        }
                except Exception:
                    pass

    ip_to_bm: dict[str, dict[str, Any]] = {}
    for bm in parse_bookmarks_arg(bookmarks_json):
        if bm.get("hostname"):
            ip_to_bm[bm["hostname"].lower()] = bm
    device_ports = parse_device_ports_arg(device_ports_json)

    candidates = list(devices_by_ip.values())[:MAX_NETWORK_DEVICES]

    # Attach ~/.ssh/config or Quick Bookmark match & remembered custom ports before SSH banner probe
    for dev in candidates:
        ip_key = dev["ip"].lower()
        m = ip_to_cfg.get(ip_key)
        if m:
            dev["matchedAlias"] = m["alias"]
            dev["matchedUser"] = m["user"]
            dev["port"] = m["port"] or dev["port"]
        else:
            dev["matchedAlias"] = ""
            dev["matchedUser"] = ""
            bm = ip_to_bm.get(ip_key)
            if bm:
                if dev["name"] == dev["ip"]:
                    dev["name"] = bm["alias"]
                dev["matchedUser"] = bm.get("user", "")
                dev["port"] = bm.get("port") or dev["port"]
        custom_port = device_ports.get(ip_key)
        if custom_port:
            dev["port"] = custom_port

    # Concurrent SSH-2.0 banner check + best-effort reverse hostname lookup for unnamed IPs
    # Give VPN peers (ZeroTier/Tailscale) a slightly wider timeout so cold UDP path setup succeeds on first scan.
    base_timeout_sec = max(0.45, min(2.5, timeout_ms / 1000.0))
    vpn_timeout_sec = max(base_timeout_sec, 2.4)
    etc_hosts = _read_etc_hosts_map()
    if candidates:
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
            probe_futs = {
                ex.submit(
                    probe_ssh_banner,
                    d["ip"],
                    d["port"],
                    vpn_timeout_sec if d.get("source") in ("zerotier", "tailscale", "netbird", "wireguard") else base_timeout_sec,
                ): d
                for d in candidates
            }
            name_futs = {
                ex.submit(_resolve_ip_hostname, d["ip"], d["source"], etc_hosts): d
                for d in candidates
                if d["name"] == d["ip"] and not d["matchedAlias"]
            }
            for fut in concurrent.futures.as_completed(probe_futs):
                d = probe_futs[fut]
                try:
                    pr = fut.result()
                    d["sshOpen"] = bool(pr.get("online", False))
                    d["latencyMs"] = pr.get("latencyMs", -1)
                    d["banner"] = pr.get("banner", "")
                except Exception:
                    d["sshOpen"] = False
                    d["latencyMs"] = -1
                    d["banner"] = ""
            for fut in concurrent.futures.as_completed(name_futs):
                d = name_futs[fut]
                try:
                    resolved = fut.result()
                    if resolved:
                        d["name"] = resolved
                except Exception:
                    pass

    # Filter out passive kernel-neighbor IPs that don't actually respond on SSH
    final_devices: list[dict[str, Any]] = []
    for d in candidates:
        if d.get("passive") and not d.get("sshOpen"):
            continue
        d.pop("passive", None)
        final_devices.append(d)

    # Sort: SSH-open first, then mesh VPNs before LAN, then name
    src_rank = {"zerotier": 0, "tailscale": 1, "netbird": 2, "wireguard": 3, "lan": 4}
    final_devices.sort(key=lambda d: (
        0 if d.get("sshOpen") else 1,
        src_rank.get(d.get("source", "lan"), 5),
        str(d.get("name", "")).lower(),
    ))

    try:
        default_user = clean_text(os.environ.get("USER") or getpass.getuser() or "", 48)
    except Exception:
        default_user = ""

    return {
        "ok": True,
        "defaultUser": default_user,
        "zerotier": zt_meta,
        "tailscale": ts_meta,
        "netbird": nb_meta,
        "wireguard": wg_meta,
        "devices": final_devices,
    }


def emit(payload: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(payload, ensure_ascii=False, separators=(",", ":")))
    sys.stdout.write("\n")
    sys.stdout.flush()


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="ssh_helper.py", add_help=False)
    sub = parser.add_subparsers(dest="cmd")

    sub.add_parser("status")

    p_disc = sub.add_parser("discover")
    p_disc.add_argument("--probe", action="store_true")
    p_disc.add_argument("--timeout-ms", type=int, default=1200)
    p_disc.add_argument("--bookmarks-json", default="")

    p_net = sub.add_parser("network-scan")
    p_net.add_argument("--timeout-ms", type=int, default=900)
    p_net.add_argument("--bookmarks-json", default="")
    p_net.add_argument("--device-ports-json", default="")

    p_zt = sub.add_parser("zt-token")
    zt_grp = p_zt.add_mutually_exclusive_group(required=True)
    zt_grp.add_argument("--status", action="store_true")
    zt_grp.add_argument("--save", action="store_true")
    zt_grp.add_argument("--clear", action="store_true")

    p_doc = sub.add_parser("doctor")
    p_doc.add_argument("target")
    p_doc.add_argument("--user", default="")
    p_doc.add_argument("--port", type=int, default=0)
    p_doc.add_argument("--timeout-ms", type=int, default=4000)

    p_tun = sub.add_parser("tunnel-start")
    p_tun.add_argument("--host", required=True)
    p_tun.add_argument("--mode", required=True)
    p_tun.add_argument("--local-port", type=int, required=True)
    p_tun.add_argument("--remote-host", default="127.0.0.1")
    p_tun.add_argument("--remote-port", type=int, default=0)
    p_tun.add_argument("--user", default="")
    p_tun.add_argument("--port", type=int, default=0)

    p_dis = sub.add_parser("disconnect")
    p_dis.add_argument("--pid", type=int, required=True)
    p_dis.add_argument("--start-time", type=int, required=True)

    try:
        args = parser.parse_args(argv)
    except SystemExit:
        emit({"ok": False, "error": "Invalid arguments."})
        return 2

    if args.cmd == "status":
        emit(cmd_status())
        return 0
    if args.cmd == "discover":
        emit(cmd_discover(args.probe, args.timeout_ms, args.bookmarks_json))
        return 0
    if args.cmd == "network-scan":
        emit(cmd_network_scan(args.timeout_ms, args.bookmarks_json, args.device_ports_json))
        return 0
    if args.cmd == "zt-token":
        act = "save" if args.save else ("clear" if args.clear else "status")
        emit(cmd_zt_token(act))
        return 0
    if args.cmd == "doctor":
        emit(cmd_doctor(args.target, args.user, args.port, args.timeout_ms))
        return 0
    if args.cmd == "tunnel-start":
        emit(cmd_tunnel_start(args.host, args.mode, args.local_port, args.remote_host, args.remote_port, args.user, args.port))
        return 0
    if args.cmd == "disconnect":
        emit(disconnect_ssh_pid(args.pid, args.start_time))
        return 0

    emit({"ok": False, "error": "Unknown subcommand."})
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
