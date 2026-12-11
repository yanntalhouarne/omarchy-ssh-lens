.pragma library

var HOST_RE = /^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$/
var USER_RE = /^[A-Za-z0-9._-]{1,64}$/
var REMOTE_HOST_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/
var MAX_BOOKMARKS = 40
var MAX_TUNNELS = 40

function isList(v) {
  return Array.isArray(v) || Boolean(v && typeof v === "object" && typeof v.length === "number")
}

function toArray(v) {
  if (!isList(v)) return []
  var out = []
  for (var i = 0; i < v.length; i++) out.push(v[i])
  return out
}

function truncateText(raw, maxLen) {
  var limit = maxLen > 0 ? maxLen : 120
  var s = String(raw === undefined || raw === null ? "" : raw)
    .replace(/[\x00-\x1f\x7f]+/g, " ")
    .trim()
  if (s.length <= limit) return s
  return s.slice(0, Math.max(1, limit - 1)) + "…"
}

function neutralizeMarkup(raw, maxLen) {
  var clean = truncateText(raw, maxLen || 160)
  return clean
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;")
}

function sanitizeHostTarget(raw) {
  var s = String(raw || "").trim()
  if (!s || s.charAt(0) === "-" || s.length > 128) return ""
  return HOST_RE.test(s) ? s : ""
}

function sanitizeUser(raw) {
  var s = String(raw || "").trim()
  if (!s || s.charAt(0) === "-") return ""
  return USER_RE.test(s) ? s : ""
}

function sanitizeRemoteHost(raw) {
  var s = String(raw || "").trim()
  if (!s || s.charAt(0) === "-") return ""
  return REMOTE_HOST_RE.test(s) ? s : ""
}

function sanitizePort(raw, minPort, maxPort) {
  var n = Math.floor(Number(raw))
  var lo = minPort !== undefined ? minPort : 1
  var hi = maxPort !== undefined ? maxPort : 65535
  if (!isFinite(n) || n < lo || n > hi) return 0
  return n
}

function mergeInlineSettings(current, patch) {
  var out = {}
  if (current && typeof current === "object") {
    var keys = Object.keys(current)
    for (var i = 0; i < keys.length; i++) out[keys[i]] = current[keys[i]]
  }
  if (patch && typeof patch === "object") {
    var pkeys = Object.keys(patch)
    for (var j = 0; j < pkeys.length; j++) out[pkeys[j]] = patch[pkeys[j]]
  }
  return out
}

function parseFavorites(raw) {
  var map = {}
  var parts = String(raw || "").split("|")
  for (var i = 0; i < parts.length; i++) {
    var k = String(parts[i] || "").trim()
    if (k) map[k] = true
  }
  return map
}

function toggleFavorite(raw, hostId) {
  var key = String(hostId || "").trim()
  if (!key) return String(raw || "")
  var map = parseFavorites(raw)
  if (map[key]) delete map[key]
  else map[key] = true
  return Object.keys(map).sort().join("|")
}

function parseCustomBookmarks(raw) {
  var list = []
  try {
    var parsed = typeof raw === "string" ? JSON.parse(raw || "[]") : raw
    if (!isList(parsed)) return list
    var seen = {}
    for (var i = 0; i < Math.min(parsed.length, MAX_BOOKMARKS); i++) {
      var b = parsed[i]
      if (!b || typeof b !== "object") continue
      var host = sanitizeHostTarget(b.host)
      if (!host) continue
      var label = truncateText(b.label || host, 40)
      var user = sanitizeUser(b.user)
      var port = sanitizePort(b.port, 1, 65535) || 22
      var pj = sanitizeHostTarget(b.proxyJump)
      var id = truncateText(b.id || ("bm:" + label + ":" + host), 64)
      if (seen[id]) continue
      seen[id] = true
      list.push({ id: id, label: label, host: host, user: user, port: port, proxyJump: pj })
    }
  } catch (e) {
    return []
  }
  return list
}

function addCustomBookmark(raw, entry) {
  var host = sanitizeHostTarget(entry && entry.host)
  if (!host) return { ok: false, error: "invalidHost", raw: String(raw || "[]") }
  var label = truncateText((entry && entry.label) || host, 40)
  var user = sanitizeUser(entry && entry.user)
  var port = sanitizePort(entry && entry.port, 1, 65535) || 22
  var pj = sanitizeHostTarget(entry && entry.proxyJump)
  var list = parseCustomBookmarks(raw)
  if (list.length >= MAX_BOOKMARKS) return { ok: false, error: "limitReached", raw: JSON.stringify(list) }
  var id = "bm:" + label.toLowerCase().replace(/[^a-z0-9._-]+/g, "-") + ":" + host
  for (var i = 0; i < list.length; i++) {
    if (list[i].id === id) {
      list[i] = { id: id, label: label, host: host, user: user, port: port, proxyJump: pj }
      return { ok: true, id: id, raw: JSON.stringify(list) }
    }
  }
  list.push({ id: id, label: label, host: host, user: user, port: port, proxyJump: pj })
  return { ok: true, id: id, raw: JSON.stringify(list) }
}

function removeCustomBookmark(raw, id) {
  var target = String(id || "").trim()
  var list = parseCustomBookmarks(raw)
  var next = []
  for (var i = 0; i < list.length; i++) {
    if (list[i].id !== target) next.push(list[i])
  }
  return JSON.stringify(next)
}

function parseCustomTunnels(raw) {
  var list = []
  try {
    var parsed = typeof raw === "string" ? JSON.parse(raw || "[]") : raw
    if (!isList(parsed)) return list
    var seen = {}
    for (var i = 0; i < Math.min(parsed.length, MAX_TUNNELS); i++) {
      var t = parsed[i]
      if (!t || typeof t !== "object") continue
      var host = sanitizeHostTarget(t.host)
      var mode = t.mode === "remote" ? "remote" : (t.mode === "dynamic" ? "dynamic" : "local")
      var lp = sanitizePort(t.localPort, mode === "remote" ? 1 : 1024, 65535)
      if (!host || !lp) continue
      var rh = mode === "dynamic" ? "" : (sanitizeRemoteHost(t.remoteHost) || "127.0.0.1")
      var rp = mode === "dynamic" ? 0 : sanitizePort(t.remotePort, 1, 65535)
      if (mode !== "dynamic" && !rp) continue
      var user = sanitizeUser(t.user)
      var port = sanitizePort(t.port, 1, 65535)
      var label = truncateText(t.label || (host + " :" + lp), 48)
      var id = truncateText(t.id || ("tun:" + host + ":" + mode + ":" + lp), 64)
      if (seen[id]) continue
      seen[id] = true
      list.push({
        id: id,
        source: "custom",
        label: label,
        host: host,
        user: user,
        port: port,
        mode: mode,
        localPort: lp,
        remoteHost: rh,
        remotePort: rp
      })
    }
  } catch (e) {
    return []
  }
  return list
}

function addCustomTunnel(raw, entry) {
  var host = sanitizeHostTarget(entry && entry.host)
  if (!host) return { ok: false, error: "invalidHost", raw: String(raw || "[]") }
  var mode = entry && entry.mode === "remote" ? "remote" : (entry && entry.mode === "dynamic" ? "dynamic" : "local")
  var lp = sanitizePort(entry && entry.localPort, mode === "remote" ? 1 : 1024, 65535)
  if (!lp) return { ok: false, error: "invalidLocalPort", raw: String(raw || "[]") }
  var rh = mode === "dynamic" ? "" : (sanitizeRemoteHost(entry && entry.remoteHost) || "127.0.0.1")
  var rp = mode === "dynamic" ? 0 : sanitizePort(entry && entry.remotePort, 1, 65535)
  if (mode !== "dynamic" && !rp) return { ok: false, error: "invalidRemotePort", raw: String(raw || "[]") }
  var user = sanitizeUser(entry && entry.user)
  var port = sanitizePort(entry && entry.port, 1, 65535)
  var label = truncateText((entry && entry.label) || (host + " :" + lp), 48)
  var list = parseCustomTunnels(raw)
  if (list.length >= MAX_TUNNELS) return { ok: false, error: "limitReached", raw: JSON.stringify(list) }
  var id = "tun:" + host + ":" + mode + ":" + lp + ":" + rp
  var rec = { id: id, source: "custom", label: label, host: host, user: user, port: port, mode: mode, localPort: lp, remoteHost: rh, remotePort: rp }
  for (var i = 0; i < list.length; i++) {
    if (list[i].id === id) {
      list[i] = rec
      return { ok: true, id: id, raw: JSON.stringify(list) }
    }
  }
  list.push(rec)
  return { ok: true, id: id, raw: JSON.stringify(list) }
}

function removeCustomTunnel(raw, id) {
  var target = String(id || "").trim()
  var list = parseCustomTunnels(raw)
  var next = []
  for (var i = 0; i < list.length; i++) {
    if (list[i].id !== target) next.push(list[i])
  }
  return JSON.stringify(next)
}

function formatTunnelSpec(t) {
  if (!t) return ""
  if (t.mode === "dynamic") return "SOCKS5 127.0.0.1:" + t.localPort
  var arrow = t.mode === "remote" ? "←" : "→"
  return (t.mode === "remote" ? "R :" : "L :") + t.localPort + " " + arrow + " " + t.remoteHost + ":" + t.remotePort
}

function mergeTunnelsWithActive(configTunnels, customTunnels, activeTunnels) {
  var merged = []
  var active = toArray(activeTunnels)
  var usedActivePids = {}

  function findRunning(spec) {
    for (var i = 0; i < active.length; i++) {
      var a = active[i]
      if (!a || String(a.target || "").toLowerCase() !== String(spec.host || "").toLowerCase()) continue
      var fwds = toArray(a.forwards)
      for (var j = 0; j < fwds.length; j++) {
        var f = fwds[j]
        if (f && f.mode === spec.mode && Number(f.localPort) === Number(spec.localPort)) {
          usedActivePids[a.pid] = true
          return a
        }
      }
    }
    return null
  }

  function pushSpec(spec) {
    var run = findRunning(spec)
    merged.push({
      id: spec.id,
      source: spec.source || "custom",
      label: truncateText(spec.label || spec.host, 48),
      host: spec.host,
      user: spec.user || "",
      port: Number(spec.port) || 0,
      mode: spec.mode,
      localPort: Number(spec.localPort) || 0,
      remoteHost: spec.remoteHost || "",
      remotePort: Number(spec.remotePort) || 0,
      specText: formatTunnelSpec(spec),
      running: Boolean(run),
      pid: run ? run.pid : 0,
      startTime: run ? run.startTime : 0,
      uptimeSec: run ? run.uptimeSec : 0
    })
  }

  var ct = toArray(customTunnels)
  for (var ci = 0; ci < ct.length; ci++) pushSpec(ct[ci])
  var cfg = toArray(configTunnels)
  for (var fi = 0; fi < cfg.length; fi++) pushSpec(cfg[fi])

  // Also include ad-hoc running tunnels started outside SSHLens
  for (var ai = 0; ai < active.length; ai++) {
    var a = active[ai]
    if (!a || usedActivePids[a.pid]) continue
    var fwds = toArray(a.forwards)
    var f0 = fwds.length > 0 ? fwds[0] : null
    merged.push({
      id: "live:" + a.pid,
      source: "live",
      label: a.target,
      host: a.target,
      user: a.user || "",
      port: a.port || 0,
      mode: f0 ? f0.mode : "local",
      localPort: f0 ? f0.localPort : 0,
      remoteHost: f0 ? f0.remoteHost : "",
      remotePort: f0 ? f0.remotePort : 0,
      specText: f0 ? (f0.spec || formatTunnelSpec(f0)) : "SSH tunnel",
      running: true,
      pid: a.pid,
      startTime: a.startTime || 0,
      uptimeSec: a.uptimeSec || 0
    })
  }

  // Running tunnels first, then custom, then config
  merged.sort(function(x, y) {
    if (x.running !== y.running) return x.running ? -1 : 1
    return String(x.label).localeCompare(String(y.label))
  })
  return merged
}

function parseCollapsedGroups(raw) {
  return parseFavorites(raw)
}

function toggleCollapsedGroup(raw, groupKey) {
  return toggleFavorite(raw, groupKey)
}

function resolveHostGroup(host) {
  if (!host) return "Remote"
  var explicit = truncateText(host.group || "", 32)
  if (explicit) return explicit
  if (host.source === "bookmark") return "Bookmarks"
  if (host.netKind === "vpn") return "VPN"
  if (host.netKind === "lan") return "LAN"
  if (host.netKind === "jump") return "Jump"
  return "Remote"
}

function buildHostListItems(filteredHosts, groupEnabled, collapsedMap, query) {
  var list = toArray(filteredHosts)
  if (!groupEnabled) {
    var flat = []
    for (var i = 0; i < list.length; i++) {
      flat.push({ kind: "host", host: list[i], hostIndex: i })
    }
    return { rows: flat, visibleHosts: list }
  }

  var groups = {}
  var order = []
  var standardOrder = { VPN: 1, LAN: 2, Jump: 3, Remote: 4, Bookmarks: 5 }
  for (var j = 0; j < list.length; j++) {
    var h = list[j]
    if (!h) continue
    var g = resolveHostGroup(h)
    if (!groups[g]) {
      groups[g] = { key: g, label: g, hosts: [], onlineCount: 0, isCustom: !standardOrder[g] }
      order.push(g)
    }
    groups[g].hosts.push(h)
    if (h.online) groups[g].onlineCount++
  }

  order.sort(function(a, b) {
    var ga = groups[a]
    var gb = groups[b]
    if (ga.isCustom !== gb.isCustom) return ga.isCustom ? -1 : 1
    if (!ga.isCustom && !gb.isCustom) {
      return (standardOrder[a] || 99) - (standardOrder[b] || 99)
    }
    return a.localeCompare(b)
  })

  var cmap = collapsedMap || {}
  var searching = String(query || "").trim() !== ""
  var rows = []
  var visibleHosts = []
  for (var k = 0; k < order.length; k++) {
    var grp = groups[order[k]]
    var isCollapsed = !searching && Boolean(cmap[grp.key])
    rows.push({
      kind: "header",
      groupKey: grp.key,
      label: grp.label,
      count: grp.hosts.length,
      onlineCount: grp.onlineCount,
      collapsed: isCollapsed
    })
    if (!isCollapsed) {
      for (var m = 0; m < grp.hosts.length; m++) {
        var idx = visibleHosts.length
        visibleHosts.push(grp.hosts[m])
        rows.push({ kind: "host", host: grp.hosts[m], hostIndex: idx })
      }
    }
  }
  return { rows: rows, visibleHosts: visibleHosts }
}

function filterAndSortHosts(hosts, query, filterMode, favMap) {
  var list = toArray(hosts)
  var q = String(query || "").trim().toLowerCase()
  var fm = String(filterMode || "all")
  var f = favMap || {}
  var out = []

  for (var i = 0; i < list.length; i++) {
    var h = list[i]
    if (!h) continue
    var isFav = Boolean(f[h.id] || f[h.alias])
    var isActive = (Number(h.activeSessions) || 0) > 0 || (Number(h.activeTunnels) || 0) > 0
    if (fm === "starred" && !isFav) continue
    if (fm === "online" && !h.online) continue
    if (fm === "active" && !isActive) continue

    if (q) {
      var hay = (
        String(h.alias || "") + " " +
        String(h.hostname || "") + " " +
        String(h.user || "") + " " +
        String(h.proxyJump || "") + " " +
        String(h.netKind || "") + " " +
        String(h.group || "")
      ).toLowerCase()
      if (hay.indexOf(q) === -1) continue
    }
    out.push(h)
  }

  out.sort(function(a, b) {
    var aFav = Boolean(f[a.id] || f[a.alias])
    var bFav = Boolean(f[b.id] || f[b.alias])
    if (aFav !== bFav) return aFav ? -1 : 1
    var aAct = (Number(a.activeSessions) || 0) + (Number(a.activeTunnels) || 0) > 0
    var bAct = (Number(b.activeSessions) || 0) + (Number(b.activeTunnels) || 0) > 0
    if (aAct !== bAct) return aAct ? -1 : 1
    if (Boolean(a.online) !== Boolean(b.online)) return a.online ? -1 : 1
    return String(a.alias || "").localeCompare(String(b.alias || ""))
  })
  return out
}

function buildSshTerminalArgs(host, overrideUser) {
  if (!host) return null
  var target = sanitizeHostTarget(host.source === "bookmark" ? host.hostname : (host.alias || host.target))
  if (!target) return null
  var argv = ["xdg-terminal-exec", "ssh"]
  var ov = sanitizeUser(overrideUser)
  if (host.source === "bookmark") {
    var user = ov || sanitizeUser(host.user)
    var port = sanitizePort(host.port, 1, 65535)
    var pj = sanitizeHostTarget(host.proxyJump)
    if (user) argv.push("-l", user)
    if (port && port !== 22) argv.push("-p", String(port))
    if (pj) argv.push("-J", pj)
  } else if (ov) {
    argv.push("-l", ov)
  }
  argv.push("--", target)
  return argv
}

function buildSshCommandDisplay(host) {
  if (!host) return ""
  var target = sanitizeHostTarget(host.source === "bookmark" ? host.hostname : (host.alias || host.target))
  if (!target) return ""
  var parts = ["ssh"]
  if (host.source === "bookmark") {
    var user = sanitizeUser(host.user)
    var port = sanitizePort(host.port, 1, 65535)
    var pj = sanitizeHostTarget(host.proxyJump)
    if (port && port !== 22) parts.push("-p", String(port))
    if (pj) parts.push("-J", pj)
    parts.push(user ? (user + "@" + target) : target)
  } else {
    parts.push(target)
  }
  return parts.join(" ")
}

function buildCopyIdArgs(targetRaw, userRaw, portRaw, proxyJumpRaw, isConfigAlias) {
  var target = sanitizeHostTarget(targetRaw)
  if (!target) return null
  var user = sanitizeUser(userRaw)
  var port = sanitizePort(portRaw, 1, 65535)
  var pj = sanitizeHostTarget(proxyJumpRaw)
  var argv = ["xdg-terminal-exec", "ssh-copy-id"]
  if (port && port !== 22) argv.push("-p", String(port))
  if (!isConfigAlias && pj) argv.push("-o", "ProxyJump=" + pj)
  var dest = user ? (user + "@" + target) : target
  argv.push("--", dest)
  return argv
}

function buildHostCopyIdArgs(host, overrideUser) {
  if (!host) return null
  var isBookmark = host.source === "bookmark"
  var target = sanitizeHostTarget(isBookmark ? host.hostname : (host.alias || host.target))
  if (!target) return null
  var ov = sanitizeUser(overrideUser)
  if (isBookmark) {
    return buildCopyIdArgs(target, ov || host.user, host.port, host.proxyJump, false)
  }
  return buildCopyIdArgs(target, ov, 0, "", true)
}

function buildNetworkCopyIdArgs(dev, chosenUser, chosenPort) {
  if (!dev) return null
  var user = sanitizeUser(chosenUser)
  var effPort = sanitizePort(chosenPort, 1, 65535) || sanitizePort(dev.port, 1, 65535) || 22
  if (dev.matchedAlias) {
    var alias = sanitizeHostTarget(dev.matchedAlias)
    if (alias) {
      var matchedU = sanitizeUser(dev.matchedUser)
      var basePort = sanitizePort(dev.port, 1, 65535) || 22
      return buildCopyIdArgs(
        alias,
        (user && user !== matchedU) ? user : "",
        effPort !== basePort ? effPort : 0,
        "",
        true
      )
    }
  }
  return buildCopyIdArgs(dev.ip, user || dev.matchedUser, effPort, "", false)
}

function buildSftpLaunchArgs(host, sftpGui) {
  if (!host) return null
  var target = sanitizeHostTarget(host.source === "bookmark" ? host.hostname : (host.alias || host.target))
  if (!target) return null

  // If a GUI SFTP-capable file manager (nautilus/dolphin/thunar) is installed and host has direct hostname
  if (sftpGui && (sftpGui === "nautilus" || sftpGui === "dolphin" || sftpGui === "thunar") && !host.proxyJump) {
    var hname = sanitizeHostTarget(host.hostname || target)
    if (hname) {
      var u = sanitizeUser(host.user)
      var p = sanitizePort(host.port, 1, 65535)
      var url = "sftp://" + (u ? (u + "@") : "") + hname + (p && p !== 22 ? (":" + p) : "") + "/"
      return [sftpGui, url]
    }
  }

  // Universal fallback: launch interactive `sftp` inside user's Omarchy terminal
  var argv = ["xdg-terminal-exec", "sftp"]
  if (host.source === "bookmark") {
    var port = sanitizePort(host.port, 1, 65535)
    var pj = sanitizeHostTarget(host.proxyJump)
    var user = sanitizeUser(host.user)
    if (port && port !== 22) argv.push("-P", String(port))
    if (pj) argv.push("-J", pj)
    argv.push("--", user ? (user + "@" + target) : target)
  } else {
    argv.push("--", target)
  }
  return argv
}

function parseDeviceUsers(raw) {
  var map = {}
  try {
    var parsed = typeof raw === "string" ? JSON.parse(raw || "{}") : raw
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return map
    var keys = Object.keys(parsed)
    for (var i = 0; i < Math.min(keys.length, 80); i++) {
      var k = sanitizeHostTarget(keys[i])
      var u = sanitizeUser(parsed[keys[i]])
      if (k && u) map[k] = u
    }
  } catch (e) {
    return {}
  }
  return map
}

function setDeviceUser(raw, ipOrKey, user) {
  var k = sanitizeHostTarget(ipOrKey)
  if (!k) return String(raw || "{}")
  var map = parseDeviceUsers(raw)
  var u = sanitizeUser(user)
  if (u) map[k] = u
  else delete map[k]
  return JSON.stringify(map)
}

function resolveDeviceUser(dev, deviceUsersMap, fallbackUser) {
  if (!dev) return sanitizeUser(fallbackUser)
  var m = deviceUsersMap || {}
  if (dev.ip && m[dev.ip]) return sanitizeUser(m[dev.ip])
  if (dev.matchedUser) return sanitizeUser(dev.matchedUser)
  return sanitizeUser(fallbackUser)
}

function collectSuggestedUsers(hosts, deviceUsersMap, fallbackUser) {
  var out = []
  var seen = {}
  function pushUser(raw) {
    var u = sanitizeUser(raw)
    if (!u || seen[u] || out.length >= 7) return
    seen[u] = true
    out.push(u)
  }
  pushUser(fallbackUser)
  var hs = toArray(hosts)
  for (var i = 0; i < hs.length; i++) {
    if (hs[i] && hs[i].user) pushUser(hs[i].user)
  }
  if (deviceUsersMap && typeof deviceUsersMap === "object") {
    var dk = Object.keys(deviceUsersMap)
    for (var j = 0; j < dk.length; j++) pushUser(deviceUsersMap[dk[j]])
  }
  var common = ["root", "pi", "ubuntu", "admin", "debian"]
  for (var c = 0; c < common.length; c++) pushUser(common[c])
  return out
}

function parseDevicePorts(raw) {
  var map = {}
  try {
    var parsed = typeof raw === "string" ? JSON.parse(raw || "{}") : raw
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return map
    var keys = Object.keys(parsed)
    for (var i = 0; i < Math.min(keys.length, 80); i++) {
      var k = sanitizeHostTarget(keys[i])
      var p = sanitizePort(parsed[keys[i]], 1, 65535)
      if (k && p && p !== 22) map[k] = p
    }
  } catch (e) {
    return {}
  }
  return map
}

function setDevicePort(raw, ipOrKey, port) {
  var k = sanitizeHostTarget(ipOrKey)
  if (!k) return String(raw || "{}")
  var map = parseDevicePorts(raw)
  var p = sanitizePort(port, 1, 65535)
  if (p && p !== 22) map[k] = p
  else delete map[k]
  return JSON.stringify(map)
}

function resolveDevicePort(dev, devicePortsMap) {
  if (!dev) return 22
  var m = devicePortsMap || {}
  if (dev.ip && m[dev.ip]) {
    var mp = sanitizePort(m[dev.ip], 1, 65535)
    if (mp) return mp
  }
  return sanitizePort(dev.port, 1, 65535) || 22
}

function buildNetworkConnectArgs(dev, chosenUser, chosenPort) {
  if (!dev) return null
  var user = sanitizeUser(chosenUser)
  var effPort = sanitizePort(chosenPort, 1, 65535) || sanitizePort(dev.port, 1, 65535) || 22
  if (dev.matchedAlias) {
    var alias = sanitizeHostTarget(dev.matchedAlias)
    if (alias) {
      var matchedU = sanitizeUser(dev.matchedUser)
      var basePort = sanitizePort(dev.port, 1, 65535) || 22
      var argvA = ["xdg-terminal-exec", "ssh"]
      if (user && user !== matchedU) argvA.push("-l", user)
      if (effPort !== basePort) argvA.push("-p", String(effPort))
      argvA.push("--", alias)
      return argvA
    }
  }
  var ip = sanitizeHostTarget(dev.ip)
  if (!ip) return null
  var finalUser = user || sanitizeUser(dev.matchedUser)
  var argv = ["xdg-terminal-exec", "ssh"]
  if (finalUser) argv.push("-l", finalUser)
  if (effPort && effPort !== 22) argv.push("-p", String(effPort))
  argv.push("--", ip)
  return argv
}

function filterNetworkDevices(devices, query, sourceFilter, sshOnly) {
  var list = toArray(devices)
  var q = String(query || "").trim().toLowerCase()
  var sf = String(sourceFilter || "all")
  var out = []
  for (var i = 0; i < list.length; i++) {
    var d = list[i]
    if (!d) continue
    if (sf !== "all" && d.source !== sf) continue
    if (sshOnly && !d.sshOpen) continue
    if (q) {
      var hay = (
        String(d.name || "") + " " +
        String(d.ip || "") + " " +
        String(d.sourceDetail || "") + " " +
        String(d.matchedAlias || "")
      ).toLowerCase()
      if (hay.indexOf(q) === -1) continue
    }
    out.push(d)
  }
  return out
}

function buildNetworkSourceChips(devices, ztInfo, tsInfo, nbInfo, wgInfo, allLabel) {
  var chips = [{ id: "all", label: allLabel || "All" }]
  var hasSrc = {}
  var list = toArray(devices)
  for (var i = 0; i < list.length; i++) {
    if (list[i] && list[i].source) hasSrc[list[i].source] = true
  }
  if (hasSrc.zerotier || (ztInfo && (ztInfo.hasToken || ztInfo.hasInterface || ztInfo.hasBinary))) {
    chips.push({ id: "zerotier", label: "ZeroTier" })
  }
  if (hasSrc.tailscale || (tsInfo && tsInfo.available)) {
    chips.push({ id: "tailscale", label: "Tailscale" })
  }
  if (hasSrc.netbird || (nbInfo && nbInfo.available)) {
    chips.push({ id: "netbird", label: "NetBird" })
  }
  if (hasSrc.wireguard || (wgInfo && wgInfo.available)) {
    chips.push({ id: "wireguard", label: "WireGuard" })
  }
  chips.push({ id: "lan", label: "LAN" })
  return chips
}

function networkSourceLabel(source) {
  if (source === "zerotier") return "ZeroTier"
  if (source === "tailscale") return "Tailscale"
  if (source === "netbird") return "NetBird"
  if (source === "wireguard") return "WireGuard"
  return "LAN"
}

function formatUptime(sec) {
  var s = Math.max(0, Math.floor(Number(sec) || 0))
  if (s < 60) return s + "s"
  var mins = Math.floor(s / 60)
  var hrs = Math.floor(mins / 60)
  var rem = mins % 60
  if (hrs >= 24) return Math.floor(hrs / 24) + "d " + (hrs % 24) + "h"
  if (hrs > 0) return hrs + "h " + rem + "m"
  return mins + "m"
}

function buildBarTooltip(sessions, tunnels, hostCount, labels) {
  var l = labels || {}
  var lines = [neutralizeMarkup(l.title || "SSHLens", 48)]
  var sc = toArray(sessions).length
  var tc = toArray(tunnels).length
  if (sc > 0 || tc > 0) {
    var parts = []
    if (sc > 0) parts.push(sc + " SSH")
    if (tc > 0) parts.push(tc + (tc === 1 ? " tunnel" : " tunnels"))
    lines.push(neutralizeMarkup((l.activePrefix || "Active: ") + parts.join(" · "), 120))
  } else if (hostCount > 0) {
    lines.push(neutralizeMarkup((l.hostsReady || "%1 hosts configured").replace("%1", String(hostCount)), 120))
  } else {
    lines.push(neutralizeMarkup(l.idle || "Ready · Zero background probes while closed", 120))
  }
  if (l.hint) lines.push(neutralizeMarkup(l.hint, 140))
  return lines.join("\n")
}

function buildDemoState() {
  return {
    configPath: "~/.ssh/config",
    configExists: true,
    tools: { ssh: true, sftp: true, sftpGui: "", sshCopyId: true, terminal: true, editor: true },
    agent: {
      available: true,
      status: "ready",
      keys: [
        { bits: "256", fingerprint: "SHA256:k9xM4vR8qLp2wN7bT1cY5eH3jF6gD0aZ", comment: "yann@omarchy-laptop", type: "ED25519" },
        { bits: "256", fingerprint: "SHA256:p3mQ9zV1rK8nL4xW2bC6tY0hJ5sF7dA", comment: "yubikey-homelab", type: "ED25519-SK" }
      ]
    },
    hosts: [
      {
        id: "cfg:pve-lab", alias: "pve-lab", target: "pve-lab", source: "config", sourceFile: "~/.ssh/config:3", group: "Homelab",
        hostname: "192.168.1.10", user: "root", port: 22, proxyJump: "",
        identityCount: 1, forwardCount: 1, netKind: "lan",
        probed: true, online: true, latencyMs: 2, banner: "SSH-2.0-OpenSSH_9.6p1", probeError: "",
        activeSessions: 1, activeTunnels: 1
      },
      {
        id: "cfg:prod-api", alias: "prod-api", target: "prod-api", source: "config", sourceFile: "~/.ssh/config:11", group: "Production",
        hostname: "100.88.14.22", user: "deploy", port: 2222, proxyJump: "",
        identityCount: 1, forwardCount: 1, netKind: "vpn",
        probed: true, online: true, latencyMs: 18, banner: "SSH-2.0-OpenSSH_9.9", probeError: "",
        activeSessions: 1, activeTunnels: 0
      },
      {
        id: "cfg:db-internal", alias: "db-internal", target: "db-internal", source: "config", sourceFile: "~/.ssh/config:19", group: "Production",
        hostname: "10.0.4.18", user: "ops", port: 22, proxyJump: "prod-api",
        identityCount: 1, forwardCount: 1, netKind: "jump",
        probed: true, online: true, latencyMs: 21, banner: "SSH-2.0-OpenSSH_9.9", probeError: "",
        activeSessions: 0, activeTunnels: 1
      },
      {
        id: "cfg:build-box", alias: "build-box", target: "build-box", source: "config", sourceFile: "~/.ssh/config:27", group: "Homelab",
        hostname: "192.168.1.54", user: "yann", port: 22, proxyJump: "",
        identityCount: 1, forwardCount: 0, netKind: "lan",
        probed: true, online: false, latencyMs: -1, banner: "", probeError: "timed_out",
        activeSessions: 0, activeTunnels: 0
      }
    ],
    configTunnels: [
      { id: "cfg:pve-lab:local:8006:0", source: "config", label: "Proxmox Web UI", host: "pve-lab", user: "", port: 0, mode: "local", localPort: 8006, remoteHost: "127.0.0.1", remotePort: 8006 },
      { id: "cfg:db-internal:local:5432:0", source: "config", label: "Postgres Primary", host: "db-internal", user: "", port: 0, mode: "local", localPort: 5432, remoteHost: "127.0.0.1", remotePort: 5432 },
      { id: "cfg:prod-api:dynamic:1080:0", source: "config", label: "Prod SOCKS5 Proxy", host: "prod-api", user: "", port: 0, mode: "dynamic", localPort: 1080, remoteHost: "", remotePort: 0 }
    ],
    sessions: [
      { pid: 48120, startTime: 100200, kind: "session", target: "pve-lab", user: "root", port: 22, forwards: [], uptimeSec: 2640 },
      { pid: 51408, startTime: 100900, kind: "session", target: "prod-api", user: "deploy", port: 2222, forwards: [], uptimeSec: 780 }
    ],
    tunnels: [
      { pid: 49210, startTime: 100400, kind: "tunnel", target: "pve-lab", user: "", port: 0, forwards: [{ mode: "local", localPort: 8006, remoteHost: "127.0.0.1", remotePort: 8006, spec: "L :8006 → 127.0.0.1:8006" }], uptimeSec: 2510 },
      { pid: 52014, startTime: 101100, kind: "tunnel", target: "db-internal", user: "", port: 0, forwards: [{ mode: "local", localPort: 5432, remoteHost: "127.0.0.1", remotePort: 5432, spec: "L :5432 → 127.0.0.1:5432" }], uptimeSec: 420 }
    ],
    lint: [
      { severity: "warn", code: "duplicate_host", host: "staging", message: "Duplicate Host 'staging' at ~/.ssh/config.d/work:4 (shadowed by ~/.ssh/config:34)" }
    ],
    doctor: {
      ok: true,
      target: "prod-api",
      effective: { hostname: "100.88.14.22", user: "deploy", port: 2222, proxyJump: "", identityFiles: ["~/.ssh/id_ed25519"] },
      banner: { probed: true, online: true, latencyMs: 18, banner: "SSH-2.0-OpenSSH_9.9", error: "" },
      auth: { code: "auth_ok", ok: true, message: "Key authentication succeeded with zero prompts.", elapsedMs: 142 },
      agentKeyCount: 2
    },
    network: {
      defaultUser: "yann",
      zerotier: { hasToken: true, hasInterface: true, hasBinary: true, networkCount: 1, error: "" },
      tailscale: { available: true, peerCount: 1 },
      netbird: { available: true, peerCount: 1 },
      wireguard: { available: false, interfaces: [], peerCount: 0 },
      devices: [
        { id: "zt:10.243.120.130", name: "ha-coap-pi", ip: "10.243.120.130", port: 22, source: "zerotier", sourceDetail: "Home ZeroTier", nodeId: "a1b2c3d4e5", os: "", online: true, sshOpen: true, latencyMs: 11, banner: "SSH-2.0-OpenSSH_9.2p1", matchedAlias: "ha-coap", matchedUser: "pi" },
        { id: "nb:100.64.0.5",     name: "dev-vm", ip: "100.64.0.5", port: 22, source: "netbird", sourceDetail: "NetBird (P2P)", nodeId: "", os: "", online: true, sshOpen: true, latencyMs: 9, banner: "SSH-2.0-OpenSSH_9.9", matchedAlias: "", matchedUser: "" },
        { id: "ts:100.88.14.22",   name: "prod-api", ip: "100.88.14.22", port: 2222, source: "tailscale", sourceDetail: "Tailscale (linux)", nodeId: "", os: "linux", online: true, sshOpen: true, latencyMs: 18, banner: "SSH-2.0-OpenSSH_9.9", matchedAlias: "prod-api", matchedUser: "deploy" },
        { id: "zt:10.243.232.9",   name: "nas-backup", ip: "10.243.232.9", port: 22, source: "zerotier", sourceDetail: "Home ZeroTier", nodeId: "9988776655", os: "", online: true, sshOpen: false, latencyMs: -1, banner: "", matchedAlias: "", matchedUser: "" }
      ]
    }
  }
}
