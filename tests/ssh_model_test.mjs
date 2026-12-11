import test from "node:test"
import assert from "node:assert/strict"
import fs from "node:fs"
import path from "node:path"
import vm from "node:vm"
import { fileURLToPath } from "node:url"

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const repoRoot = path.resolve(__dirname, "..")

function loadModel() {
  const src = fs.readFileSync(path.join(repoRoot, "SshModel.js"), "utf8").replace(/^\.pragma library\s*\n/, "")
  const sandbox = { Math, Number, String, Boolean, Array, Object, JSON, isFinite, RegExp }
  vm.createContext(sandbox)
  vm.runInContext(src, sandbox, { filename: "SshModel.js" })
  return sandbox
}

const M = loadModel()

test("neutralizeMarkup escapes HTML/tracker payloads and strips control chars", () => {
  const evil = '<img src="https://evil.invalid/x">\n\t<b>host & "quote"</b>'
  const out = M.neutralizeMarkup(evil, 120)
  assert.equal(out.includes("<"), false)
  assert.equal(out.includes(">"), false)
  assert.equal(out.includes("&lt;img"), true)
  assert.equal(out.includes("\n"), false)
})

test("sanitizeHostTarget and buildSshTerminalArgs reject flag injection and bad targets", () => {
  assert.equal(M.sanitizeHostTarget("-oProxyCommand=evil"), "")
  assert.equal(M.sanitizeHostTarget("host;rm -rf /"), "")
  assert.equal(M.sanitizeHostTarget("prod-api.internal"), "prod-api.internal")
  assert.equal(M.sanitizeHostTarget("100.88.14.22"), "100.88.14.22")

  assert.equal(M.buildSshTerminalArgs({ source: "config", alias: "-oProxyCommand=bad" }), null)

  const cfgArgv = [...M.buildSshTerminalArgs({ source: "config", alias: "pve-lab" })]
  assert.deepEqual(cfgArgv, ["xdg-terminal-exec", "ssh", "--", "pve-lab"])

  const bmArgv = [...M.buildSshTerminalArgs({ source: "bookmark", hostname: "10.0.0.5", user: "ops", port: 2222, proxyJump: "bastion" })]
  assert.deepEqual(bmArgv, ["xdg-terminal-exec", "ssh", "-l", "ops", "-p", "2222", "-J", "bastion", "--", "10.0.0.5"])
})

test("buildSftpLaunchArgs prefers GUI file manager when direct and falls back to terminal sftp", () => {
  const gui = [...M.buildSftpLaunchArgs({ source: "config", alias: "lab", hostname: "192.168.1.10", user: "yann", port: 2222, proxyJump: "" }, "nautilus")]
  assert.deepEqual(gui, ["nautilus", "sftp://yann@192.168.1.10:2222/"])

  // ProxyJump hosts must fall back to CLI sftp so jump routing works
  const jumpSftp = [...M.buildSftpLaunchArgs({ source: "config", alias: "db", hostname: "10.0.0.8", proxyJump: "bastion" }, "nautilus")]
  assert.deepEqual(jumpSftp, ["xdg-terminal-exec", "sftp", "--", "db"])

  // No GUI file manager -> terminal sftp
  const cli = [...M.buildSftpLaunchArgs({ source: "config", alias: "lab", hostname: "192.168.1.10" }, "")]
  assert.deepEqual(cli, ["xdg-terminal-exec", "sftp", "--", "lab"])
})

test("bookmarks and tunnels CRUD validate inputs and merge with live active tunnels", () => {
  const badBm = M.addCustomBookmark("[]", { label: "Bad", host: "-oProxyCommand=x" })
  assert.equal(badBm.ok, false)

  const okBm = M.addCustomBookmark("[]", { label: "Homelab", host: "192.168.1.50", user: "yann", port: 22 })
  assert.equal(okBm.ok, true)
  assert.equal(M.parseCustomBookmarks(okBm.raw).length, 1)
  assert.equal(M.parseCustomBookmarks(M.removeCustomBookmark(okBm.raw, okBm.id)).length, 0)

  // Local tunnel must reject privileged port < 1024
  assert.equal(M.addCustomTunnel("[]", { host: "pve", mode: "local", localPort: 80, remoteHost: "127.0.0.1", remotePort: 80 }).ok, false)

  const okTun = M.addCustomTunnel("[]", { label: "Web UI", host: "pve", mode: "local", localPort: 8080, remoteHost: "127.0.0.1", remotePort: 8006 })
  assert.equal(okTun.ok, true)
  const parsedTuns = M.parseCustomTunnels(okTun.raw)
  assert.equal(parsedTuns.length, 1)

  const merged = [...M.mergeTunnelsWithActive([], parsedTuns, [
    { pid: 9999, startTime: 12345, target: "pve", uptimeSec: 90, forwards: [{ mode: "local", localPort: 8080, remoteHost: "127.0.0.1", remotePort: 8006 }] }
  ])]
  assert.equal(merged.length, 1)
  assert.equal(merged[0].running, true)
  assert.equal(merged[0].pid, 9999)
})

test("filterAndSortHosts prioritizes starred, active, then online hosts", () => {
  const demo = M.buildDemoState()
  const favs = M.parseFavorites("cfg:build-box")
  const all = [...M.filterAndSortHosts(demo.hosts, "", "all", favs)]
  assert.equal(all[0].alias, "build-box") // starred comes first even if offline
  assert.equal(all[1].alias, "db-internal") // active online alphabetically next

  const filtered = [...M.filterAndSortHosts(demo.hosts, "100.88", "all", {})]
  assert.equal(filtered.length, 1)
  assert.equal(filtered[0].alias, "prod-api")
})

test("buildNetworkConnectArgs and filterNetworkDevices handle alias matching and flag injection safely", () => {
  const demo = M.buildDemoState()
  const all = [...M.filterNetworkDevices(demo.network.devices, "", "all", false)]
  assert.equal(all.length, 4)
  const ztSsh = [...M.filterNetworkDevices(demo.network.devices, "", "zerotier", true)]
  assert.equal(ztSsh.length, 1)
  const nbSsh = [...M.filterNetworkDevices(demo.network.devices, "", "netbird", true)]
  assert.equal(nbSsh.length, 1)
  assert.equal(nbSsh[0].name, "dev-vm")

  // Adaptive source chips only include active/installed providers
  const chipsAll = [...M.buildNetworkSourceChips(demo.network.devices, demo.network.zerotier, demo.network.tailscale, demo.network.netbird, demo.network.wireguard, "All")]
  assert.deepEqual(chipsAll.map((c) => c.id), ["all", "zerotier", "tailscale", "netbird", "lan"])
  const chipsOnlyTs = [...M.buildNetworkSourceChips([], { hasToken: false, hasInterface: false, hasBinary: false }, { available: true }, { available: false }, { available: false }, "All")]
  assert.deepEqual(chipsOnlyTs.map((c) => c.id), ["all", "tailscale", "lan"])

  // Matched ~/.ssh/config alias takes precedence when user matches
  const matched = [...M.buildNetworkConnectArgs(demo.network.devices[0], "pi")]
  assert.deepEqual(matched, ["xdg-terminal-exec", "ssh", "--", "ha-coap"])

  // Explicit per-session override passes -l even for matched alias
  const matchedOverride = [...M.buildNetworkConnectArgs(demo.network.devices[0], "root")]
  assert.deepEqual(matchedOverride, ["xdg-terminal-exec", "ssh", "-l", "root", "--", "ha-coap"])

  // Hosts tab per-session override passes -l without modifying ~/.ssh/config
  const hostOverride = [...M.buildSshTerminalArgs({ source: "config", alias: "pve-lab" }, "admin")]
  assert.deepEqual(hostOverride, ["xdg-terminal-exec", "ssh", "-l", "admin", "--", "pve-lab"])

  // Per-device remembered user storage & priority resolution
  const saved = M.setDeviceUser("{}", "100.64.0.5", "ubuntu")
  const userMap = M.parseDeviceUsers(saved)
  assert.equal(M.resolveDeviceUser(demo.network.devices[1], userMap, "yann"), "ubuntu")
  assert.equal(M.resolveDeviceUser(demo.network.devices[0], userMap, "yann"), "pi")

  // Suggested user chips deduplicate and include config + remembered + common users
  const chips = [...M.collectSuggestedUsers(demo.hosts, userMap, "yann")]
  assert.ok(chips.includes("yann"))
  assert.ok(chips.includes("root"))
  assert.ok(chips.includes("ubuntu"))

  // Unmatched discovered IP uses chosen user & custom port
  const direct = [...M.buildNetworkConnectArgs(demo.network.devices[1], "yann")]
  assert.deepEqual(direct, ["xdg-terminal-exec", "ssh", "-l", "yann", "--", "100.64.0.5"])
  const customPortArgs = [...M.buildNetworkConnectArgs(demo.network.devices[1], "yann", 2222)]
  assert.deepEqual(customPortArgs, ["xdg-terminal-exec", "ssh", "-l", "yann", "-p", "2222", "--", "100.64.0.5"])

  // Per-device remembered ports: non-22 persisted, 22 clears entry
  const savedPorts = M.setDevicePort("{}", "100.64.0.5", 2222)
  const portMap = M.parseDevicePorts(savedPorts)
  assert.equal(M.resolveDevicePort(demo.network.devices[1], portMap), 2222)
  assert.equal(M.resolveDevicePort(demo.network.devices[0], portMap), 22)
  assert.deepEqual({ ...M.parseDevicePorts(M.setDevicePort(savedPorts, "100.64.0.5", 22)) }, {})

  // Reject malicious IP/flag injection
  assert.equal(M.buildNetworkConnectArgs({ ip: "-oProxyCommand=evil" }, "yann"), null)
})

test("buildCopyIdArgs builds safe ssh-copy-id commands for hosts, bookmarks, and network devices", () => {
  const demo = M.buildDemoState()
  const cfgAlias = [...M.buildHostCopyIdArgs(demo.hosts[0], "")]
  assert.deepEqual(cfgAlias, ["xdg-terminal-exec", "ssh-copy-id", "--", "pve-lab"])

  const cfgOverride = [...M.buildHostCopyIdArgs(demo.hosts[0], "ops")]
  assert.deepEqual(cfgOverride, ["xdg-terminal-exec", "ssh-copy-id", "--", "ops@pve-lab"])

  const bm = [...M.buildHostCopyIdArgs({ source: "bookmark", hostname: "10.0.0.8", user: "pi", port: 2222, proxyJump: "bastion" }, "")]
  assert.deepEqual(bm, ["xdg-terminal-exec", "ssh-copy-id", "-p", "2222", "-o", "ProxyJump=bastion", "--", "pi@10.0.0.8"])

  const netDev = [...M.buildNetworkCopyIdArgs(demo.network.devices[1], "ubuntu", 2200)]
  assert.deepEqual(netDev, ["xdg-terminal-exec", "ssh-copy-id", "-p", "2200", "--", "ubuntu@100.64.0.5"])

  // Reject flag injection
  assert.equal(M.buildCopyIdArgs("-oProxyCommand=evil", "root", 22, "", false), null)
  assert.equal(M.buildCopyIdArgs("10.0.0.5", "-bad", 22, "", false)[2], "--")
})

test("buildHostListItems supports flat, grouped, collapsed, and search auto-expand modes", () => {
  const demo = M.buildDemoState()
  const sorted = M.filterAndSortHosts(demo.hosts, "", "all", {})

  // Flat mode
  const flat = M.buildHostListItems(sorted, false, {}, "")
  assert.equal(flat.rows.length, 4)
  assert.equal(flat.visibleHosts.length, 4)

  // Grouped mode creates Homelab + Production headers
  const grouped = M.buildHostListItems(sorted, true, {}, "")
  const headers = [...grouped.rows].filter((r) => r.kind === "header").map((r) => r.groupKey)
  assert.deepEqual(headers, ["Homelab", "Production"])
  assert.equal(grouped.visibleHosts.length, 4)

  // Collapsing Production hides its 2 hosts when not searching
  const collapsedMap = M.parseCollapsedGroups(M.toggleCollapsedGroup("", "Production"))
  const collapsed = M.buildHostListItems(sorted, true, collapsedMap, "")
  assert.equal(collapsed.visibleHosts.length, 2)

  // Searching auto-expands collapsed groups matching the query (including group name)
  const searched = M.buildHostListItems(M.filterAndSortHosts(demo.hosts, "production", "all", {}), true, collapsedMap, "production")
  assert.equal(searched.visibleHosts.length, 2)
})

test("buildBarTooltip neutralizes dynamic values", () => {
  const tip = M.buildBarTooltip([], [], 3, { title: "<b>SSHLens</b>", hint: "<img src='x'>" })
  assert.equal(tip.includes("<b"), false)
  assert.equal(tip.includes("<img"), false)
  assert.equal(tip.includes("&lt;b&gt;"), true)
})

test("static QML safety audit: PlainText, neutralized tooltips, no Array.isArray on QVariantList, stdin-only wl-copy", () => {
  const qmlFiles = ["BarWidget.qml", "SshPanelContent.qml", "SshLensIcon.qml", "PlainText.qml"]
  for (const file of qmlFiles) {
    const content = fs.readFileSync(path.join(repoRoot, file), "utf8")
    if (file !== "PlainText.qml") {
      assert.equal(/\bText\s*\{/.test(content), false, `${file} must use PlainText instead of raw Text`)
      assert.equal(/Array\.isArray\s*\(/.test(content), false, `${file} must use Model.isList/Model.toArray instead of Array.isArray`)
    } else {
      assert.equal(content.includes("textFormat: Text.PlainText"), true)
    }
    for (const match of content.matchAll(/tooltipText\s*:\s*([^\n]+)/g)) {
      const expr = match[1]
      assert.equal(
        expr.includes("Model.neutralizeMarkup(") || expr.includes("Model.buildBarTooltip("),
        true,
        `${file} tooltipText must neutralize markup: ${expr}`
      )
    }
    assert.equal(/wl-copy["']\s*,\s*["']--["']\s*,/.test(content), false, `${file} must pass wl-copy data via stdin`)
    assert.equal(/["']sh["']\s*,\s*["']-c["']/.test(content), false, `${file} must not invoke sh -c`)
  }
})

test("i18n parity audit across all 7 locales and QML strings.t keys", () => {
  const i18nDir = path.join(repoRoot, "i18n")
  const en = JSON.parse(fs.readFileSync(path.join(i18nDir, "en.json"), "utf8"))
  const enKeys = Object.keys(en).sort()

  for (const file of ["BarWidget.qml", "SshPanelContent.qml"]) {
    const content = fs.readFileSync(path.join(repoRoot, file), "utf8")
    for (const match of content.matchAll(/strings\.t\(\s*"([^"]+)"\s*\)/g)) {
      assert.equal(Object.prototype.hasOwnProperty.call(en, match[1]), true, `Missing key '${match[1]}' in en.json (${file})`)
    }
  }

  const localeFiles = fs.readdirSync(i18nDir).filter((f) => f.endsWith(".json"))
  assert.ok(localeFiles.length >= 7, "should ship at least 7 locale catalogs")
  for (const lf of localeFiles) {
    const cat = JSON.parse(fs.readFileSync(path.join(i18nDir, lf), "utf8"))
    assert.deepEqual(Object.keys(cat).sort(), enKeys, `${lf} keys must match en.json`)
  }
})
