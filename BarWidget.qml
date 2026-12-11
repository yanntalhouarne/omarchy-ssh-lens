import QtQuick
import Quickshell
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "SshModel.js" as Model

// SSHLens: zero-password SSH host picker, live reachability, port-forward tunnel
// manager, ssh-agent inspector, and connection diagnostics for the Omarchy bar.
BarWidget {
  id: root
  moduleName: "io.github.yanntalhouarne.ssh-lens"

  // Public / previewable properties (`omarchy agent look plugin --set ...`)
  property bool popupOpen: false
  property string activeTab: "hosts" // "hosts" | "network" | "tunnels" | "doctor"
  property bool demoMode: false
  property bool demoActive: false

  // Live persisted settings from ~/.config/omarchy/shell.json (no binding loops!)
  readonly property string favoriteHostsRaw: String(setting("favoriteHosts", "") || "")
  readonly property string lastHostId: String(setting("lastHost", "") || "")
  readonly property string customBookmarksRaw: String(setting("customBookmarks", "[]") || "[]")
  readonly property string customTunnelsRaw: String(setting("customTunnels", "[]") || "[]")
  readonly property string configuredNetUser: String(setting("defaultNetUser", "") || "")
  readonly property string deviceUsersRaw: String(setting("deviceUsers", "{}") || "{}")
  readonly property string devicePortsRaw: String(setting("devicePorts", "{}") || "{}")
  readonly property bool groupHosts: setting("groupHosts", false) === true
  readonly property string collapsedGroupsRaw: String(setting("collapsedGroups", "") || "")
  readonly property int probeTimeoutMs: Math.max(400, Math.min(4000, Math.round(Number(setting("probeTimeoutMs", 1200)) || 1200)))
  readonly property bool showSessionPill: setting("showSessionPill", true) !== false

  readonly property var favoritesMap: Model.parseFavorites(favoriteHostsRaw)
  readonly property var customBookmarks: Model.parseCustomBookmarks(customBookmarksRaw)
  readonly property var customTunnels: Model.parseCustomTunnels(customTunnelsRaw)
  readonly property var deviceUsersMap: Model.parseDeviceUsers(deviceUsersRaw)
  readonly property var devicePortsMap: Model.parseDevicePorts(devicePortsRaw)
  readonly property var collapsedGroupsMap: Model.parseCollapsedGroups(collapsedGroupsRaw)

  // Live helper state
  property bool sshInstalled: true
  property string configPath: "~/.ssh/config"
  property bool configExists: true
  property var toolsInfo: ({ ssh: true, sftp: true, sftpGui: "", sshCopyId: true, terminal: true, editor: true })
  property var agentInfo: ({ available: false, status: "unknown", keys: [] })
  property var hosts: []
  property var configTunnels: []
  property var activeSessions: []
  property var activeTunnels: []
  property var lintItems: []

  property bool loadingHosts: false
  property bool scanningNetwork: false
  property bool savingZtToken: false
  property bool runningDoctor: false
  property string doctorTarget: ""
  property var doctorResult: null
  property var networkDevices: []
  property var ztInfo: ({ hasToken: false, hasInterface: false, hasBinary: false, networkCount: 0, error: "" })
  property var tsInfo: ({ available: false, peerCount: 0 })
  property var nbInfo: ({ available: false, peerCount: 0 })
  property var wgInfo: ({ available: false, interfaces: [], peerCount: 0 })
  property string detectedDefaultUser: ""
  property string startingTunnelId: ""
  property string pastedZtToken: ""
  property string toastText: ""
  property bool toastIsError: false

  readonly property var _demoBundle: demoMode ? Model.buildDemoState() : null
  readonly property bool effectiveSshInstalled: demoMode ? true : sshInstalled
  readonly property string effectiveConfigPath: (demoMode && _demoBundle) ? _demoBundle.configPath : configPath
  readonly property bool effectiveConfigExists: (demoMode && _demoBundle) ? _demoBundle.configExists : configExists
  readonly property var effectiveTools: (demoMode && _demoBundle) ? _demoBundle.tools : toolsInfo
  readonly property var effectiveAgent: (demoMode && _demoBundle) ? _demoBundle.agent : agentInfo
  readonly property var effectiveHosts: (demoMode && _demoBundle) ? _demoBundle.hosts : hosts
  readonly property var effectiveConfigTunnels: (demoMode && _demoBundle) ? _demoBundle.configTunnels : configTunnels
  readonly property var effectiveSessions: {
    if (demoMode && _demoBundle) return demoActive ? _demoBundle.sessions : []
    return activeSessions
  }
  readonly property var effectiveTunnels: {
    if (demoMode && _demoBundle) return demoActive ? _demoBundle.tunnels : []
    return activeTunnels
  }
  readonly property var effectiveLint: (demoMode && _demoBundle) ? _demoBundle.lint : lintItems
  readonly property var effectiveDoctor: (demoMode && _demoBundle) ? _demoBundle.doctor : doctorResult
  readonly property var effectiveNetworkDevices: (demoMode && _demoBundle && _demoBundle.network) ? _demoBundle.network.devices : networkDevices
  readonly property var effectiveZtInfo: (demoMode && _demoBundle && _demoBundle.network) ? _demoBundle.network.zerotier : ztInfo
  readonly property var effectiveTsInfo: (demoMode && _demoBundle && _demoBundle.network) ? _demoBundle.network.tailscale : tsInfo
  readonly property var effectiveNbInfo: (demoMode && _demoBundle && _demoBundle.network) ? _demoBundle.network.netbird : nbInfo
  readonly property var effectiveWgInfo: (demoMode && _demoBundle && _demoBundle.network) ? _demoBundle.network.wireguard : wgInfo
  readonly property string effectiveDefaultUser: configuredNetUser || ((demoMode && _demoBundle && _demoBundle.network) ? _demoBundle.network.defaultUser : detectedDefaultUser)

  readonly property int sessionCount: Model.toArray(effectiveSessions).length
  readonly property int tunnelCount: Model.toArray(effectiveTunnels).length
  readonly property bool hasActiveActivity: (sessionCount > 0 || tunnelCount > 0) && showSessionPill

  readonly property var lastHostObj: {
    if (!lastHostId) return null
    var list = Model.toArray(effectiveHosts)
    for (var i = 0; i < list.length; i++) {
      if (list[i] && (list[i].id === lastHostId || list[i].alias === lastHostId)) return list[i]
    }
    return null
  }

  readonly property string pluginDir: {
    var u = String(Qt.resolvedUrl("."))
    if (u.indexOf("file://") === 0) u = u.slice(7)
    return u.replace(/\/+$/, "")
  }
  readonly property string helperPath: pluginDir + "/helpers/ssh_helper.py"

  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  Commons.Translations {
    id: strings
    directory: Qt.resolvedUrl("i18n")
  }

  function close() {
    popupOpen = false
  }

  function _showToast(msg, isErr) {
    toastText = Model.truncateText(msg, 150)
    toastIsError = Boolean(isErr)
    toastTimer.restart()
  }

  function _persistPatch(patch) {
    var next = Model.mergeInlineSettings(root.settings, patch)
    next.id = root.moduleName
    root.settings = next
    if (root.bar && root.bar.shell && typeof root.bar.shell.updateEntryInline === "function") {
      root.bar.shell.updateEntryInline(root.moduleName, next)
    }
  }

  function refreshStatus() {
    if (demoMode || statusProc.running) return
    statusProc.buf = ""
    statusProc.command = ["python3", "-B", helperPath, "status"]
    statusProc.running = true
  }

  function refreshDiscover(doProbe) {
    if (demoMode) return
    if (discoverProc.running) return
    loadingHosts = true
    discoverProc.buf = ""
    var cmd = ["python3", "-B", helperPath, "discover", "--timeout-ms", String(probeTimeoutMs)]
    if (doProbe) cmd.push("--probe")
    if (customBookmarksRaw && customBookmarksRaw !== "[]") {
      cmd.push("--bookmarks-json", customBookmarksRaw)
    }
    discoverProc.command = cmd
    discoverProc.running = true
  }

  function scanNetwork() {
    if (demoMode || networkProc.running) return
    scanningNetwork = true
    networkProc.buf = ""
    var cmd = ["python3", "-B", helperPath, "network-scan", "--timeout-ms", String(Math.min(probeTimeoutMs, 1200))]
    if (customBookmarksRaw && customBookmarksRaw !== "[]") {
      cmd.push("--bookmarks-json", customBookmarksRaw)
    }
    if (devicePortsRaw && devicePortsRaw !== "{}") {
      cmd.push("--device-ports-json", devicePortsRaw)
    }
    networkProc.command = cmd
    networkProc.running = true
  }

  function saveZeroTierToken(token) {
    var clean = String(token || "").trim()
    if (!clean) {
      _showToast(strings.t("error.ztTokenEmpty"), true)
      return
    }
    if (demoMode) {
      _showToast(strings.t("toast.ztTokenSaved").arg(1), false)
      return
    }
    if (ztTokenProc.running) ztTokenProc.running = false
    savingZtToken = true
    ztTokenProc.buf = ""
    ztTokenProc.action = "save"
    ztTokenProc.payload = clean + "\n"
    ztTokenProc.stdinEnabled = true
    ztTokenProc.command = ["python3", "-B", helperPath, "zt-token", "--save"]
    ztTokenProc.running = true
  }

  function clearZeroTierToken() {
    if (demoMode) {
      _showToast(strings.t("toast.ztTokenCleared"), false)
      return
    }
    if (ztTokenProc.running) ztTokenProc.running = false
    savingZtToken = true
    ztTokenProc.buf = ""
    ztTokenProc.action = "clear"
    ztTokenProc.payload = ""
    ztTokenProc.stdinEnabled = false
    ztTokenProc.command = ["python3", "-B", helperPath, "zt-token", "--clear"]
    ztTokenProc.running = true
  }

  function openZeroTierAccountPage() {
    if (demoMode) return
    Quickshell.execDetached(["xdg-open", "https://my.zerotier.com/account"])
  }

  function pasteZeroTierTokenFromClipboard() {
    if (demoMode || pasteProc.running) return
    pasteProc.buf = ""
    pasteProc.command = ["wl-paste", "--no-newline"]
    pasteProc.running = true
  }

  function setDefaultNetUser(user) {
    var clean = Model.sanitizeUser(user)
    _persistPatch({ defaultNetUser: clean })
  }

  function connectNetworkDevice(dev, chosenUser, chosenPort, remember) {
    if (!dev) return
    var effectiveU = Model.sanitizeUser(chosenUser) || Model.resolveDeviceUser(dev, deviceUsersMap, effectiveDefaultUser)
    var effectiveP = Model.sanitizePort(chosenPort, 1, 65535) || Model.resolveDevicePort(dev, devicePortsMap)
    var argv = Model.buildNetworkConnectArgs(dev, effectiveU, effectiveP)
    if (!argv) {
      _showToast(strings.t("error.invalidHost"), true)
      return
    }
    if (remember && dev.ip) {
      var patch = {}
      if (effectiveU) patch.deviceUsers = Model.setDeviceUser(deviceUsersRaw, dev.ip, effectiveU)
      patch.devicePorts = Model.setDevicePort(devicePortsRaw, dev.ip, effectiveP)
      _persistPatch(patch)
    }
    var targetName = dev.matchedAlias || dev.name || dev.ip
    var label = (effectiveU ? (effectiveU + "@") : "") + targetName + (effectiveP !== 22 ? (":" + effectiveP) : "")
    if (demoMode) {
      _showToast(strings.t("toast.launched").arg(label), false)
      return
    }
    Quickshell.execDetached(argv)
    _showToast(strings.t("toast.launched").arg(label), false)
    close()
    postActionTimer.restart()
  }

  function saveNetworkDeviceBookmark(dev, fallbackUser, chosenPort) {
    if (!dev) return
    var u = Model.resolveDeviceUser(dev, deviceUsersMap, fallbackUser || effectiveDefaultUser)
    var p = Model.sanitizePort(chosenPort, 1, 65535) || Model.resolveDevicePort(dev, devicePortsMap)
    addBookmark({
      label: dev.name || dev.ip,
      host: dev.ip,
      user: u,
      port: p || 22,
      proxyJump: ""
    })
  }

  function installSshKey(kind, item, overrideUser, overridePort) {
    if (!item) return
    var argv = null
    var label = ""
    if (kind === "network") {
      var u = Model.sanitizeUser(overrideUser) || Model.resolveDeviceUser(item, deviceUsersMap, effectiveDefaultUser)
      var p = Model.sanitizePort(overridePort, 1, 65535) || Model.resolveDevicePort(item, devicePortsMap)
      argv = Model.buildNetworkCopyIdArgs(item, u, p)
      if (item.ip) {
        var patch = {}
        if (u) patch.deviceUsers = Model.setDeviceUser(deviceUsersRaw, item.ip, u)
        patch.devicePorts = Model.setDevicePort(devicePortsRaw, item.ip, p)
        _persistPatch(patch)
      }
      label = (u ? (u + "@") : "") + (item.matchedAlias || item.name || item.ip)
    } else if (kind === "doctor") {
      var eff = item.effective || {}
      var tgt = item.target || eff.hostname || ""
      var isAlias = Boolean(item.target && eff.hostname && item.target !== eff.hostname)
      argv = Model.buildCopyIdArgs(tgt, eff.user || "", isAlias ? 0 : (eff.port || 22), isAlias ? "" : (eff.proxyJump || ""), isAlias)
      label = tgt
    } else {
      var ov = Model.sanitizeUser(overrideUser)
      argv = Model.buildHostCopyIdArgs(item, ov)
      label = ov ? (ov + "@" + item.alias) : (item.alias || item.hostname || "")
    }
    if (!argv) {
      _showToast(strings.t("error.invalidHost"), true)
      return
    }
    if (demoMode) {
      _showToast(strings.t("toast.installKeyLaunched").arg(label), false)
      return
    }
    Quickshell.execDetached(argv)
    _showToast(strings.t("toast.installKeyLaunched").arg(label), false)
    close()
  }

  function toggleGroupHosts() {
    _persistPatch({ groupHosts: !groupHosts })
  }

  function toggleCollapsedGroup(groupKey) {
    var next = Model.toggleCollapsedGroup(collapsedGroupsRaw, groupKey)
    _persistPatch({ collapsedGroups: next })
  }

  function connectHost(host, overrideUser) {
    if (!host) return
    var cleanOv = Model.sanitizeUser(overrideUser)
    var argv = Model.buildSshTerminalArgs(host, cleanOv)
    if (!argv) {
      _showToast(strings.t("error.invalidHost"), true)
      return
    }
    _persistPatch({ lastHost: host.id || host.alias })
    var label = cleanOv ? (cleanOv + "@" + host.alias) : host.alias
    if (demoMode) {
      _showToast(strings.t("toast.launched").arg(label), false)
      return
    }
    Quickshell.execDetached(argv)
    _showToast(strings.t("toast.launched").arg(label), false)
    close()
    postActionTimer.restart()
  }

  function openSftp(host) {
    if (!host) return
    var gui = (effectiveTools && effectiveTools.sftpGui) ? String(effectiveTools.sftpGui) : ""
    var argv = Model.buildSftpLaunchArgs(host, gui)
    if (!argv) {
      _showToast(strings.t("error.invalidHost"), true)
      return
    }
    if (demoMode) {
      _showToast(strings.t("toast.sftpOpened").arg(host.alias), false)
      return
    }
    Quickshell.execDetached(argv)
    _showToast(strings.t("toast.sftpOpened").arg(host.alias), false)
    close()
  }

  function copyText(text, toastMsg) {
    var payload = String(text || "")
    if (!payload) return
    if (demoMode) {
      _showToast(toastMsg || strings.t("toast.copied"), false)
      return
    }
    if (copyProc.running) copyProc.running = false
    copyProc.payload = payload
    copyProc.successMsg = toastMsg || strings.t("toast.copied")
    copyProc.stdinEnabled = true
    copyProc.command = ["wl-copy", "--type", "text/plain;charset=utf-8"]
    copyProc.running = true
  }

  function openConfigInEditor() {
    if (demoMode) {
      _showToast(strings.t("toast.editorOpened"), false)
      return
    }
    var cfg = effectiveConfigPath
    if (effectiveTools && effectiveTools.editor) {
      Quickshell.execDetached(["omarchy-launch-editor", cfg])
    } else {
      Quickshell.execDetached(["xdg-open", cfg])
    }
    close()
  }

  function toggleFavoriteHost(hostId) {
    var next = Model.toggleFavorite(favoriteHostsRaw, hostId)
    _persistPatch({ favoriteHosts: next })
  }

  function addBookmark(entry) {
    var res = Model.addCustomBookmark(customBookmarksRaw, entry)
    if (!res.ok) {
      _showToast(strings.t("error.invalidHost"), true)
      return false
    }
    _persistPatch({ customBookmarks: res.raw })
    _showToast(strings.t("toast.bookmarkSaved").arg(entry.label || entry.host), false)
    refreshDiscover(true)
    return true
  }

  function removeBookmark(id) {
    var next = Model.removeCustomBookmark(customBookmarksRaw, id)
    _persistPatch({ customBookmarks: next })
    _showToast(strings.t("toast.bookmarkRemoved"), false)
    refreshDiscover(false)
  }

  function addTunnel(entry) {
    var res = Model.addCustomTunnel(customTunnelsRaw, entry)
    if (!res.ok) {
      _showToast(strings.t("error.invalidTunnel"), true)
      return false
    }
    _persistPatch({ customTunnels: res.raw })
    _showToast(strings.t("toast.tunnelSaved").arg(entry.label || entry.host), false)
    return true
  }

  function removeTunnel(id) {
    var next = Model.removeCustomTunnel(customTunnelsRaw, id)
    _persistPatch({ customTunnels: next })
    _showToast(strings.t("toast.tunnelRemoved"), false)
  }

  function startTunnel(tun) {
    if (!tun) return
    if (demoMode) {
      _showToast(strings.t("toast.tunnelStarted").arg(tun.label || tun.host), false)
      return
    }
    if (tunnelProc.running) return
    startingTunnelId = tun.id
    tunnelProc.buf = ""
    tunnelProc.targetLabel = tun.label || tun.host
    var cmd = [
      "python3", "-B", helperPath, "tunnel-start",
      "--host", String(tun.host),
      "--mode", String(tun.mode || "local"),
      "--local-port", String(tun.localPort)
    ]
    if (tun.mode !== "dynamic") {
      cmd.push("--remote-host", String(tun.remoteHost || "127.0.0.1"))
      cmd.push("--remote-port", String(tun.remotePort))
    }
    if (tun.user) cmd.push("--user", String(tun.user))
    if (tun.port > 0) cmd.push("--port", String(tun.port))
    tunnelProc.command = cmd
    tunnelProc.running = true
  }

  function disconnectPid(pid, startTime, label) {
    var p = Math.floor(Number(pid) || 0)
    var st = Math.floor(Number(startTime) || 0)
    if (p <= 1) return
    if (demoMode) {
      _showToast(strings.t("toast.disconnected").arg(label || "SSH"), false)
      return
    }
    if (disconnectProc.running) return
    disconnectProc.buf = ""
    disconnectProc.targetLabel = label || "SSH"
    disconnectProc.command = ["python3", "-B", helperPath, "disconnect", "--pid", String(p), "--start-time", String(st)]
    disconnectProc.running = true
  }

  function openTunnelUrl(localPort) {
    var p = Model.sanitizePort(localPort, 1024, 65535)
    if (!p) return
    var url = "http://127.0.0.1:" + p
    if (demoMode) {
      _showToast(url, false)
      return
    }
    Quickshell.execDetached(["xdg-open", url])
  }

  function runDoctor(host) {
    if (!host) return
    var target = Model.sanitizeHostTarget(host.source === "bookmark" ? host.hostname : (host.alias || host.target))
    if (!target) return
    activeTab = "doctor"
    doctorTarget = host.alias || target
    if (demoMode) return
    if (doctorProc.running) doctorProc.running = false
    runningDoctor = true
    doctorResult = null
    doctorProc.buf = ""
    var cmd = ["python3", "-B", helperPath, "doctor", target]
    if (host.source === "bookmark") {
      if (host.user) cmd.push("--user", String(host.user))
      if (host.port > 0 && host.port !== 22) cmd.push("--port", String(host.port))
    }
    doctorProc.command = cmd
    doctorProc.running = true
  }

  onUnderFullscreenChanged: {
    if (underFullscreen && popupOpen) close()
  }

  onPopupOpenChanged: {
    if (popupOpen) {
      refreshDiscover(true)
      if (activeTab === "network") scanNetwork()
    }
  }

  onActiveTabChanged: {
    if (popupOpen && activeTab === "network") {
      scanNetwork()
    }
  }

  Component.onCompleted: {
    if (!demoMode) {
      refreshStatus()
      // Initial fast config load without network probing
      refreshDiscover(false)
    }
  }

  Component.onDestruction: {
    if (copyProc.running) {
      copyProc.payload = ""
      copyProc.stdinEnabled = false
      copyProc.running = false
    }
    if (ztTokenProc.running) {
      ztTokenProc.payload = ""
      ztTokenProc.stdinEnabled = false
      ztTokenProc.running = false
    }
  }

  // Local-only /proc check every 4s (ZERO network traffic while closed!)
  Timer {
    id: statusTimer
    interval: 4000
    repeat: true
    running: !root.demoMode
    onTriggered: root.refreshStatus()
  }

  Timer {
    id: postActionTimer
    interval: 1200
    onTriggered: root.refreshStatus()
  }

  Timer {
    id: toastTimer
    interval: 3400
    onTriggered: {
      root.toastText = ""
      root.toastIsError = false
    }
  }

  // ==================== HELPER PROCESSES ====================
  Process {
    id: statusProc
    property string buf: ""
    stdout: SplitParser { onRead: function(line) { statusProc.buf += line } }
    onExited: function(code) {
      if (code !== 0 || !statusProc.buf) return
      try {
        var d = JSON.parse(statusProc.buf)
        if (d && d.ok) {
          root.activeSessions = d.sessions || []
          root.activeTunnels = d.tunnels || []
          if (d.tools) {
            root.toolsInfo = d.tools
            root.sshInstalled = Boolean(d.tools.ssh)
          }
        }
      } catch (e) {}
    }
  }

  Process {
    id: discoverProc
    property string buf: ""
    stdout: SplitParser { onRead: function(line) { discoverProc.buf += line } }
    onExited: function(code) {
      root.loadingHosts = false
      if (code !== 0 || !discoverProc.buf) return
      try {
        var d = JSON.parse(discoverProc.buf)
        if (d && d.ok) {
          root.configPath = d.configPath || "~/.ssh/config"
          root.configExists = Boolean(d.configExists)
          if (d.tools) {
            root.toolsInfo = d.tools
            root.sshInstalled = Boolean(d.tools.ssh)
          }
          if (d.agent) root.agentInfo = d.agent
          root.hosts = d.hosts || []
          root.configTunnels = d.configTunnels || []
          root.activeSessions = d.sessions || []
          root.activeTunnels = d.tunnels || []
          root.lintItems = d.lint || []
        }
      } catch (e) {}
    }
  }

  Process {
    id: networkProc
    property string buf: ""
    stdout: SplitParser { onRead: function(line) { networkProc.buf += line } }
    onExited: function() {
      root.scanningNetwork = false
      if (!networkProc.buf) return
      try {
        var d = JSON.parse(networkProc.buf)
        if (d && d.ok) {
          root.networkDevices = d.devices || []
          if (d.zerotier) root.ztInfo = d.zerotier
          if (d.tailscale) root.tsInfo = d.tailscale
          if (d.netbird) root.nbInfo = d.netbird
          if (d.wireguard) root.wgInfo = d.wireguard
          if (d.defaultUser) root.detectedDefaultUser = String(d.defaultUser)
        }
      } catch (e) {}
    }
  }

  // Safe stdin-only ZeroTier Central API token save/clear (never puts token in argv)
  Process {
    id: ztTokenProc
    property string buf: ""
    property string payload: ""
    property string action: ""
    onStarted: {
      if (stdinEnabled && payload) {
        write(payload)
        payload = ""
        stdinEnabled = false
      }
    }
    stdout: SplitParser { onRead: function(line) { ztTokenProc.buf += line } }
    onExited: function() {
      root.savingZtToken = false
      payload = ""
      stdinEnabled = false
      try {
        var d = JSON.parse(ztTokenProc.buf || "{}")
        if (d && d.ok) {
          if (ztTokenProc.action === "save") {
            root._showToast(strings.t("toast.ztTokenSaved").arg(d.networkCount || 0), false)
          } else if (ztTokenProc.action === "clear") {
            root._showToast(strings.t("toast.ztTokenCleared"), false)
          }
          root.scanNetwork()
        } else {
          root._showToast((d && d.error) || strings.t("error.ztTokenFailed"), true)
        }
      } catch (e) {
        root._showToast(strings.t("error.ztTokenFailed"), true)
      }
    }
  }

  Process {
    id: doctorProc
    property string buf: ""
    stdout: SplitParser { onRead: function(line) { doctorProc.buf += line } }
    onExited: function() {
      root.runningDoctor = false
      if (!doctorProc.buf) return
      try {
        var d = JSON.parse(doctorProc.buf)
        if (d) root.doctorResult = d
      } catch (e) {}
    }
  }

  Process {
    id: tunnelProc
    property string buf: ""
    property string targetLabel: ""
    stdout: SplitParser { onRead: function(line) { tunnelProc.buf += line } }
    onExited: function() {
      root.startingTunnelId = ""
      try {
        var d = JSON.parse(tunnelProc.buf || "{}")
        if (d && d.ok) {
          root._showToast(strings.t("toast.tunnelStarted").arg(tunnelProc.targetLabel), false)
          root.refreshStatus()
        } else {
          root._showToast((d && d.error) || strings.t("error.tunnelFailed"), true)
        }
      } catch (e) {
        root._showToast(strings.t("error.tunnelFailed"), true)
      }
    }
  }

  Process {
    id: disconnectProc
    property string buf: ""
    property string targetLabel: ""
    stdout: SplitParser { onRead: function(line) { disconnectProc.buf += line } }
    onExited: function() {
      try {
        var d = JSON.parse(disconnectProc.buf || "{}")
        if (d && d.ok) {
          root._showToast(strings.t("toast.disconnected").arg(disconnectProc.targetLabel), false)
          root.refreshStatus()
          if (root.popupOpen) root.refreshDiscover(false)
        } else {
          root._showToast((d && d.error) || strings.t("error.disconnectFailed"), true)
        }
      } catch (e) {
        root._showToast(strings.t("error.disconnectFailed"), true)
      }
    }
  }

  // Safe local clipboard read for 1-click ZeroTier token paste on Wayland PopupCard
  Process {
    id: pasteProc
    property string buf: ""
    stdout: SplitParser { onRead: function(line) { pasteProc.buf += line } }
    onExited: function(code) {
      var val = String(pasteProc.buf || "").trim()
      pasteProc.buf = ""
      if (code === 0 && val) {
        root.pastedZtToken = ""
        root.pastedZtToken = val
      } else {
        root._showToast(strings.t("error.clipboardEmpty"), true)
      }
    }
  }

  // Safe stdin-only wl-copy (never places values in argv)
  Process {
    id: copyProc
    property string payload: ""
    property string successMsg: ""
    onStarted: {
      if (stdinEnabled) {
        write(payload)
        payload = ""
        stdinEnabled = false
      }
    }
    onExited: function(code) {
      payload = ""
      stdinEnabled = false
      if (code === 0) root._showToast(successMsg || strings.t("toast.copied"), false)
    }
  }

  // ==================== ADAPTIVE BAR INDICATOR ====================
  WidgetButton {
    id: button
    bar: root.bar
    text: ""
    labelVisible: false
    hasVisualContent: true
    fixedWidth: root.vertical ? -1 : Math.ceil(barContent.implicitWidth + Style.spaceReal(12))
    fixedHeight: root.vertical ? Math.ceil(barContent.implicitHeight + Style.spaceReal(8)) : -1
    tooltipText: Model.buildBarTooltip(root.effectiveSessions, root.effectiveTunnels, Model.toArray(root.effectiveHosts).length, {
      title: strings.t("plugin.name"),
      activePrefix: strings.t("tooltip.activePrefix"),
      hostsReady: strings.t("tooltip.hostsReady"),
      idle: strings.t("tooltip.idle"),
      hint: strings.t("tooltip.hint")
    })

    onPressed: function(mouseButton) {
      if (mouseButton === Qt.MiddleButton) {
        if (root.lastHostObj) {
          root.connectHost(root.lastHostObj)
        } else {
          root.popupOpen = true
        }
      } else if (mouseButton === Qt.RightButton) {
        if (root.popupOpen && root.activeTab === "tunnels") {
          root.close()
        } else {
          root.activeTab = "tunnels"
          root.popupOpen = true
        }
      } else {
        if (root.popupOpen) root.close()
        else root.popupOpen = true
      }
    }

    Item {
      id: barContent
      anchors.centerIn: parent
      implicitWidth: root.hasActiveActivity && !root.vertical ? activePill.implicitWidth : idleIcon.width
      implicitHeight: root.hasActiveActivity && !root.vertical ? activePill.implicitHeight : idleIcon.height

      SshLensIcon {
        id: idleIcon
        visible: !root.hasActiveActivity || root.vertical
        anchors.centerIn: parent
        width: Math.max(15, Math.round(Style.font.body + 4))
        height: width
        iconColor: root.hasActiveActivity
          ? Commons.Color.accent
          : (root.bar ? root.bar.barForeground : Commons.Color.foreground)
      }

      Rectangle {
        id: activePill
        visible: root.hasActiveActivity && !root.vertical
        anchors.centerIn: parent
        radius: Math.min(Style.cornerRadius > 0 ? Style.cornerRadius : Style.space(4), Style.space(6))
        color: Qt.rgba(Commons.Color.accent.r, Commons.Color.accent.g, Commons.Color.accent.b, 0.20)
        border.width: Style.spacing.hairline
        border.color: Qt.rgba(Commons.Color.accent.r, Commons.Color.accent.g, Commons.Color.accent.b, 0.65)
        implicitWidth: pillRow.implicitWidth + Style.space(10)
        implicitHeight: Style.space(20)

        Row {
          id: pillRow
          anchors.centerIn: parent
          spacing: Style.space(4)

          Rectangle {
            width: Style.space(6)
            height: Style.space(6)
            radius: width / 2
            color: Commons.Color.accent
            anchors.verticalCenter: parent.verticalCenter
          }

          SshLensIcon {
            width: Math.max(13, Math.round(Style.font.bodySmall + 2))
            height: width
            iconColor: Commons.Color.accent
            anchors.verticalCenter: parent.verticalCenter
          }

          PlainText {
            text: {
              var parts = []
              if (root.sessionCount > 0) parts.push(root.sessionCount + " ssh")
              if (root.tunnelCount > 0) parts.push(root.tunnelCount + " tun")
              return parts.join(" · ")
            }
            color: root.bar ? root.bar.barForeground : Commons.Color.foreground
            font.family: root.bar ? root.bar.fontFamily : Style.font.family
            font.pixelSize: Math.max(10, Math.round(Style.font.bodySmall))
            font.bold: true
            anchors.verticalCenter: parent.verticalCenter
          }
        }
      }
    }
  }

  // ==================== 4-TAB KEYBOARD DASHBOARD PANEL ====================
  KeyboardPanel {
    id: popup
    anchorItem: root
    bar: root.bar
    owner: root
    open: root.popupOpen
    focusTarget: panel.defaultFocusTarget
    contentWidth: popup.fittedContentWidth(Style.space(544))
    contentHeight: popup.fittedContentHeight(panel.implicitHeight)

    SshPanelContent {
      id: panel
      width: parent.width
      open: root.popupOpen
      strings: strings
      activeTab: root.activeTab
      sshInstalled: root.effectiveSshInstalled
      configPath: root.effectiveConfigPath
      configExists: root.effectiveConfigExists
      toolsInfo: root.effectiveTools
      agentInfo: root.effectiveAgent
      hosts: root.effectiveHosts
      configTunnels: root.effectiveConfigTunnels
      customTunnels: root.customTunnels
      activeSessions: root.effectiveSessions
      activeTunnels: root.effectiveTunnels
      lintItems: root.effectiveLint
      favoritesMap: root.favoritesMap
      lastHostObj: root.lastHostObj
      loadingHosts: root.loadingHosts
      scanningNetwork: root.scanningNetwork
      savingZtToken: root.savingZtToken
      runningDoctor: root.runningDoctor
      doctorTarget: root.doctorTarget
      doctorResult: root.effectiveDoctor
      networkDevices: root.effectiveNetworkDevices
      ztInfo: root.effectiveZtInfo
      tsInfo: root.effectiveTsInfo
      nbInfo: root.effectiveNbInfo
      wgInfo: root.effectiveWgInfo
      defaultNetUser: root.effectiveDefaultUser
      deviceUsersMap: root.deviceUsersMap
      devicePortsMap: root.devicePortsMap
      groupHosts: root.groupHosts
      collapsedGroupsMap: root.collapsedGroupsMap
      pastedZtToken: root.pastedZtToken
      startingTunnelId: root.startingTunnelId
      toastText: root.toastText
      toastIsError: root.toastIsError

      onTabSelected: function(tab) { root.activeTab = tab }
      onCloseRequested: root.close()
      onRefreshRequested: {
        if (root.activeTab === "network") root.scanNetwork()
        else root.refreshDiscover(true)
      }
      onScanNetworkRequested: root.scanNetwork()
      onSaveZtTokenRequested: function(tok) { root.saveZeroTierToken(tok) }
      onClearZtTokenRequested: root.clearZeroTierToken()
      onPasteZtTokenRequested: root.pasteZeroTierTokenFromClipboard()
      onOpenZtAccountRequested: root.openZeroTierAccountPage()
      onDefaultNetUserChangedReq: function(u) { root.setDefaultNetUser(u) }
      onConnectNetworkDeviceRequested: function(dev, u, p, remember) { root.connectNetworkDevice(dev, u, p, remember) }
      onSaveNetworkBookmarkRequested: function(dev, u, p) { root.saveNetworkDeviceBookmark(dev, u, p) }
      onInstallKeyRequested: function(kind, item, u, p) { root.installSshKey(kind, item, u, p) }
      onToggleGroupHostsRequested: root.toggleGroupHosts()
      onToggleCollapsedGroupRequested: function(gk) { root.toggleCollapsedGroup(gk) }
      onEditConfigRequested: root.openConfigInEditor()
      onConnectRequested: function(host, overrideUser) { root.connectHost(host, overrideUser) }
      onSftpRequested: function(host) { root.openSftp(host) }
      onCopyCommandRequested: function(host) {
        var cmd = Model.buildSshCommandDisplay(host)
        if (cmd) root.copyText(cmd, strings.t("toast.copiedCmd").arg(cmd))
      }
      onToggleFavoriteRequested: function(hostId) { root.toggleFavoriteHost(hostId) }
      onDiagnoseRequested: function(host) { root.runDoctor(host) }
      onAddBookmarkRequested: function(entry) { root.addBookmark(entry) }
      onRemoveBookmarkRequested: function(id) { root.removeBookmark(id) }
      onStartTunnelRequested: function(tun) { root.startTunnel(tun) }
      onStopTunnelRequested: function(pid, st, label) { root.disconnectPid(pid, st, label) }
      onAddTunnelRequested: function(entry) { root.addTunnel(entry) }
      onRemoveTunnelRequested: function(id) { root.removeTunnel(id) }
      onOpenTunnelUrlRequested: function(port) { root.openTunnelUrl(port) }
      onCopyTextRequested: function(txt, msg) { root.copyText(txt, msg) }
      onDisconnectSessionRequested: function(pid, st, label) { root.disconnectPid(pid, st, label) }
    }
  }
}
