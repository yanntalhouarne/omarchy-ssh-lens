import QtQuick
import QtQuick.Layouts
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "SshModel.js" as Model

// 4-tab SSHLens dashboard hosted inside PopupCard:
//   1. Hosts   — keyboard-first search, live SSH-2.0 reachability & latency, 1-click connect/SFTP/copy/star
//   2. Network — live online ZeroTier, Tailscale, and LAN devices with SSH port probe & 1-click connect
//   3. Tunnels — Local (-L), Remote (-R), and SOCKS5 (-D) port-forward manager
//   4. Doctor  — ssh-agent keys, ~/.ssh/config lint, zero-password connection doctor, and live sessions
Item {
  id: popup

  required property var strings
  property bool open: false
  property string activeTab: "hosts"
  property bool sshInstalled: true
  property string configPath: "~/.ssh/config"
  property bool configExists: true
  property var toolsInfo: ({})
  property var agentInfo: ({ available: false, status: "unknown", keys: [] })
  property var hosts: []
  property var configTunnels: []
  property var customTunnels: []
  property var activeSessions: []
  property var activeTunnels: []
  property var lintItems: []
  property var favoritesMap: ({})
  property var lastHostObj: null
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
  property string defaultNetUser: ""
  property var deviceUsersMap: ({})
  property var devicePortsMap: ({})
  property bool groupHosts: false
  property var collapsedGroupsMap: ({})
  property string pastedZtToken: ""
  property string startingTunnelId: ""
  property string toastText: ""
  property bool toastIsError: false

  // Local view state
  property string searchQuery: ""
  property string hostFilter: "all" // "all" | "starred" | "online" | "active"
  property string netSourceFilter: "all" // "all" | "zerotier" | "tailscale" | "lan"
  property bool netSshOnly: false
  property bool showZtSetup: false
  property bool ztBannerDismissed: false
  property int selectedIndex: 0
  property bool showAddBookmark: false
  property bool showAddTunnel: false
  property string newTunMode: "local" // "local" | "remote" | "dynamic"
  property int armedDisconnectPid: 0
  property var connectAsTarget: null

  signal tabSelected(string tab)
  signal closeRequested()
  signal refreshRequested()
  signal editConfigRequested()
  signal connectRequested(var host, string overrideUser)
  signal sftpRequested(var host)
  signal copyCommandRequested(var host)
  signal toggleFavoriteRequested(string hostId)
  signal diagnoseRequested(var host)
  signal addBookmarkRequested(var entry)
  signal removeBookmarkRequested(string id)
  signal scanNetworkRequested()
  signal saveZtTokenRequested(string token)
  signal clearZtTokenRequested()
  signal pasteZtTokenRequested()
  signal openZtAccountRequested()
  signal defaultNetUserChangedReq(string user)
  signal connectNetworkDeviceRequested(var dev, string user, int port, bool remember)
  signal saveNetworkBookmarkRequested(var dev, string user, int port)
  signal installKeyRequested(string kind, var item, string overrideUser, int overridePort)
  signal toggleGroupHostsRequested()
  signal toggleCollapsedGroupRequested(string groupKey)
  signal startTunnelRequested(var tun)
  signal stopTunnelRequested(int pid, int startTime, string label)
  signal addTunnelRequested(var entry)
  signal removeTunnelRequested(string id)
  signal openTunnelUrlRequested(int port)
  signal copyTextRequested(string txt, string msg)
  signal disconnectSessionRequested(int pid, int startTime, string label)

  implicitWidth: Style.space(544)
  implicitHeight: mainCol.implicitHeight
  readonly property alias defaultFocusTarget: keySink

  readonly property color fg: Commons.Color.popups.text
  readonly property color muted: Commons.Color.muted
  readonly property color accent: Commons.Color.accent
  readonly property color warnCol: Commons.Color.warning
  readonly property color critCol: Commons.Color.urgent
  readonly property color okCol: "#34d399"
  readonly property color cardBg: Qt.rgba(fg.r, fg.g, fg.b, 0.04)
  readonly property color cardBorder: Qt.rgba(fg.r, fg.g, fg.b, 0.11)
  readonly property color inputBg: Qt.rgba(fg.r, fg.g, fg.b, 0.06)

  readonly property var filteredHosts: Model.filterAndSortHosts(hosts, searchQuery, hostFilter, favoritesMap)
  readonly property var hostListBundle: Model.buildHostListItems(filteredHosts, groupHosts, collapsedGroupsMap, searchQuery)
  readonly property var hostRows: hostListBundle ? hostListBundle.rows : []
  readonly property var visibleHosts: hostListBundle ? hostListBundle.visibleHosts : []
  readonly property var filteredNetDevices: Model.filterNetworkDevices(networkDevices, "", netSourceFilter, netSshOnly)
  readonly property var netSourceChips: Model.buildNetworkSourceChips(networkDevices, ztInfo, tsInfo, nbInfo, wgInfo, strings.t("filter.all"))
  readonly property var suggestedUsers: Model.collectSuggestedUsers(hosts, deviceUsersMap, defaultNetUser)
  readonly property bool ztPresent: Boolean(ztInfo && (ztInfo.hasToken || ztInfo.hasInterface || ztInfo.hasBinary))
  readonly property bool ztHasToken: Boolean(ztInfo && ztInfo.hasToken)
  readonly property bool ztSetupVisible: showZtSetup || (!ztHasToken && Boolean(ztInfo && ztInfo.hasInterface) && !ztBannerDismissed)
  readonly property var mergedTunnels: Model.mergeTunnelsWithActive(configTunnels, customTunnels, activeTunnels)
  readonly property var allLiveItems: {
    var out = []
    var s = Model.toArray(activeSessions)
    for (var i = 0; i < s.length; i++) out.push(s[i])
    var t = Model.toArray(activeTunnels)
    for (var j = 0; j < t.length; j++) out.push(t[j])
    return out
  }
  readonly property int agentKeyCount: (agentInfo && Model.isList(agentInfo.keys)) ? agentInfo.keys.length : 0

  function _cardRadius() {
    var cr = Style.cornerRadius
    if (cr <= 0) return Style.space(4)
    return Math.min(cr, Style.space(8))
  }

  function _netBadgeLabel(netKind) {
    if (netKind === "vpn") return "VPN"
    if (netKind === "jump") return "Jump"
    if (netKind === "lan") return "LAN"
    return ""
  }

  function _resetForms() {
    showAddBookmark = false
    showAddTunnel = false
    showZtSetup = false
    connectAsTarget = null
    armedDisconnectPid = 0
  }

  function openConnectAs(kind, item, currentUser, currentPort) {
    if (!item) return
    var title = kind === "network"
      ? (item.matchedAlias || item.name || item.ip)
      : (item.alias || item.hostname)
    var p = Model.sanitizePort(currentPort, 1, 65535) || Model.sanitizePort(item.port, 1, 65535) || 22
    connectAsTarget = {
      kind: kind,
      item: item,
      title: String(title || "host"),
      defaultUser: String(currentUser || ""),
      defaultPort: p
    }
    connectAsInput.text = String(currentUser || "")
    connectAsPortInput.text = String(p)
    Qt.callLater(function() {
      if (popup.connectAsTarget !== null) {
        connectAsInput.forceActiveFocus()
        connectAsInput.selectAll()
      }
    })
  }

  function submitConnectAs(chosenUser) {
    var tgt = connectAsTarget
    if (!tgt) return
    var u = String(chosenUser || "").trim()
    var p = Model.sanitizePort(connectAsPortInput.text, 1, 65535) || tgt.defaultPort || 22
    connectAsTarget = null
    if (tgt.kind === "network") {
      connectNetworkDeviceRequested(tgt.item, u, p, true)
    } else {
      connectRequested(tgt.item, u)
    }
  }

  function submitConnectAsInstallKey(chosenUser) {
    var tgt = connectAsTarget
    if (!tgt) return
    var u = String(chosenUser || "").trim()
    var p = Model.sanitizePort(connectAsPortInput.text, 1, 65535) || tgt.defaultPort || 22
    connectAsTarget = null
    installKeyRequested(tgt.kind, tgt.item, u, p)
  }

  Timer {
    id: disconnectArmTimer
    interval: 6000
    onTriggered: popup.armedDisconnectPid = 0
  }

  onPastedZtTokenChanged: {
    if (pastedZtToken !== "") {
      ztTokenInput.text = pastedZtToken
      ztTokenInput.forceActiveFocus()
    }
  }

  onVisibleHostsChanged: {
    if (selectedIndex >= visibleHosts.length) selectedIndex = Math.max(0, visibleHosts.length - 1)
  }

  onOpenChanged: {
    if (open) {
      selectedIndex = 0
      armedDisconnectPid = 0
      Qt.callLater(function() {
        if (!popup.open) return
        if (popup.activeTab === "hosts" && !popup.showAddBookmark && popup.connectAsTarget === null) {
          searchInput.forceActiveFocus()
        } else {
          keySink.forceActiveFocus()
        }
      })
    } else {
      _resetForms()
      searchQuery = ""
    }
  }

  onActiveTabChanged: {
    armedDisconnectPid = 0
    connectAsTarget = null
    if (open && activeTab === "hosts" && !showAddBookmark) {
      Qt.callLater(function() {
        if (popup.open && popup.activeTab === "hosts") searchInput.forceActiveFocus()
      })
    }
  }

  Item {
    id: keySink
    width: parent.width
    height: mainCol.implicitHeight
    focus: popup.open

    Keys.onPressed: function(event) {
      if (event.key === Qt.Key_Escape) {
        if (popup.connectAsTarget !== null) {
          popup.connectAsTarget = null
        } else if (popup.showAddBookmark || popup.showAddTunnel || popup.showZtSetup) {
          popup._resetForms()
        } else if (popup.searchQuery !== "") {
          popup.searchQuery = ""
        } else {
          popup.closeRequested()
        }
        event.accepted = true
      } else if (!searchInput.activeFocus && !connectAsInput.activeFocus && !connectAsPortInput.activeFocus && !netUserInput.activeFocus && !ztTokenInput.activeFocus && !bmLabelInput.activeFocus && !bmHostInput.activeFocus && !bmUserInput.activeFocus && !bmPortInput.activeFocus && !tunLabelInput.activeFocus && !tunHostInput.activeFocus && !tunLocalPortInput.activeFocus && !tunRemoteHostInput.activeFocus && !tunRemotePortInput.activeFocus) {
        if (event.key === Qt.Key_1) { popup.tabSelected("hosts"); event.accepted = true }
        else if (event.key === Qt.Key_2) { popup.tabSelected("network"); event.accepted = true }
        else if (event.key === Qt.Key_3) { popup.tabSelected("tunnels"); event.accepted = true }
        else if (event.key === Qt.Key_4) { popup.tabSelected("doctor"); event.accepted = true }
        else if (event.key === Qt.Key_R) { popup.refreshRequested(); event.accepted = true }
      }
    }

    Column {
      id: mainCol
      width: parent.width
      spacing: Style.space(8)

      // ===================== HEADER =====================
      RowLayout {
        width: parent.width
        spacing: Style.space(6)

        Column {
          Layout.fillWidth: true
          spacing: Style.space(1)

          Row {
            spacing: Style.space(6)
            SshLensIcon {
              width: Math.max(15, Math.round(Style.font.subtitle + 1))
              height: width
              iconColor: (Model.toArray(popup.activeSessions).length + Model.toArray(popup.activeTunnels).length) > 0
                ? popup.accent
                : popup.fg
              anchors.verticalCenter: parent.verticalCenter
            }
            PlainText {
              text: strings.t("plugin.name")
              color: popup.fg
              font.family: Style.font.family
              font.pixelSize: Style.font.subtitle
              font.bold: true
              anchors.verticalCenter: parent.verticalCenter
            }
          }

          PlainText {
            text: {
              var sc = Model.toArray(popup.activeSessions).length
              var tc = Model.toArray(popup.activeTunnels).length
              if (sc > 0 || tc > 0) {
                return strings.t("header.activeSummary").arg(sc).arg(tc)
              }
              var hc = Model.toArray(popup.hosts).length
              return strings.t("header.idleSummary").arg(hc).arg(popup.agentKeyCount)
            }
            color: (Model.toArray(popup.activeSessions).length + Model.toArray(popup.activeTunnels).length) > 0
              ? popup.accent
              : popup.muted
            font.family: Style.font.family
            font.pixelSize: Style.font.caption
            elide: Text.ElideRight
          }
        }

        // 4-tab switcher
        Rectangle {
          radius: popup._cardRadius()
          color: popup.cardBg
          border.width: Style.spacing.hairline
          border.color: popup.cardBorder
          implicitWidth: tabRow.implicitWidth + Style.space(4)
          implicitHeight: Style.space(26)

          Row {
            id: tabRow
            anchors.centerIn: parent
            spacing: Style.space(2)

            Repeater {
              model: [
                { id: "hosts",   glyph: "󰒍", label: strings.t("tab.hosts") },
                { id: "network", glyph: "󰛳", label: strings.t("tab.network") },
                { id: "tunnels", glyph: "󰌘", label: strings.t("tab.tunnels") },
                { id: "doctor",  glyph: "󰁨", label: strings.t("tab.doctor") }
              ]
              delegate: Rectangle {
                id: tabBtn
                required property var modelData
                readonly property bool isCurrent: popup.activeTab === modelData.id
                readonly property bool isHot: tabHover.hovered
                radius: Math.max(1, popup._cardRadius() - 2)
                implicitWidth: tabLbl.implicitWidth + Style.space(10)
                implicitHeight: Style.space(22)
                color: isCurrent
                  ? Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.24)
                  : (isHot ? Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.08) : "transparent")
                border.width: isCurrent ? Style.spacing.hairline : 0
                border.color: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.55)

                HoverHandler { id: tabHover }

                Row {
                  id: tabLbl
                  anchors.centerIn: parent
                  spacing: Style.space(4)
                  PlainText {
                    text: tabBtn.modelData.glyph
                    color: tabBtn.isCurrent ? popup.accent : popup.muted
                    font.family: Style.font.family
                    font.pixelSize: Style.font.caption
                    anchors.verticalCenter: parent.verticalCenter
                  }
                  PlainText {
                    text: tabBtn.modelData.label
                    color: tabBtn.isCurrent ? popup.fg : popup.muted
                    font.family: Style.font.family
                    font.pixelSize: Style.font.caption
                    font.bold: tabBtn.isCurrent
                    anchors.verticalCenter: parent.verticalCenter
                  }
                }

                MouseArea {
                  anchors.fill: parent
                  cursorShape: Qt.PointingHandCursor
                  onClicked: popup.tabSelected(tabBtn.modelData.id)
                }
              }
            }
          }
        }

        Button {
          iconText: "󰑐"
          iconSpinning: popup.loadingHosts || popup.scanningNetwork
          iconSize: Style.font.bodySmall
          tooltipText: Model.neutralizeMarkup(strings.t("action.refresh"), 64)
          horizontalPadding: Style.space(6)
          verticalPadding: Style.space(4)
          foreground: popup.muted
          onClicked: popup.refreshRequested()
        }

        Button {
          iconText: "󰏫"
          iconSize: Style.font.bodySmall
          tooltipText: Model.neutralizeMarkup(strings.t("action.editConfig"), 64)
          horizontalPadding: Style.space(6)
          verticalPadding: Style.space(4)
          foreground: popup.muted
          onClicked: popup.editConfigRequested()
        }
      }

      // ===================== SHARED INLINE "CONNECT AS USER" BAR =====================
      Rectangle {
        visible: popup.connectAsTarget !== null
        width: parent.width
        implicitHeight: visible ? caCol.implicitHeight + Style.space(14) : 0
        radius: popup._cardRadius()
        color: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.11)
        border.width: Style.spacing.hairline
        border.color: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.50)

        Column {
          id: caCol
          anchors.left: parent.left
          anchors.right: parent.right
          anchors.top: parent.top
          anchors.margins: Style.space(8)
          spacing: Style.space(6)

          RowLayout {
            width: parent.width
            spacing: Style.space(6)

            PlainText {
              text: "󰀄"
              color: popup.accent
              font.family: Style.font.family
              font.pixelSize: Style.font.bodySmall
            }

            PlainText {
              text: popup.connectAsTarget
                ? strings.t("connectAs.title").arg(popup.connectAsTarget.title)
                : ""
              color: popup.fg
              font.family: Style.font.family
              font.pixelSize: Style.font.caption
              font.bold: true
              elide: Text.ElideRight
              Layout.maximumWidth: Style.space(220)
            }

            Rectangle {
              Layout.fillWidth: true
              implicitHeight: Style.space(26)
              radius: Math.max(2, popup._cardRadius() - 2)
              color: popup.inputBg
              border.width: Style.spacing.hairline
              border.color: connectAsInput.activeFocus ? popup.accent : popup.cardBorder

              PlainText {
                visible: connectAsInput.text === ""
                anchors.verticalCenter: parent.verticalCenter
                anchors.left: parent.left
                anchors.leftMargin: Style.space(8)
                text: strings.t("connectAs.placeholder")
                color: popup.muted
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
              }

              TextInput {
                id: connectAsInput
                anchors.fill: parent
                leftPadding: Style.space(8)
                rightPadding: Style.space(8)
                verticalAlignment: TextInput.AlignVCenter
                selectByMouse: true
                activeFocusOnPress: true
                maximumLength: 64
                color: popup.fg
                selectionColor: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.35)
                selectedTextColor: popup.fg
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
                clip: true
                onAccepted: popup.submitConnectAs(text)
                Keys.onEscapePressed: function(e) {
                  popup.connectAsTarget = null
                  e.accepted = true
                }
              }
            }

            // Optional custom port input for Network tab devices (remembered per IP)
            Row {
              visible: popup.connectAsTarget !== null && popup.connectAsTarget.kind === "network"
              spacing: Style.space(3)
              PlainText {
                text: ":"
                color: popup.muted
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
                font.bold: true
                anchors.verticalCenter: parent.verticalCenter
              }
              Rectangle {
                width: Style.space(52)
                height: Style.space(26)
                radius: Math.max(2, popup._cardRadius() - 2)
                color: popup.inputBg
                border.width: Style.spacing.hairline
                border.color: connectAsPortInput.activeFocus ? popup.accent : popup.cardBorder

                PlainText {
                  visible: connectAsPortInput.text === ""
                  anchors.centerIn: parent
                  text: strings.t("connectAs.portPlaceholder")
                  color: popup.muted
                  font.family: Style.font.family
                  font.pixelSize: Style.font.caption
                }

                TextInput {
                  id: connectAsPortInput
                  anchors.fill: parent
                  leftPadding: Style.space(6)
                  rightPadding: Style.space(6)
                  verticalAlignment: TextInput.AlignVCenter
                  horizontalAlignment: TextInput.AlignHCenter
                  selectByMouse: true
                  activeFocusOnPress: true
                  maximumLength: 5
                  text: "22"
                  color: popup.fg
                  selectionColor: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.35)
                  selectedTextColor: popup.fg
                  font.family: Style.font.family
                  font.pixelSize: Style.font.caption
                  clip: true
                  onAccepted: popup.submitConnectAs(connectAsInput.text)
                  Keys.onEscapePressed: function(e) {
                    popup.connectAsTarget = null
                    e.accepted = true
                  }
                }
              }
            }

            Button {
              text: strings.t("action.connect")
              iconText: "󰆍"
              fontSize: Style.font.caption
              iconSize: Style.font.caption
              bordered: true
              horizontalPadding: Style.space(8)
              verticalPadding: Style.space(3)
              foreground: popup.fg
              accent: popup.accent
              onClicked: popup.submitConnectAs(connectAsInput.text)
            }

            Button {
              iconText: "󰅖"
              iconSize: Style.font.caption
              horizontalPadding: Style.space(4)
              verticalPadding: Style.space(3)
              foreground: popup.muted
              onClicked: popup.connectAsTarget = null
            }
          }

          // Quick 1-click user chips + 1-click ssh-copy-id
          RowLayout {
            width: parent.width
            spacing: Style.space(6)

            Flow {
              Layout.fillWidth: true
              spacing: Style.space(4)

              PlainText {
                text: strings.t("connectAs.quickUsers")
                color: popup.muted
                font.family: Style.font.family
                font.pixelSize: Math.max(9, Style.font.caption - 1)
                height: Style.space(20)
                verticalAlignment: Text.AlignVCenter
              }

              Repeater {
                model: popup.suggestedUsers
                delegate: Button {
                  required property string modelData
                  text: modelData
                  selected: connectAsInput.text.trim() === modelData
                  bordered: true
                  fontSize: Math.max(9, Style.font.caption - 1)
                  horizontalPadding: Style.space(7)
                  verticalPadding: Style.space(1)
                  foreground: popup.fg
                  accent: popup.accent
                  onClicked: popup.submitConnectAs(modelData)
                }
              }
            }

            Button {
              visible: !popup.toolsInfo || popup.toolsInfo.sshCopyId !== false
              text: strings.t("action.installKey")
              iconText: "󰌋"
              fontSize: Math.max(9, Style.font.caption - 1)
              iconSize: Math.max(9, Style.font.caption - 1)
              bordered: true
              tooltipText: Model.neutralizeMarkup(strings.t("action.installKeyTooltip"), 80)
              horizontalPadding: Style.space(7)
              verticalPadding: Style.space(2)
              foreground: popup.accent
              accent: popup.accent
              onClicked: popup.submitConnectAsInstallKey(connectAsInput.text)
            }
          }
        }
      }

      // ===================== TAB 1: HOSTS =====================
      Column {
        visible: popup.activeTab === "hosts"
        width: parent.width
        spacing: Style.space(7)

        // Search bar + filter pills + Add Bookmark button
        RowLayout {
          width: parent.width
          spacing: Style.space(6)

          Rectangle {
            Layout.fillWidth: true
            implicitHeight: Style.space(28)
            radius: popup._cardRadius()
            color: popup.inputBg
            border.width: Style.spacing.hairline
            border.color: searchInput.activeFocus
              ? Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.75)
              : popup.cardBorder

            RowLayout {
              anchors.fill: parent
              anchors.leftMargin: Style.space(8)
              anchors.rightMargin: Style.space(6)
              spacing: Style.space(6)

              PlainText {
                text: "󰍉"
                color: searchInput.activeFocus ? popup.accent : popup.muted
                font.family: Style.font.family
                font.pixelSize: Style.font.bodySmall
              }

              TextInput {
                id: searchInput
                Layout.fillWidth: true
                Layout.fillHeight: true
                verticalAlignment: TextInput.AlignVCenter
                selectByMouse: true
                text: popup.searchQuery
                color: popup.fg
                selectionColor: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.35)
                selectedTextColor: popup.fg
                font.family: Style.font.family
                font.pixelSize: Style.font.bodySmall
                clip: true
                onTextChanged: {
                  if (popup.searchQuery !== text) {
                    popup.searchQuery = text
                    popup.selectedIndex = 0
                  }
                }
                Keys.onUpPressed: function(e) {
                  popup.selectedIndex = Math.max(0, popup.selectedIndex - 1)
                  e.accepted = true
                }
                Keys.onDownPressed: function(e) {
                  popup.selectedIndex = Math.min(Math.max(0, popup.visibleHosts.length - 1), popup.selectedIndex + 1)
                  e.accepted = true
                }
                Keys.onReturnPressed: function(e) {
                  if (popup.visibleHosts.length > 0) {
                    var idx = Math.max(0, Math.min(popup.selectedIndex, popup.visibleHosts.length - 1))
                    popup.connectRequested(popup.visibleHosts[idx], "")
                  }
                  e.accepted = true
                }
                Keys.onEscapePressed: function(e) {
                  if (popup.searchQuery !== "") popup.searchQuery = ""
                  else popup.closeRequested()
                  e.accepted = true
                }

                PlainText {
                  visible: searchInput.text === ""
                  anchors.verticalCenter: parent.verticalCenter
                  text: strings.t("hosts.searchPlaceholder")
                  color: Qt.rgba(popup.muted.r, popup.muted.g, popup.muted.b, 0.75)
                  font.family: Style.font.family
                  font.pixelSize: Style.font.bodySmall
                }
              }

              PlainText {
                visible: popup.searchQuery !== ""
                text: "󰅖"
                color: popup.muted
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
                MouseArea {
                  anchors.fill: parent
                  cursorShape: Qt.PointingHandCursor
                  onClicked: popup.searchQuery = ""
                }
              }
            }
          }

          // Filter pills
          Rectangle {
            radius: popup._cardRadius()
            color: popup.cardBg
            border.width: Style.spacing.hairline
            border.color: popup.cardBorder
            implicitWidth: filterRow.implicitWidth + Style.space(4)
            implicitHeight: Style.space(28)

            Row {
              id: filterRow
              anchors.centerIn: parent
              spacing: Style.space(2)
              Repeater {
                model: [
                  { id: "all",     label: strings.t("filter.all") },
                  { id: "starred", label: "★" },
                  { id: "online",  label: strings.t("filter.online") },
                  { id: "active",  label: strings.t("filter.active") }
                ]
                delegate: Rectangle {
                  id: fBtn
                  required property var modelData
                  readonly property bool isSel: popup.hostFilter === modelData.id
                  radius: Math.max(1, popup._cardRadius() - 2)
                  implicitWidth: fTxt.implicitWidth + Style.space(10)
                  implicitHeight: Style.space(22)
                  color: isSel ? Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.22) : "transparent"

                  PlainText {
                    id: fTxt
                    anchors.centerIn: parent
                    text: fBtn.modelData.label
                    color: fBtn.isSel ? popup.fg : popup.muted
                    font.family: Style.font.family
                    font.pixelSize: Style.font.caption
                    font.bold: fBtn.isSel
                  }
                  MouseArea {
                    anchors.fill: parent
                    cursorShape: Qt.PointingHandCursor
                    onClicked: {
                      popup.hostFilter = fBtn.modelData.id
                      popup.selectedIndex = 0
                    }
                  }
                }
              }
            }
          }

          Button {
            iconText: "󰙅"
            iconSize: Style.font.bodySmall
            selected: popup.groupHosts
            tooltipText: Model.neutralizeMarkup(strings.t("hosts.groupTooltip"), 64)
            horizontalPadding: Style.space(6)
            verticalPadding: Style.space(4)
            foreground: popup.groupHosts ? popup.accent : popup.muted
            accent: popup.accent
            onClicked: popup.toggleGroupHostsRequested()
          }

          Button {
            iconText: popup.showAddBookmark ? "󰅖" : "󰐕"
            iconSize: Style.font.bodySmall
            selected: popup.showAddBookmark
            tooltipText: Model.neutralizeMarkup(strings.t("hosts.addBookmarkTooltip"), 64)
            horizontalPadding: Style.space(6)
            verticalPadding: Style.space(4)
            foreground: popup.fg
            accent: popup.accent
            onClicked: popup.showAddBookmark = !popup.showAddBookmark
          }
        }

        // Collapsible Add Quick Bookmark Form (stored in plugin settings, never edits ~/.ssh/config)
        Rectangle {
          visible: popup.showAddBookmark
          width: parent.width
          implicitHeight: visible ? bmFormCol.implicitHeight + Style.space(14) : 0
          radius: popup._cardRadius()
          color: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.08)
          border.width: Style.spacing.hairline
          border.color: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.35)

          Column {
            id: bmFormCol
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.top: parent.top
            anchors.margins: Style.space(8)
            spacing: Style.space(6)

            PlainText {
              text: strings.t("bookmark.formTitle")
              color: popup.fg
              font.family: Style.font.family
              font.pixelSize: Style.font.caption
              font.bold: true
            }

            RowLayout {
              width: parent.width
              spacing: Style.space(6)

              Rectangle {
                Layout.preferredWidth: Style.space(118)
                implicitHeight: Style.space(26)
                radius: Math.max(2, popup._cardRadius() - 2)
                color: popup.inputBg
                border.width: Style.spacing.hairline
                border.color: bmLabelInput.activeFocus ? popup.accent : popup.cardBorder
                TextInput {
                  id: bmLabelInput
                  anchors.fill: parent
                  leftPadding: Style.space(6)
                  rightPadding: Style.space(6)
                  verticalAlignment: TextInput.AlignVCenter
                  selectByMouse: true
                  activeFocusOnPress: true
                  color: popup.fg
                  selectionColor: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.35)
                  selectedTextColor: popup.fg
                  font.family: Style.font.family
                  font.pixelSize: Style.font.caption
                  clip: true
                  PlainText {
                    visible: bmLabelInput.text === ""
                    anchors.verticalCenter: parent.verticalCenter
                    anchors.left: parent.left
                    anchors.leftMargin: Style.space(6)
                    text: strings.t("bookmark.labelPlaceholder")
                    color: popup.muted
                    font.family: Style.font.family
                    font.pixelSize: Style.font.caption
                  }
                }
              }

              Rectangle {
                Layout.fillWidth: true
                implicitHeight: Style.space(26)
                radius: Math.max(2, popup._cardRadius() - 2)
                color: popup.inputBg
                border.width: Style.spacing.hairline
                border.color: bmHostInput.activeFocus ? popup.accent : popup.cardBorder
                TextInput {
                  id: bmHostInput
                  anchors.fill: parent
                  leftPadding: Style.space(6)
                  rightPadding: Style.space(6)
                  verticalAlignment: TextInput.AlignVCenter
                  selectByMouse: true
                  activeFocusOnPress: true
                  color: popup.fg
                  selectionColor: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.35)
                  selectedTextColor: popup.fg
                  font.family: Style.font.family
                  font.pixelSize: Style.font.caption
                  clip: true
                  PlainText {
                    visible: bmHostInput.text === ""
                    anchors.verticalCenter: parent.verticalCenter
                    anchors.left: parent.left
                    anchors.leftMargin: Style.space(6)
                    text: strings.t("bookmark.hostPlaceholder")
                    color: popup.muted
                    font.family: Style.font.family
                    font.pixelSize: Style.font.caption
                  }
                }
              }

              Rectangle {
                Layout.preferredWidth: Style.space(86)
                implicitHeight: Style.space(26)
                radius: Math.max(2, popup._cardRadius() - 2)
                color: popup.inputBg
                border.width: Style.spacing.hairline
                border.color: bmUserInput.activeFocus ? popup.accent : popup.cardBorder
                TextInput {
                  id: bmUserInput
                  anchors.fill: parent
                  leftPadding: Style.space(6)
                  rightPadding: Style.space(6)
                  verticalAlignment: TextInput.AlignVCenter
                  selectByMouse: true
                  activeFocusOnPress: true
                  color: popup.fg
                  selectionColor: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.35)
                  selectedTextColor: popup.fg
                  font.family: Style.font.family
                  font.pixelSize: Style.font.caption
                  clip: true
                  PlainText {
                    visible: bmUserInput.text === ""
                    anchors.verticalCenter: parent.verticalCenter
                    anchors.left: parent.left
                    anchors.leftMargin: Style.space(6)
                    text: strings.t("bookmark.userPlaceholder")
                    color: popup.muted
                    font.family: Style.font.family
                    font.pixelSize: Style.font.caption
                  }
                }
              }

              Rectangle {
                Layout.preferredWidth: Style.space(52)
                implicitHeight: Style.space(26)
                radius: Math.max(2, popup._cardRadius() - 2)
                color: popup.inputBg
                border.width: Style.spacing.hairline
                border.color: bmPortInput.activeFocus ? popup.accent : popup.cardBorder
                TextInput {
                  id: bmPortInput
                  anchors.fill: parent
                  leftPadding: Style.space(6)
                  rightPadding: Style.space(6)
                  verticalAlignment: TextInput.AlignVCenter
                  selectByMouse: true
                  activeFocusOnPress: true
                  text: "22"
                  color: popup.fg
                  selectionColor: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.35)
                  selectedTextColor: popup.fg
                  font.family: Style.font.family
                  font.pixelSize: Style.font.caption
                  clip: true
                }
              }

              Button {
                text: strings.t("action.save")
                fontSize: Style.font.caption
                bordered: true
                horizontalPadding: Style.space(10)
                verticalPadding: Style.space(3)
                foreground: popup.fg
                accent: popup.accent
                onClicked: {
                  popup.addBookmarkRequested({
                    label: bmLabelInput.text.trim(),
                    host: bmHostInput.text.trim(),
                    user: bmUserInput.text.trim(),
                    port: Number(bmPortInput.text) || 22,
                    proxyJump: ""
                  })
                  bmLabelInput.text = ""
                  bmHostInput.text = ""
                  bmUserInput.text = ""
                  bmPortInput.text = "22"
                  popup.showAddBookmark = false
                }
              }
            }
          }
        }

        // Quick Resume Last Host bar
        Rectangle {
          visible: popup.lastHostObj !== null && popup.searchQuery === "" && !popup.showAddBookmark
          width: parent.width
          implicitHeight: visible ? Style.space(30) : 0
          radius: popup._cardRadius()
          color: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.10)
          border.width: Style.spacing.hairline
          border.color: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.35)

          RowLayout {
            anchors.fill: parent
            anchors.leftMargin: Style.space(10)
            anchors.rightMargin: Style.space(6)
            spacing: Style.space(8)

            PlainText {
              text: "󰁯"
              color: popup.accent
              font.family: Style.font.family
              font.pixelSize: Style.font.bodySmall
            }
            PlainText {
              text: popup.lastHostObj ? strings.t("hosts.resumeLast").arg(popup.lastHostObj.alias) : ""
              color: popup.fg
              font.family: Style.font.family
              font.pixelSize: Style.font.caption
              font.bold: true
              elide: Text.ElideRight
              Layout.fillWidth: true
            }
            Button {
              text: strings.t("action.connect")
              iconText: "󰆍"
              fontSize: Style.font.caption
              iconSize: Style.font.caption
              horizontalPadding: Style.space(8)
              verticalPadding: Style.space(2)
              bordered: true
              foreground: popup.fg
              accent: popup.accent
              onClicked: popup.connectRequested(popup.lastHostObj, "")
            }
          }
        }

        // Host list card
        Rectangle {
          width: parent.width
          implicitHeight: Math.min(Style.space(310), Math.max(Style.space(116), hostsCol.implicitHeight + Style.space(14)))
          radius: popup._cardRadius()
          color: popup.cardBg
          border.width: Style.spacing.hairline
          border.color: popup.cardBorder
          clip: true

          PlainText {
            visible: popup.filteredHosts.length === 0
            anchors.centerIn: parent
            width: parent.width - Style.space(24)
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.WordWrap
            text: Model.toArray(popup.hosts).length === 0
              ? strings.t("hosts.emptyConfig")
              : strings.t("hosts.emptySearch")
            color: popup.muted
            font.family: Style.font.family
            font.pixelSize: Style.font.bodySmall
          }

          Flickable {
            id: hostsFlick
            anchors.fill: parent
            anchors.margins: Style.space(6)
            anchors.rightMargin: hostsFlick.contentHeight > hostsFlick.height ? Style.space(11) : Style.space(6)
            contentWidth: width
            contentHeight: hostsCol.implicitHeight
            clip: true
            interactive: contentHeight > height
            boundsBehavior: Flickable.StopAtBounds

            Column {
              id: hostsCol
              width: hostsFlick.width
              spacing: Style.space(4)

              Repeater {
                model: popup.hostRows
                delegate: Item {
                  id: hRowWrap
                  required property var modelData
                  required property int index

                  readonly property bool isHeader: modelData && modelData.kind === "header"
                  readonly property var hostObj: (!isHeader && modelData && modelData.host) ? modelData.host : ({ id: "", alias: "", hostname: "", user: "", port: 22, proxyJump: "", netKind: "", source: "config", probed: false, online: false, latencyMs: -1, activeSessions: 0, activeTunnels: 0 })
                  readonly property int hostIdx: (!isHeader && modelData && modelData.hostIndex !== undefined) ? modelData.hostIndex : -1

                  width: hostsCol.width
                  height: isHeader ? Style.space(24) : Style.space(44)

                  // Collapsible group header row
                  Rectangle {
                    visible: hRowWrap.isHeader
                    anchors.fill: parent
                    radius: Math.max(2, popup._cardRadius() - 2)
                    color: grpHover.hovered
                      ? Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.14)
                      : Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.04)

                    HoverHandler { id: grpHover }

                    RowLayout {
                      anchors.fill: parent
                      anchors.leftMargin: Style.space(8)
                      anchors.rightMargin: Style.space(8)
                      spacing: Style.space(6)

                      PlainText {
                        text: (hRowWrap.modelData && hRowWrap.modelData.collapsed) ? "▸" : "▾"
                        color: popup.accent
                        font.family: Style.font.family
                        font.pixelSize: Style.font.caption
                        font.bold: true
                      }

                      PlainText {
                        text: hRowWrap.isHeader ? String(hRowWrap.modelData.label || "") : ""
                        color: popup.fg
                        font.family: Style.font.family
                        font.pixelSize: Style.font.caption
                        font.bold: true
                        elide: Text.ElideRight
                      }

                      Rectangle {
                        radius: Style.space(3)
                        color: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.18)
                        implicitWidth: grpCntTxt.implicitWidth + Style.space(8)
                        implicitHeight: Style.space(15)
                        PlainText {
                          id: grpCntTxt
                          anchors.centerIn: parent
                          text: hRowWrap.isHeader ? String(hRowWrap.modelData.count || 0) : ""
                          color: popup.accent
                          font.family: Style.font.family
                          font.pixelSize: Math.max(8, Style.font.caption - 1)
                          font.bold: true
                        }
                      }

                      Item { Layout.fillWidth: true }

                      PlainText {
                        text: hRowWrap.isHeader
                          ? strings.t("hosts.groupOnline").arg(hRowWrap.modelData.onlineCount || 0).arg(hRowWrap.modelData.count || 0)
                          : ""
                        color: (hRowWrap.isHeader && (hRowWrap.modelData.onlineCount || 0) > 0) ? popup.okCol : popup.muted
                        font.family: Style.font.family
                        font.pixelSize: Math.max(9, Style.font.caption - 1)
                      }
                    }

                    MouseArea {
                      anchors.fill: parent
                      cursorShape: Qt.PointingHandCursor
                      onClicked: if (hRowWrap.isHeader) popup.toggleCollapsedGroupRequested(hRowWrap.modelData.groupKey)
                    }
                  }

                  // Individual SSH host card
                  Rectangle {
                    id: hCard
                    visible: !hRowWrap.isHeader
                    anchors.fill: parent

                    readonly property var hostData: hRowWrap.hostObj
                    readonly property bool isFav: Boolean(popup.favoritesMap[hostData.id] || popup.favoritesMap[hostData.alias])
                    readonly property bool isSelected: hRowWrap.hostIdx >= 0 && popup.selectedIndex === hRowWrap.hostIdx
                    readonly property bool isHot: hHover.hovered || isSelected
                    readonly property string netLbl: popup._netBadgeLabel(hostData.netKind)

                    radius: Math.max(2, popup._cardRadius() - 2)
                    color: isSelected
                      ? Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.14)
                      : (hHover.hovered ? Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.06) : Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.02))
                    border.width: Style.spacing.hairline
                    border.color: isSelected
                      ? Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.50)
                      : Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.07)

                    HoverHandler {
                      id: hHover
                      onHoveredChanged: if (hovered && hRowWrap.hostIdx >= 0) popup.selectedIndex = hRowWrap.hostIdx
                    }

                    RowLayout {
                      anchors.fill: parent
                      anchors.leftMargin: Style.space(9)
                      anchors.rightMargin: Style.space(6)
                      spacing: Style.space(7)

                      // Reachability status dot
                      Rectangle {
                        width: Style.space(8)
                        height: Style.space(8)
                        radius: width / 2
                        color: hCard.hostData.probed
                          ? (hCard.hostData.online ? popup.okCol : popup.critCol)
                          : Qt.rgba(popup.muted.r, popup.muted.g, popup.muted.b, 0.50)
                        Layout.alignment: Qt.AlignVCenter
                      }

                      // Host identity & details (click row to connect)
                      Item {
                        Layout.fillWidth: true
                        Layout.fillHeight: true

                        MouseArea {
                          anchors.fill: parent
                          cursorShape: Qt.PointingHandCursor
                          onClicked: popup.connectRequested(hCard.hostData, "")
                        }

                        Column {
                          anchors.left: parent.left
                          anchors.right: parent.right
                          anchors.verticalCenter: parent.verticalCenter
                          spacing: Style.space(2)

                          Row {
                            spacing: Style.space(5)
                            width: parent.width

                            PlainText {
                              text: hCard.hostData.alias
                              color: popup.fg
                              font.family: Style.font.family
                              font.pixelSize: Style.font.bodySmall
                              font.bold: true
                              anchors.verticalCenter: parent.verticalCenter
                            }

                            // Network badge (LAN / VPN / Jump)
                            Rectangle {
                              visible: hCard.netLbl !== ""
                              radius: Style.space(3)
                              color: hCard.hostData.netKind === "vpn"
                                ? Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.20)
                                : Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.08)
                              implicitWidth: netTxt.implicitWidth + Style.space(8)
                              implicitHeight: Style.space(15)
                              anchors.verticalCenter: parent.verticalCenter
                              PlainText {
                                id: netTxt
                                anchors.centerIn: parent
                                text: hCard.netLbl
                                color: hCard.hostData.netKind === "vpn" ? popup.accent : popup.muted
                                font.family: Style.font.family
                                font.pixelSize: Math.max(8, Style.font.caption - 1)
                                font.bold: true
                              }
                            }

                            // Active SSH session / tunnel badge
                            Rectangle {
                              visible: (Number(hCard.hostData.activeSessions) || 0) + (Number(hCard.hostData.activeTunnels) || 0) > 0
                              radius: Style.space(3)
                              color: Qt.rgba(popup.okCol.r, popup.okCol.g, popup.okCol.b, 0.18)
                              border.width: Style.spacing.hairline
                              border.color: Qt.rgba(popup.okCol.r, popup.okCol.g, popup.okCol.b, 0.45)
                              implicitWidth: actTxt.implicitWidth + Style.space(8)
                              implicitHeight: Style.space(15)
                              anchors.verticalCenter: parent.verticalCenter
                              PlainText {
                                id: actTxt
                                anchors.centerIn: parent
                                text: {
                                  var sc = Number(hCard.hostData.activeSessions) || 0
                                  var tc = Number(hCard.hostData.activeTunnels) || 0
                                  var pts = []
                                  if (sc > 0) pts.push(sc + " ssh")
                                  if (tc > 0) pts.push(tc + " tun")
                                  return "● " + pts.join(" · ")
                                }
                                color: popup.okCol
                                font.family: Style.font.family
                                font.pixelSize: Math.max(8, Style.font.caption - 1)
                                font.bold: true
                              }
                            }
                          }

                          PlainText {
                            width: parent.width
                            elide: Text.ElideRight
                            text: {
                              var m = hCard.hostData
                              var addr = (m.user ? (m.user + "@") : "") + m.hostname + (m.port && m.port !== 22 ? (":" + m.port) : "")
                              var tail = []
                              if (m.proxyJump) tail.push("via " + m.proxyJump)
                              if (m.probed && m.online && m.latencyMs >= 0) tail.push(m.latencyMs + " ms")
                              else if (m.probed && !m.online) tail.push(strings.t("status.offline"))
                              return tail.length > 0 ? (addr + " · " + tail.join(" · ")) : addr
                            }
                            color: popup.muted
                            font.family: Style.font.family
                            font.pixelSize: Style.font.caption
                          }
                        }
                      }

                      // Row action icons
                      Row {
                        spacing: Style.space(2)
                        Layout.alignment: Qt.AlignVCenter

                        Button {
                          iconText: hCard.isFav ? "󰓎" : "󰓒"
                          iconSize: Style.font.caption
                          tooltipText: Model.neutralizeMarkup(strings.t(hCard.isFav ? "action.unstar" : "action.star"), 48)
                          horizontalPadding: Style.space(4)
                          verticalPadding: Style.space(3)
                          foreground: hCard.isFav ? popup.warnCol : popup.muted
                          onClicked: popup.toggleFavoriteRequested(hCard.hostData.id)
                        }

                        Button {
                          visible: hCard.isHot
                          iconText: "󰉋"
                          iconSize: Style.font.caption
                          tooltipText: Model.neutralizeMarkup(strings.t("action.sftp").arg(hCard.hostData.alias), 64)
                          horizontalPadding: Style.space(4)
                          verticalPadding: Style.space(3)
                          foreground: popup.muted
                          onClicked: popup.sftpRequested(hCard.hostData)
                        }

                        Button {
                          visible: hCard.isHot
                          iconText: "󰆏"
                          iconSize: Style.font.caption
                          tooltipText: Model.neutralizeMarkup(strings.t("action.copyCmd").arg(Model.buildSshCommandDisplay(hCard.hostData)), 80)
                          horizontalPadding: Style.space(4)
                          verticalPadding: Style.space(3)
                          foreground: popup.muted
                          onClicked: popup.copyCommandRequested(hCard.hostData)
                        }

                        Button {
                          visible: hCard.isHot
                          iconText: "󰁨"
                          iconSize: Style.font.caption
                          tooltipText: Model.neutralizeMarkup(strings.t("action.diagnose").arg(hCard.hostData.alias), 64)
                          horizontalPadding: Style.space(4)
                          verticalPadding: Style.space(3)
                          foreground: popup.muted
                          onClicked: popup.diagnoseRequested(hCard.hostData)
                        }

                        Button {
                          visible: hCard.isHot
                          iconText: "󰀄"
                          iconSize: Style.font.caption
                          tooltipText: Model.neutralizeMarkup(strings.t("action.connectAs").arg(hCard.hostData.alias), 64)
                          horizontalPadding: Style.space(4)
                          verticalPadding: Style.space(3)
                          foreground: popup.muted
                          onClicked: popup.openConnectAs("host", hCard.hostData, hCard.hostData.user || popup.defaultNetUser, hCard.hostData.port || 22)
                        }

                        Button {
                          visible: hCard.isHot && hCard.hostData.source === "bookmark"
                          iconText: "󰅖"
                          iconSize: Style.font.caption
                          tooltipText: Model.neutralizeMarkup(strings.t("action.removeBookmark"), 48)
                          horizontalPadding: Style.space(4)
                          verticalPadding: Style.space(3)
                          foreground: popup.critCol
                          onClicked: popup.removeBookmarkRequested(hCard.hostData.id)
                        }

                        Button {
                          text: strings.t("action.connect")
                          iconText: "󰆍"
                          fontSize: Style.font.caption
                          iconSize: Style.font.caption
                          horizontalPadding: Style.space(8)
                          verticalPadding: Style.space(3)
                          bordered: true
                          foreground: popup.fg
                          accent: popup.accent
                          onClicked: popup.connectRequested(hCard.hostData, "")
                          onRightClicked: popup.openConnectAs("host", hCard.hostData, hCard.hostData.user || popup.defaultNetUser, hCard.hostData.port || 22)
                        }
                      }
                    }
                  }
                }
              }
            }
          }

          Rectangle {
            visible: hostsFlick.contentHeight > hostsFlick.height
            anchors.right: parent.right
            anchors.rightMargin: Style.space(3)
            y: Style.space(6) + Math.max(0, Math.min(1, hostsFlick.visibleArea.yPosition)) * (parent.height - Style.space(12))
            width: 3
            height: Math.max(Style.space(22), Math.min(1, hostsFlick.visibleArea.heightRatio) * (parent.height - Style.space(12)))
            radius: 2
            color: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.55)
          }
        }

        // Keyboard legend footer
        RowLayout {
          width: parent.width
          PlainText {
            text: strings.t("hosts.footerHint")
            color: popup.muted
            font.family: Style.font.family
            font.pixelSize: Style.font.caption
            Layout.fillWidth: true
          }
          PlainText {
            text: strings.t("hosts.readOnlyBadge")
            color: Qt.rgba(popup.muted.r, popup.muted.g, popup.muted.b, 0.85)
            font.family: Style.font.family
            font.pixelSize: Style.font.caption
          }
        }
      }

      // ===================== TAB 2: NETWORK DISCOVERY =====================
      Column {
        visible: popup.activeTab === "network"
        width: parent.width
        spacing: Style.space(7)

        // Controls row: source filter pills + SSH-only chip + default user + ZT API toggle
        RowLayout {
          width: parent.width
          spacing: Style.space(5)

          Rectangle {
            radius: popup._cardRadius()
            color: popup.cardBg
            border.width: Style.spacing.hairline
            border.color: popup.cardBorder
            implicitWidth: netFilterRow.implicitWidth + Style.space(4)
            implicitHeight: Style.space(26)

            Row {
              id: netFilterRow
              anchors.centerIn: parent
              spacing: Style.space(popup.netSourceChips.length > 5 ? 1 : 2)
              Repeater {
                model: popup.netSourceChips
                delegate: Rectangle {
                  id: nfBtn
                  required property var modelData
                  readonly property bool isSel: popup.netSourceFilter === modelData.id
                  radius: Math.max(1, popup._cardRadius() - 2)
                  implicitWidth: nfTxt.implicitWidth + Style.space(popup.netSourceChips.length > 5 ? 6 : 8)
                  implicitHeight: Style.space(20)
                  color: isSel ? Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.22) : "transparent"

                  PlainText {
                    id: nfTxt
                    anchors.centerIn: parent
                    text: nfBtn.modelData.label
                    color: nfBtn.isSel ? popup.fg : popup.muted
                    font.family: Style.font.family
                    font.pixelSize: Style.font.caption
                    font.bold: nfBtn.isSel
                  }
                  MouseArea {
                    anchors.fill: parent
                    cursorShape: Qt.PointingHandCursor
                    onClicked: popup.netSourceFilter = nfBtn.modelData.id
                  }
                }
              }
            }
          }

          Button {
            text: strings.t("network.sshOnly")
            iconText: popup.netSshOnly ? "󰄬" : "󰧾"
            selected: popup.netSshOnly
            fontSize: Style.font.caption
            iconSize: Style.font.caption
            horizontalPadding: Style.space(popup.netSourceChips.length > 5 ? 5 : 7)
            verticalPadding: Style.space(3)
            foreground: popup.fg
            accent: popup.accent
            onClicked: popup.netSshOnly = !popup.netSshOnly
          }

          Item { Layout.fillWidth: true }

          // Compact default SSH user box for discovered unmanaged devices
          Rectangle {
            implicitWidth: Style.space(popup.netSourceChips.length > 5 ? 74 : 92)
            implicitHeight: Style.space(26)
            radius: popup._cardRadius()
            color: popup.inputBg
            border.width: Style.spacing.hairline
            border.color: netUserInput.activeFocus ? popup.accent : popup.cardBorder

            RowLayout {
              anchors.fill: parent
              anchors.leftMargin: Style.space(6)
              anchors.rightMargin: Style.space(5)
              spacing: Style.space(4)
              PlainText {
                text: "󰀄"
                color: popup.muted
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
              }
              TextInput {
                id: netUserInput
                Layout.fillWidth: true
                Layout.fillHeight: true
                verticalAlignment: TextInput.AlignVCenter
                selectByMouse: true
                text: popup.defaultNetUser
                color: popup.fg
                selectionColor: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.35)
                selectedTextColor: popup.fg
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
                clip: true
                onEditingFinished: popup.defaultNetUserChangedReq(text.trim())
                PlainText {
                  visible: netUserInput.text === ""
                  anchors.verticalCenter: parent.verticalCenter
                  text: strings.t("bookmark.userPlaceholder")
                  color: popup.muted
                  font.family: Style.font.family
                  font.pixelSize: Style.font.caption
                }
              }
            }
          }

          Button {
            visible: popup.ztPresent
            text: "ZT API"
            iconText: popup.ztHasToken ? "󰄬" : "󰌋"
            selected: popup.showZtSetup
            bordered: true
            fontSize: Style.font.caption
            iconSize: Style.font.caption
            tooltipText: Model.neutralizeMarkup(strings.t("network.ztApiTooltip"), 80)
            horizontalPadding: Style.space(7)
            verticalPadding: Style.space(3)
            foreground: popup.ztHasToken ? popup.okCol : popup.fg
            accent: popup.ztHasToken ? popup.okCol : popup.accent
            onClicked: {
              popup.showZtSetup = !popup.showZtSetup
              if (!popup.showZtSetup) popup.ztBannerDismissed = true
            }
          }
        }

        // Collapsible ZeroTier Central API token card (stdin-only 0600 storage)
        Rectangle {
          visible: popup.ztSetupVisible
          width: parent.width
          implicitHeight: visible ? ztCol.implicitHeight + Style.space(14) : 0
          radius: popup._cardRadius()
          color: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.08)
          border.width: Style.spacing.hairline
          border.color: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.35)

          Column {
            id: ztCol
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.top: parent.top
            anchors.margins: Style.space(8)
            spacing: Style.space(6)

            RowLayout {
              width: parent.width
              spacing: Style.space(6)
              PlainText {
                text: popup.ztHasToken
                  ? strings.t("network.ztConnected").arg(popup.ztInfo ? (popup.ztInfo.networkCount || 0) : 0)
                  : strings.t("network.ztSetupTitle")
                color: popup.ztHasToken ? popup.okCol : popup.fg
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
                font.bold: true
                Layout.fillWidth: true
              }
              Button {
                text: strings.t("network.openZtPortal")
                iconText: "󰏌"
                fontSize: Style.font.caption
                iconSize: Style.font.caption
                horizontalPadding: Style.space(7)
                verticalPadding: Style.space(2)
                foreground: popup.accent
                onClicked: popup.openZtAccountRequested()
              }
              Button {
                visible: popup.ztHasToken
                text: strings.t("network.forgetToken")
                fontSize: Style.font.caption
                horizontalPadding: Style.space(7)
                verticalPadding: Style.space(2)
                foreground: popup.critCol
                onClicked: {
                  popup.clearZtTokenRequested()
                  popup.showZtSetup = false
                }
              }
              Button {
                iconText: "󰅖"
                iconSize: Style.font.caption
                horizontalPadding: Style.space(4)
                verticalPadding: Style.space(2)
                foreground: popup.muted
                onClicked: {
                  popup.showZtSetup = false
                  popup.ztBannerDismissed = true
                }
              }
            }

            RowLayout {
              width: parent.width
              spacing: Style.space(6)
              Rectangle {
                Layout.fillWidth: true
                implicitHeight: Style.space(28)
                radius: Math.max(2, popup._cardRadius() - 2)
                color: popup.inputBg
                border.width: Style.spacing.hairline
                border.color: ztTokenInput.activeFocus ? popup.accent : popup.cardBorder

                PlainText {
                  visible: ztTokenInput.text === ""
                  anchors.verticalCenter: parent.verticalCenter
                  anchors.left: parent.left
                  anchors.right: parent.right
                  anchors.leftMargin: Style.space(8)
                  anchors.rightMargin: Style.space(8)
                  elide: Text.ElideRight
                  text: strings.t("network.ztTokenPlaceholder")
                  color: Qt.rgba(popup.muted.r, popup.muted.g, popup.muted.b, 0.75)
                  font.family: Style.font.family
                  font.pixelSize: Style.font.caption
                }

                TextInput {
                  id: ztTokenInput
                  anchors.fill: parent
                  leftPadding: Style.space(8)
                  rightPadding: Style.space(8)
                  verticalAlignment: TextInput.AlignVCenter
                  echoMode: TextInput.Password
                  selectByMouse: true
                  activeFocusOnPress: true
                  maximumLength: 256
                  color: popup.fg
                  selectionColor: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.35)
                  selectedTextColor: popup.fg
                  font.family: Style.font.family
                  font.pixelSize: Style.font.caption
                  clip: true
                  Keys.onPressed: function(ev) {
                    var isCtrlV = (ev.key === Qt.Key_V) && (ev.modifiers & Qt.ControlModifier)
                    var isShiftIns = (ev.key === Qt.Key_Insert) && (ev.modifiers & Qt.ShiftModifier)
                    if (isCtrlV || isShiftIns) {
                      var before = ztTokenInput.text
                      ztTokenInput.paste()
                      if (ztTokenInput.text === before) {
                        popup.pasteZtTokenRequested()
                      }
                      ev.accepted = true
                    }
                  }
                  onAccepted: {
                    if (text.trim() !== "") {
                      popup.saveZtTokenRequested(text.trim())
                      text = ""
                      popup.showZtSetup = false
                    }
                  }
                }
              }
              Button {
                text: strings.t("network.pasteToken")
                iconText: "󰅌"
                fontSize: Style.font.caption
                iconSize: Style.font.caption
                bordered: true
                tooltipText: Model.neutralizeMarkup(strings.t("network.pasteTokenTooltip"), 64)
                horizontalPadding: Style.space(8)
                verticalPadding: Style.space(3)
                foreground: popup.fg
                accent: popup.accent
                onClicked: popup.pasteZtTokenRequested()
              }
              Button {
                text: popup.savingZtToken ? "…" : strings.t("action.save")
                fontSize: Style.font.caption
                bordered: true
                horizontalPadding: Style.space(10)
                verticalPadding: Style.space(3)
                foreground: popup.fg
                accent: popup.accent
                onClicked: {
                  if (!popup.savingZtToken && ztTokenInput.text.trim() !== "") {
                    popup.saveZtTokenRequested(ztTokenInput.text.trim())
                    ztTokenInput.text = ""
                    popup.showZtSetup = false
                  }
                }
              }
            }

            PlainText {
              visible: Boolean(popup.ztInfo && popup.ztInfo.error)
              width: parent.width
              elide: Text.ElideRight
              text: popup.ztInfo ? String(popup.ztInfo.error || "") : ""
              color: popup.critCol
              font.family: Style.font.family
              font.pixelSize: Math.max(9, Style.font.caption - 1)
            }
          }
        }

        // Discovered online devices card
        Rectangle {
          width: parent.width
          implicitHeight: Math.min(Style.space(340), Math.max(Style.space(120), netCol.implicitHeight + Style.space(14)))
          radius: popup._cardRadius()
          color: popup.cardBg
          border.width: Style.spacing.hairline
          border.color: popup.cardBorder
          clip: true

          PlainText {
            visible: popup.filteredNetDevices.length === 0
            anchors.centerIn: parent
            width: parent.width - Style.space(28)
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.WordWrap
            text: popup.scanningNetwork
              ? strings.t("network.scanning")
              : strings.t("network.empty")
            color: popup.muted
            font.family: Style.font.family
            font.pixelSize: Style.font.bodySmall
          }

          Flickable {
            id: netFlick
            anchors.fill: parent
            anchors.margins: Style.space(6)
            anchors.rightMargin: netFlick.contentHeight > netFlick.height ? Style.space(11) : Style.space(6)
            contentWidth: width
            contentHeight: netCol.implicitHeight
            clip: true
            interactive: contentHeight > height
            boundsBehavior: Flickable.StopAtBounds

            Column {
              id: netCol
              width: netFlick.width
              spacing: Style.space(4)

              Repeater {
                model: popup.filteredNetDevices
                delegate: Rectangle {
                  id: dCard
                  required property var modelData
                  readonly property bool isHot: dHover.hovered
                  readonly property string srcLabel: Model.networkSourceLabel(modelData.source)
                  readonly property string effectiveUser: Model.resolveDeviceUser(modelData, popup.deviceUsersMap, netUserInput.text.trim() || popup.defaultNetUser)
                  readonly property int effectivePort: Model.resolveDevicePort(modelData, popup.devicePortsMap)

                  width: netCol.width
                  height: Style.space(44)
                  radius: Math.max(2, popup._cardRadius() - 2)
                  color: dHover.hovered
                    ? Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.06)
                    : Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.02)
                  border.width: Style.spacing.hairline
                  border.color: modelData.sshOpen
                    ? Qt.rgba(popup.okCol.r, popup.okCol.g, popup.okCol.b, 0.28)
                    : Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.07)

                  HoverHandler { id: dHover }

                  RowLayout {
                    anchors.fill: parent
                    anchors.leftMargin: Style.space(9)
                    anchors.rightMargin: Style.space(6)
                    spacing: Style.space(7)

                    Rectangle {
                      width: Style.space(8)
                      height: Style.space(8)
                      radius: width / 2
                      color: dCard.modelData.sshOpen ? popup.okCol : popup.warnCol
                      Layout.alignment: Qt.AlignVCenter
                    }

                    Item {
                      Layout.fillWidth: true
                      Layout.fillHeight: true

                      MouseArea {
                        anchors.fill: parent
                        cursorShape: Qt.PointingHandCursor
                        onClicked: popup.connectNetworkDeviceRequested(dCard.modelData, dCard.effectiveUser, dCard.effectivePort, false)
                      }

                      Column {
                        anchors.left: parent.left
                        anchors.right: parent.right
                        anchors.verticalCenter: parent.verticalCenter
                        spacing: Style.space(2)

                        Row {
                          spacing: Style.space(5)
                          width: parent.width

                          PlainText {
                            text: dCard.modelData.matchedAlias
                              ? (dCard.modelData.name !== dCard.modelData.ip && dCard.modelData.name.toLowerCase() !== dCard.modelData.matchedAlias.toLowerCase()
                                ? (dCard.modelData.name + " (" + dCard.modelData.matchedAlias + ")")
                                : dCard.modelData.matchedAlias)
                              : dCard.modelData.name
                            color: popup.fg
                            font.family: Style.font.family
                            font.pixelSize: Style.font.bodySmall
                            font.bold: true
                            anchors.verticalCenter: parent.verticalCenter
                          }

                          Rectangle {
                            radius: Style.space(3)
                            color: dCard.modelData.source === "lan"
                              ? Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.08)
                              : Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.18)
                            implicitWidth: srcTxt.implicitWidth + Style.space(8)
                            implicitHeight: Style.space(15)
                            anchors.verticalCenter: parent.verticalCenter
                            PlainText {
                              id: srcTxt
                              anchors.centerIn: parent
                              text: dCard.srcLabel
                              color: dCard.modelData.source === "lan" ? popup.muted : popup.accent
                              font.family: Style.font.family
                              font.pixelSize: Math.max(8, Style.font.caption - 1)
                              font.bold: true
                            }
                          }

                          Rectangle {
                            visible: Boolean(dCard.modelData.sshOpen)
                            radius: Style.space(3)
                            color: Qt.rgba(popup.okCol.r, popup.okCol.g, popup.okCol.b, 0.16)
                            implicitWidth: sshTxt.implicitWidth + Style.space(8)
                            implicitHeight: Style.space(15)
                            anchors.verticalCenter: parent.verticalCenter
                            PlainText {
                              id: sshTxt
                              anchors.centerIn: parent
                              text: dCard.modelData.latencyMs >= 0 ? ("SSH · " + dCard.modelData.latencyMs + " ms") : "SSH"
                              color: popup.okCol
                              font.family: Style.font.family
                              font.pixelSize: Math.max(8, Style.font.caption - 1)
                              font.bold: true
                            }
                          }
                        }

                        PlainText {
                          width: parent.width
                          elide: Text.ElideRight
                          text: {
                            var m = dCard.modelData
                            var parts = [m.ip + (dCard.effectivePort !== 22 ? (":" + dCard.effectivePort) : "")]
                            if (m.sourceDetail) parts.push(m.sourceDetail)
                            if (!m.sshOpen) parts.push(strings.t("network.noSshPortNum").arg(dCard.effectivePort))
                            return parts.join(" · ")
                          }
                          color: popup.muted
                          font.family: Style.font.family
                          font.pixelSize: Style.font.caption
                        }
                      }
                    }

                    Row {
                      spacing: Style.space(2)
                      Layout.alignment: Qt.AlignVCenter

                      Button {
                        visible: dCard.isHot
                        iconText: "󰆏"
                        iconSize: Style.font.caption
                        tooltipText: Model.neutralizeMarkup(strings.t("network.copyIp").arg(dCard.modelData.ip), 48)
                        horizontalPadding: Style.space(4)
                        verticalPadding: Style.space(3)
                        foreground: popup.muted
                        onClicked: popup.copyTextRequested(dCard.modelData.ip, strings.t("toast.copiedEndpoint").arg(dCard.modelData.ip))
                      }

                      Button {
                        visible: dCard.isHot && !dCard.modelData.matchedAlias
                        iconText: "󰐕"
                        iconSize: Style.font.caption
                        tooltipText: Model.neutralizeMarkup(strings.t("network.saveBookmark"), 64)
                        horizontalPadding: Style.space(4)
                        verticalPadding: Style.space(3)
                        foreground: popup.accent
                        onClicked: popup.saveNetworkBookmarkRequested(dCard.modelData, dCard.effectiveUser, dCard.effectivePort)
                      }

                      Button {
                        text: (dCard.effectiveUser || strings.t("bookmark.userPlaceholder")) + (dCard.effectivePort !== 22 ? (":" + dCard.effectivePort) : "")
                        iconText: "󰀄"
                        fontSize: Style.font.caption
                        iconSize: Style.font.caption
                        tooltipText: Model.neutralizeMarkup(strings.t("network.chooseUserTooltip").arg(dCard.modelData.name), 80)
                        horizontalPadding: Style.space(6)
                        verticalPadding: Style.space(3)
                        foreground: popup.accent
                        onClicked: popup.openConnectAs("network", dCard.modelData, dCard.effectiveUser, dCard.effectivePort)
                      }

                      Button {
                        text: strings.t("action.connect")
                        iconText: "󰆍"
                        fontSize: Style.font.caption
                        iconSize: Style.font.caption
                        horizontalPadding: Style.space(8)
                        verticalPadding: Style.space(3)
                        bordered: true
                        foreground: popup.fg
                        accent: popup.accent
                        onClicked: popup.connectNetworkDeviceRequested(dCard.modelData, dCard.effectiveUser, dCard.effectivePort, false)
                        onRightClicked: popup.openConnectAs("network", dCard.modelData, dCard.effectiveUser, dCard.effectivePort)
                      }
                    }
                  }
                }
              }
            }
          }

          // Subtle scrollbar indicator so users immediately see when more devices lie below
          Rectangle {
            visible: netFlick.contentHeight > netFlick.height
            anchors.right: parent.right
            anchors.rightMargin: Style.space(3)
            y: Style.space(6) + Math.max(0, Math.min(1, netFlick.visibleArea.yPosition)) * (parent.height - Style.space(12))
            width: 3
            height: Math.max(Style.space(22), Math.min(1, netFlick.visibleArea.heightRatio) * (parent.height - Style.space(12)))
            radius: 2
            color: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.55)
          }
        }

        // Network tab footer
        RowLayout {
          width: parent.width
          PlainText {
            text: {
              var total = popup.filteredNetDevices.length
              var sshCnt = 0
              for (var i = 0; i < total; i++) {
                if (popup.filteredNetDevices[i] && popup.filteredNetDevices[i].sshOpen) sshCnt++
              }
              return total > 0
                ? strings.t("network.countSummary").arg(total).arg(sshCnt)
                : strings.t("network.footerNote")
            }
            color: popup.muted
            font.family: Style.font.family
            font.pixelSize: Style.font.caption
            Layout.fillWidth: true
          }
          Button {
            text: popup.scanningNetwork ? strings.t("network.scanningShort") : strings.t("network.scanNow")
            iconText: "󰑐"
            iconSpinning: popup.scanningNetwork
            fontSize: Style.font.caption
            iconSize: Style.font.caption
            bordered: true
            horizontalPadding: Style.space(8)
            verticalPadding: Style.space(2)
            foreground: popup.fg
            accent: popup.accent
            onClicked: popup.scanNetworkRequested()
          }
        }
      }

      // ===================== TAB 3: TUNNELS =====================
      Column {
        visible: popup.activeTab === "tunnels"
        width: parent.width
        spacing: Style.space(7)

        RowLayout {
          width: parent.width
          PlainText {
            text: strings.t("tunnels.subtitle").arg(Model.toArray(popup.activeTunnels).length).arg(popup.mergedTunnels.length)
            color: popup.muted
            font.family: Style.font.family
            font.pixelSize: Style.font.caption
            Layout.fillWidth: true
          }
          Button {
            text: popup.showAddTunnel ? strings.t("action.cancel") : strings.t("tunnels.addNew")
            iconText: popup.showAddTunnel ? "󰅖" : "󰐕"
            fontSize: Style.font.caption
            iconSize: Style.font.caption
            bordered: true
            selected: popup.showAddTunnel
            horizontalPadding: Style.space(9)
            verticalPadding: Style.space(3)
            foreground: popup.fg
            accent: popup.accent
            onClicked: popup.showAddTunnel = !popup.showAddTunnel
          }
        }

        // Collapsible Add Custom Tunnel Form
        Rectangle {
          visible: popup.showAddTunnel
          width: parent.width
          implicitHeight: visible ? tunFormCol.implicitHeight + Style.space(14) : 0
          radius: popup._cardRadius()
          color: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.08)
          border.width: Style.spacing.hairline
          border.color: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.35)

          Column {
            id: tunFormCol
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.top: parent.top
            anchors.margins: Style.space(8)
            spacing: Style.space(6)

            // Mode selector + host quick chips
            RowLayout {
              width: parent.width
              spacing: Style.space(6)

              Row {
                spacing: Style.space(3)
                Repeater {
                  model: [
                    { id: "local",   label: "Local (-L)" },
                    { id: "remote",  label: "Remote (-R)" },
                    { id: "dynamic", label: "SOCKS5 (-D)" }
                  ]
                  delegate: Button {
                    required property var modelData
                    text: modelData.label
                    selected: popup.newTunMode === modelData.id
                    fontSize: Style.font.caption
                    horizontalPadding: Style.space(7)
                    verticalPadding: Style.space(2)
                    foreground: popup.fg
                    accent: popup.accent
                    onClicked: popup.newTunMode = modelData.id
                  }
                }
              }

              Item { Layout.fillWidth: true }

              PlainText {
                text: strings.t("tunnels.batchNote")
                color: popup.muted
                font.family: Style.font.family
                font.pixelSize: Math.max(9, Style.font.caption - 1)
              }
            }

            RowLayout {
              width: parent.width
              spacing: Style.space(6)

              Rectangle {
                Layout.preferredWidth: Style.space(116)
                implicitHeight: Style.space(26)
                radius: Math.max(2, popup._cardRadius() - 2)
                color: popup.inputBg
                border.width: Style.spacing.hairline
                border.color: tunLabelInput.activeFocus ? popup.accent : popup.cardBorder
                TextInput {
                  id: tunLabelInput
                  anchors.fill: parent
                  leftPadding: Style.space(6)
                  rightPadding: Style.space(6)
                  verticalAlignment: TextInput.AlignVCenter
                  selectByMouse: true
                  activeFocusOnPress: true
                  color: popup.fg
                  selectionColor: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.35)
                  selectedTextColor: popup.fg
                  font.family: Style.font.family
                  font.pixelSize: Style.font.caption
                  clip: true
                  PlainText {
                    visible: tunLabelInput.text === ""
                    anchors.verticalCenter: parent.verticalCenter
                    anchors.left: parent.left
                    anchors.leftMargin: Style.space(6)
                    text: strings.t("tunnels.labelPlaceholder")
                    color: popup.muted
                    font.family: Style.font.family
                    font.pixelSize: Style.font.caption
                  }
                }
              }

              Rectangle {
                Layout.fillWidth: true
                implicitHeight: Style.space(26)
                radius: Math.max(2, popup._cardRadius() - 2)
                color: popup.inputBg
                border.width: Style.spacing.hairline
                border.color: tunHostInput.activeFocus ? popup.accent : popup.cardBorder
                TextInput {
                  id: tunHostInput
                  anchors.fill: parent
                  leftPadding: Style.space(6)
                  rightPadding: Style.space(6)
                  verticalAlignment: TextInput.AlignVCenter
                  selectByMouse: true
                  activeFocusOnPress: true
                  color: popup.fg
                  selectionColor: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.35)
                  selectedTextColor: popup.fg
                  font.family: Style.font.family
                  font.pixelSize: Style.font.caption
                  clip: true
                  PlainText {
                    visible: tunHostInput.text === ""
                    anchors.verticalCenter: parent.verticalCenter
                    anchors.left: parent.left
                    anchors.leftMargin: Style.space(6)
                    text: strings.t("tunnels.hostPlaceholder")
                    color: popup.muted
                    font.family: Style.font.family
                    font.pixelSize: Style.font.caption
                  }
                }
              }

              Rectangle {
                Layout.preferredWidth: Style.space(62)
                implicitHeight: Style.space(26)
                radius: Math.max(2, popup._cardRadius() - 2)
                color: popup.inputBg
                border.width: Style.spacing.hairline
                border.color: tunLocalPortInput.activeFocus ? popup.accent : popup.cardBorder
                TextInput {
                  id: tunLocalPortInput
                  anchors.fill: parent
                  leftPadding: Style.space(6)
                  rightPadding: Style.space(6)
                  verticalAlignment: TextInput.AlignVCenter
                  selectByMouse: true
                  activeFocusOnPress: true
                  text: popup.newTunMode === "dynamic" ? "1080" : "8080"
                  color: popup.fg
                  selectionColor: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.35)
                  selectedTextColor: popup.fg
                  font.family: Style.font.family
                  font.pixelSize: Style.font.caption
                  clip: true
                }
              }

              Rectangle {
                visible: popup.newTunMode !== "dynamic"
                Layout.preferredWidth: Style.space(96)
                implicitHeight: Style.space(26)
                radius: Math.max(2, popup._cardRadius() - 2)
                color: popup.inputBg
                border.width: Style.spacing.hairline
                border.color: tunRemoteHostInput.activeFocus ? popup.accent : popup.cardBorder
                TextInput {
                  id: tunRemoteHostInput
                  anchors.fill: parent
                  leftPadding: Style.space(6)
                  rightPadding: Style.space(6)
                  verticalAlignment: TextInput.AlignVCenter
                  selectByMouse: true
                  activeFocusOnPress: true
                  text: "127.0.0.1"
                  color: popup.fg
                  selectionColor: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.35)
                  selectedTextColor: popup.fg
                  font.family: Style.font.family
                  font.pixelSize: Style.font.caption
                  clip: true
                }
              }

              Rectangle {
                visible: popup.newTunMode !== "dynamic"
                Layout.preferredWidth: Style.space(54)
                implicitHeight: Style.space(26)
                radius: Math.max(2, popup._cardRadius() - 2)
                color: popup.inputBg
                border.width: Style.spacing.hairline
                border.color: tunRemotePortInput.activeFocus ? popup.accent : popup.cardBorder
                TextInput {
                  id: tunRemotePortInput
                  anchors.fill: parent
                  leftPadding: Style.space(6)
                  rightPadding: Style.space(6)
                  verticalAlignment: TextInput.AlignVCenter
                  selectByMouse: true
                  activeFocusOnPress: true
                  text: "8080"
                  color: popup.fg
                  selectionColor: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.35)
                  selectedTextColor: popup.fg
                  font.family: Style.font.family
                  font.pixelSize: Style.font.caption
                  clip: true
                }
              }

              Button {
                text: strings.t("action.save")
                fontSize: Style.font.caption
                bordered: true
                horizontalPadding: Style.space(9)
                verticalPadding: Style.space(3)
                foreground: popup.fg
                accent: popup.accent
                onClicked: {
                  popup.addTunnelRequested({
                    label: tunLabelInput.text.trim(),
                    host: tunHostInput.text.trim(),
                    mode: popup.newTunMode,
                    localPort: Number(tunLocalPortInput.text) || 0,
                    remoteHost: tunRemoteHostInput.text.trim() || "127.0.0.1",
                    remotePort: Number(tunRemotePortInput.text) || 0
                  })
                  tunLabelInput.text = ""
                  tunHostInput.text = ""
                  popup.showAddTunnel = false
                }
              }
            }
          }
        }

        // Tunnels list card
        Rectangle {
          width: parent.width
          implicitHeight: Math.min(Style.space(290), Math.max(Style.space(126), tunnelsCol.implicitHeight + Style.space(14)))
          radius: popup._cardRadius()
          color: popup.cardBg
          border.width: Style.spacing.hairline
          border.color: popup.cardBorder

          PlainText {
            visible: popup.mergedTunnels.length === 0
            anchors.centerIn: parent
            width: parent.width - Style.space(28)
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.WordWrap
            text: strings.t("tunnels.empty")
            color: popup.muted
            font.family: Style.font.family
            font.pixelSize: Style.font.bodySmall
          }

          Column {
            id: tunnelsCol
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.top: parent.top
            anchors.margins: Style.space(6)
            spacing: Style.space(4)

            Repeater {
              model: popup.mergedTunnels.slice(0, 7)
              delegate: Rectangle {
                id: tRow
                required property var modelData
                readonly property bool isBusy: popup.startingTunnelId === modelData.id

                width: tunnelsCol.width
                height: Style.space(44)
                radius: Math.max(2, popup._cardRadius() - 2)
                color: modelData.running
                  ? Qt.rgba(popup.okCol.r, popup.okCol.g, popup.okCol.b, 0.08)
                  : Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.02)
                border.width: Style.spacing.hairline
                border.color: modelData.running
                  ? Qt.rgba(popup.okCol.r, popup.okCol.g, popup.okCol.b, 0.42)
                  : Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.07)

                RowLayout {
                  anchors.fill: parent
                  anchors.leftMargin: Style.space(9)
                  anchors.rightMargin: Style.space(6)
                  spacing: Style.space(8)

                  Rectangle {
                    width: Style.space(8)
                    height: Style.space(8)
                    radius: width / 2
                    color: tRow.modelData.running ? popup.okCol : Qt.rgba(popup.muted.r, popup.muted.g, popup.muted.b, 0.45)
                    Layout.alignment: Qt.AlignVCenter
                  }

                  Column {
                    Layout.fillWidth: true
                    Layout.alignment: Qt.AlignVCenter
                    spacing: Style.space(1)

                    Row {
                      spacing: Style.space(6)
                      PlainText {
                        text: tRow.modelData.label
                        color: popup.fg
                        font.family: Style.font.family
                        font.pixelSize: Style.font.bodySmall
                        font.bold: true
                      }
                      Rectangle {
                        visible: tRow.modelData.running
                        radius: Style.space(3)
                        color: Qt.rgba(popup.okCol.r, popup.okCol.g, popup.okCol.b, 0.18)
                        implicitWidth: upTxt.implicitWidth + Style.space(8)
                        implicitHeight: Style.space(15)
                        anchors.verticalCenter: parent.verticalCenter
                        PlainText {
                          id: upTxt
                          anchors.centerIn: parent
                          text: strings.t("tunnels.liveBadge").arg(Model.formatUptime(tRow.modelData.uptimeSec))
                          color: popup.okCol
                          font.family: Style.font.family
                          font.pixelSize: Math.max(8, Style.font.caption - 1)
                          font.bold: true
                        }
                      }
                    }

                    PlainText {
                      width: parent.width
                      elide: Text.ElideRight
                      text: tRow.modelData.specText + " · " + tRow.modelData.host
                      color: popup.muted
                      font.family: Style.font.family
                      font.pixelSize: Style.font.caption
                    }
                  }

                  Row {
                    spacing: Style.space(3)
                    Layout.alignment: Qt.AlignVCenter

                    Button {
                      visible: tRow.modelData.running && tRow.modelData.mode === "local" && tRow.modelData.localPort >= 1024
                      iconText: "󰖟"
                      iconSize: Style.font.caption
                      tooltipText: Model.neutralizeMarkup("http://127.0.0.1:" + tRow.modelData.localPort, 48)
                      horizontalPadding: Style.space(5)
                      verticalPadding: Style.space(3)
                      foreground: popup.accent
                      onClicked: popup.openTunnelUrlRequested(tRow.modelData.localPort)
                    }

                    Button {
                      visible: tRow.modelData.running && tRow.modelData.localPort > 0
                      iconText: "󰆏"
                      iconSize: Style.font.caption
                      tooltipText: Model.neutralizeMarkup(strings.t("tunnels.copyEndpoint").arg(tRow.modelData.localPort), 64)
                      horizontalPadding: Style.space(5)
                      verticalPadding: Style.space(3)
                      foreground: popup.muted
                      onClicked: {
                        var ep = tRow.modelData.mode === "dynamic"
                          ? ("socks5://127.0.0.1:" + tRow.modelData.localPort)
                          : ("http://127.0.0.1:" + tRow.modelData.localPort)
                        popup.copyTextRequested(ep, strings.t("toast.copiedEndpoint").arg(ep))
                      }
                    }

                    Button {
                      visible: !tRow.modelData.running && tRow.modelData.source === "custom"
                      iconText: "󰅖"
                      iconSize: Style.font.caption
                      tooltipText: Model.neutralizeMarkup(strings.t("action.removeTunnel"), 48)
                      horizontalPadding: Style.space(4)
                      verticalPadding: Style.space(3)
                      foreground: popup.critCol
                      onClicked: popup.removeTunnelRequested(tRow.modelData.id)
                    }

                    Button {
                      text: tRow.modelData.running ? strings.t("action.stop") : (tRow.isBusy ? "…" : strings.t("action.start"))
                      iconText: tRow.modelData.running ? "󰓛" : "󰐊"
                      fontSize: Style.font.caption
                      iconSize: Style.font.caption
                      bordered: true
                      horizontalPadding: Style.space(8)
                      verticalPadding: Style.space(3)
                      foreground: tRow.modelData.running ? popup.critCol : popup.fg
                      accent: tRow.modelData.running ? popup.critCol : popup.accent
                      onClicked: {
                        if (tRow.modelData.running) {
                          popup.stopTunnelRequested(tRow.modelData.pid, tRow.modelData.startTime, tRow.modelData.label)
                        } else if (!tRow.isBusy) {
                          popup.startTunnelRequested(tRow.modelData)
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        }
      }

      // ===================== TAB 3: DOCTOR & AGENT =====================
      Column {
        visible: popup.activeTab === "doctor"
        width: parent.width
        spacing: Style.space(7)

        // SSH Agent Status Card
        Rectangle {
          width: parent.width
          implicitHeight: agentCol.implicitHeight + Style.space(14)
          radius: popup._cardRadius()
          color: popup.cardBg
          border.width: Style.spacing.hairline
          border.color: popup.cardBorder

          Column {
            id: agentCol
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.top: parent.top
            anchors.margins: Style.space(8)
            spacing: Style.space(5)

            RowLayout {
              width: parent.width
              PlainText {
                text: strings.t("doctor.agentTitle")
                color: popup.accent
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
                font.bold: true
                Layout.fillWidth: true
              }
              Rectangle {
                radius: Style.space(3)
                color: popup.agentKeyCount > 0
                  ? Qt.rgba(popup.okCol.r, popup.okCol.g, popup.okCol.b, 0.16)
                  : Qt.rgba(popup.warnCol.r, popup.warnCol.g, popup.warnCol.b, 0.16)
                implicitWidth: agStatTxt.implicitWidth + Style.space(10)
                implicitHeight: Style.space(17)
                PlainText {
                  id: agStatTxt
                  anchors.centerIn: parent
                  text: popup.agentKeyCount > 0
                    ? strings.t("doctor.agentKeys").arg(popup.agentKeyCount)
                    : strings.t("doctor.agentEmpty")
                  color: popup.agentKeyCount > 0 ? popup.okCol : popup.warnCol
                  font.family: Style.font.family
                  font.pixelSize: Math.max(9, Style.font.caption - 1)
                  font.bold: true
                }
              }
            }

            Repeater {
              model: popup.agentInfo ? Model.toArray(popup.agentInfo.keys).slice(0, 3) : []
              delegate: RowLayout {
                required property var modelData
                width: agentCol.width
                spacing: Style.space(6)
                PlainText {
                  text: "󰌋"
                  color: popup.accent
                  font.family: Style.font.family
                  font.pixelSize: Style.font.caption
                }
                PlainText {
                  text: modelData.type
                  color: popup.fg
                  font.family: Style.font.family
                  font.pixelSize: Style.font.caption
                  font.bold: true
                }
                PlainText {
                  text: modelData.comment
                  color: popup.fg
                  font.family: Style.font.family
                  font.pixelSize: Style.font.caption
                  elide: Text.ElideRight
                  Layout.fillWidth: true
                }
                PlainText {
                  text: Model.truncateText(modelData.fingerprint, 22)
                  color: popup.muted
                  font.family: Style.font.family
                  font.pixelSize: Math.max(9, Style.font.caption - 1)
                }
              }
            }

            // Config lint summary line or warnings
            Rectangle {
              width: parent.width
              implicitHeight: lintCol.implicitHeight + Style.space(8)
              radius: Math.max(2, popup._cardRadius() - 2)
              color: Model.toArray(popup.lintItems).length > 0
                ? Qt.rgba(popup.warnCol.r, popup.warnCol.g, popup.warnCol.b, 0.10)
                : Qt.rgba(popup.okCol.r, popup.okCol.g, popup.okCol.b, 0.08)

              Column {
                id: lintCol
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.verticalCenter: parent.verticalCenter
                anchors.margins: Style.space(6)
                spacing: Style.space(3)

                PlainText {
                  visible: Model.toArray(popup.lintItems).length === 0
                  text: "󰄬  " + strings.t("doctor.lintClean")
                  color: popup.okCol
                  font.family: Style.font.family
                  font.pixelSize: Style.font.caption
                }

                Repeater {
                  model: Model.toArray(popup.lintItems).slice(0, 3)
                  delegate: PlainText {
                    required property var modelData
                    width: lintCol.width
                    elide: Text.ElideRight
                    text: "󰀦  " + modelData.message
                    color: modelData.severity === "crit" ? popup.critCol : popup.warnCol
                    font.family: Style.font.family
                    font.pixelSize: Style.font.caption
                  }
                }
              }
            }
          }
        }

        // Per-Host Connection Doctor Card
        Rectangle {
          width: parent.width
          implicitHeight: docCol.implicitHeight + Style.space(14)
          radius: popup._cardRadius()
          color: popup.cardBg
          border.width: Style.spacing.hairline
          border.color: popup.cardBorder

          Column {
            id: docCol
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.top: parent.top
            anchors.margins: Style.space(8)
            spacing: Style.space(6)

            RowLayout {
              width: parent.width
              PlainText {
                text: strings.t("doctor.hostCheckTitle")
                color: popup.accent
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
                font.bold: true
                Layout.fillWidth: true
              }
              PlainText {
                text: strings.t("doctor.zeroPasswordTag")
                color: popup.muted
                font.family: Style.font.family
                font.pixelSize: Math.max(9, Style.font.caption - 1)
              }
            }

            // Quick host selector chips
            Flow {
              width: parent.width
              spacing: Style.space(4)
              Repeater {
                model: Model.toArray(popup.hosts).slice(0, 6)
                delegate: Button {
                  required property var modelData
                  text: modelData.alias
                  selected: popup.doctorTarget === modelData.alias || (popup.doctorResult && popup.doctorResult.target === modelData.alias)
                  fontSize: Style.font.caption
                  horizontalPadding: Style.space(8)
                  verticalPadding: Style.space(2)
                  bordered: true
                  foreground: popup.fg
                  accent: popup.accent
                  onClicked: popup.diagnoseRequested(modelData)
                }
              }
            }

            PlainText {
              visible: popup.runningDoctor
              text: strings.t("doctor.running").arg(popup.doctorTarget)
              color: popup.accent
              font.family: Style.font.family
              font.pixelSize: Style.font.caption
            }

            PlainText {
              visible: !popup.runningDoctor && popup.doctorResult === null
              text: strings.t("doctor.pickHostHint")
              color: popup.muted
              font.family: Style.font.family
              font.pixelSize: Style.font.caption
            }

            // Diagnosis output card
            Rectangle {
              visible: !popup.runningDoctor && popup.doctorResult !== null
              width: parent.width
              implicitHeight: visible ? docResCol.implicitHeight + Style.space(12) : 0
              radius: Math.max(2, popup._cardRadius() - 2)
              color: (popup.doctorResult && popup.doctorResult.auth && popup.doctorResult.auth.ok)
                ? Qt.rgba(popup.okCol.r, popup.okCol.g, popup.okCol.b, 0.10)
                : Qt.rgba(popup.critCol.r, popup.critCol.g, popup.critCol.b, 0.10)
              border.width: Style.spacing.hairline
              border.color: (popup.doctorResult && popup.doctorResult.auth && popup.doctorResult.auth.ok)
                ? Qt.rgba(popup.okCol.r, popup.okCol.g, popup.okCol.b, 0.40)
                : Qt.rgba(popup.critCol.r, popup.critCol.g, popup.critCol.b, 0.45)

              Column {
                id: docResCol
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.top: parent.top
                anchors.margins: Style.space(6)
                spacing: Style.space(3)

                RowLayout {
                  width: parent.width
                  PlainText {
                    text: {
                      var r = popup.doctorResult
                      if (!r || !r.auth) return ""
                      return (r.auth.ok ? "󰄬  " : "󰀦  ") + r.target + " — " + (r.auth.ok ? strings.t("doctor.authOk") : strings.t("doctor.authFailed"))
                    }
                    color: (popup.doctorResult && popup.doctorResult.auth && popup.doctorResult.auth.ok) ? popup.okCol : popup.critCol
                    font.family: Style.font.family
                    font.pixelSize: Style.font.caption
                    font.bold: true
                    Layout.fillWidth: true
                  }
                  PlainText {
                    text: {
                      var r = popup.doctorResult
                      if (!r || !r.banner) return ""
                      return r.banner.latencyMs >= 0 ? (r.banner.latencyMs + " ms") : ""
                    }
                    color: popup.muted
                    font.family: Style.font.family
                    font.pixelSize: Style.font.caption
                  }
                }

                PlainText {
                  width: parent.width
                  wrapMode: Text.WordWrap
                  text: (popup.doctorResult && popup.doctorResult.auth) ? popup.doctorResult.auth.message : ""
                  color: popup.fg
                  font.family: Style.font.family
                  font.pixelSize: Style.font.caption
                }

                RowLayout {
                  width: parent.width
                  spacing: Style.space(6)

                  PlainText {
                    Layout.fillWidth: true
                    elide: Text.ElideRight
                    text: {
                      var r = popup.doctorResult
                      if (!r || !r.effective) return ""
                      var e = r.effective
                      var s = (e.user ? e.user + "@" : "") + e.hostname + ":" + e.port
                      if (e.proxyJump) s += " · jump " + e.proxyJump
                      if (r.banner && r.banner.banner) s += " · " + r.banner.banner
                      return s
                    }
                    color: popup.muted
                    font.family: Style.font.family
                    font.pixelSize: Math.max(9, Style.font.caption - 1)
                  }

                  Button {
                    visible: Boolean(
                      popup.doctorResult &&
                      popup.doctorResult.auth &&
                      !popup.doctorResult.auth.ok &&
                      (popup.doctorResult.auth.code === "permission_denied" || popup.doctorResult.auth.code === "key_not_loaded") &&
                      (!popup.toolsInfo || popup.toolsInfo.sshCopyId !== false)
                    )
                    text: strings.t("action.installKey")
                    iconText: "󰌋"
                    fontSize: Math.max(9, Style.font.caption - 1)
                    iconSize: Math.max(9, Style.font.caption - 1)
                    bordered: true
                    tooltipText: Model.neutralizeMarkup(strings.t("action.installKeyTooltip"), 80)
                    horizontalPadding: Style.space(7)
                    verticalPadding: Style.space(2)
                    foreground: popup.accent
                    accent: popup.accent
                    onClicked: popup.installKeyRequested("doctor", popup.doctorResult, "", 0)
                  }
                }
              }
            }
          }
        }

        // Active Local SSH Sessions & Tunnels (from /proc) with 2-click Disconnect
        Rectangle {
          width: parent.width
          implicitHeight: sessCol.implicitHeight + Style.space(14)
          radius: popup._cardRadius()
          color: popup.cardBg
          border.width: Style.spacing.hairline
          border.color: popup.cardBorder

          Column {
            id: sessCol
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.top: parent.top
            anchors.margins: Style.space(8)
            spacing: Style.space(4)

            RowLayout {
              width: parent.width
              PlainText {
                text: strings.t("doctor.sessionsTitle").arg(popup.allLiveItems.length)
                color: popup.accent
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
                font.bold: true
                Layout.fillWidth: true
              }
              PlainText {
                text: strings.t("doctor.sessionsSource")
                color: popup.muted
                font.family: Style.font.family
                font.pixelSize: Math.max(9, Style.font.caption - 1)
              }
            }

            PlainText {
              visible: popup.allLiveItems.length === 0
              text: strings.t("doctor.noSessions")
              color: popup.muted
              font.family: Style.font.family
              font.pixelSize: Style.font.caption
            }

            Repeater {
              model: popup.allLiveItems.slice(0, 4)
              delegate: RowLayout {
                id: sRow
                required property var modelData
                readonly property bool isArmed: popup.armedDisconnectPid === modelData.pid
                width: sessCol.width
                spacing: Style.space(6)

                Rectangle {
                  width: Style.space(6)
                  height: Style.space(6)
                  radius: width / 2
                  color: popup.okCol
                }
                PlainText {
                  text: (sRow.modelData.kind === "tunnel" ? "[tun] " : "[ssh] ") + sRow.modelData.target
                  color: popup.fg
                  font.family: Style.font.family
                  font.pixelSize: Style.font.caption
                  font.bold: true
                }
                PlainText {
                  text: "#" + sRow.modelData.pid + " · " + Model.formatUptime(sRow.modelData.uptimeSec)
                  color: popup.muted
                  font.family: Style.font.family
                  font.pixelSize: Style.font.caption
                  Layout.fillWidth: true
                }
                Button {
                  text: sRow.isArmed ? strings.t("action.confirmDisconnect") : strings.t("action.disconnect")
                  fontSize: Style.font.caption
                  bordered: true
                  horizontalPadding: Style.space(8)
                  verticalPadding: Style.space(2)
                  foreground: sRow.isArmed ? popup.critCol : popup.muted
                  accent: popup.critCol
                  onClicked: {
                    if (sRow.isArmed) {
                      popup.armedDisconnectPid = 0
                      disconnectArmTimer.stop()
                      popup.disconnectSessionRequested(sRow.modelData.pid, sRow.modelData.startTime, sRow.modelData.target)
                    } else {
                      popup.armedDisconnectPid = sRow.modelData.pid
                      disconnectArmTimer.restart()
                    }
                  }
                }
              }
            }
          }
        }
      }

      // ===================== TRANSIENT TOAST =====================
      Rectangle {
        visible: popup.toastText !== ""
        width: parent.width
        implicitHeight: visible ? Style.space(26) : 0
        radius: Math.max(1, popup._cardRadius() - 1)
        color: popup.toastIsError
          ? Qt.rgba(popup.critCol.r, popup.critCol.g, popup.critCol.b, 0.16)
          : Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.16)
        border.width: Style.spacing.hairline
        border.color: popup.toastIsError
          ? Qt.rgba(popup.critCol.r, popup.critCol.g, popup.critCol.b, 0.50)
          : Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.45)

        PlainText {
          anchors.centerIn: parent
          text: (popup.toastIsError ? "󰀦  " : "󰄬  ") + popup.toastText
          color: popup.fg
          font.family: Style.font.family
          font.pixelSize: Style.font.caption
        }
      }
    }
  }
}
