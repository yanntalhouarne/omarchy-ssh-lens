import QtQuick

// Procedural monochrome SSHLens emblem (rounded terminal frame with >_ prompt)
// rendered cleanly at native DPR following the active Omarchy theme.
Canvas {
  id: icon

  property color iconColor: "#d8dee9"

  implicitWidth: 16
  implicitHeight: 16
  antialiasing: true
  renderStrategy: Canvas.Cooperative

  onIconColorChanged: requestPaint()
  onWidthChanged: requestPaint()
  onHeightChanged: requestPaint()

  onPaint: {
    var ctx = getContext("2d")
    ctx.reset()
    ctx.clearRect(0, 0, width, height)

    var s = Math.min(width, height)
    if (s <= 4) return

    var ox = (width - s) * 0.5
    var oy = (height - s) * 0.5
    var stroke = Math.max(1.15, s * 0.095)
    var pad = stroke * 0.75
    var rx = ox + pad
    var ry = oy + pad + s * 0.05
    var rw = s - pad * 2
    var rh = s - pad * 2 - s * 0.10
    var rad = Math.max(2.0, s * 0.19)

    ctx.save()

    // Soft monochrome fill inside frame
    ctx.fillStyle = Qt.rgba(iconColor.r, iconColor.g, iconColor.b, 0.12)
    ctx.strokeStyle = iconColor
    ctx.lineWidth = stroke
    ctx.lineJoin = "round"
    ctx.lineCap = "round"

    ctx.beginPath()
    ctx.moveTo(rx + rad, ry)
    ctx.lineTo(rx + rw - rad, ry)
    ctx.quadraticCurveTo(rx + rw, ry, rx + rw, ry + rad)
    ctx.lineTo(rx + rw, ry + rh - rad)
    ctx.quadraticCurveTo(rx + rw, ry + rh, rx + rw - rad, ry + rh)
    ctx.lineTo(rx + rad, ry + rh)
    ctx.quadraticCurveTo(rx, ry + rh, rx, ry + rh - rad)
    ctx.lineTo(rx, ry + rad)
    ctx.quadraticCurveTo(rx, ry, rx + rad, ry)
    ctx.closePath()
    ctx.fill()
    ctx.stroke()

    // Crisp `>` chevron on left
    ctx.beginPath()
    ctx.moveTo(ox + s * 0.28, oy + s * 0.36)
    ctx.lineTo(ox + s * 0.45, oy + s * 0.50)
    ctx.lineTo(ox + s * 0.28, oy + s * 0.64)
    ctx.stroke()

    // Crisp `_` cursor on right
    ctx.beginPath()
    ctx.moveTo(ox + s * 0.53, oy + s * 0.64)
    ctx.lineTo(ox + s * 0.73, oy + s * 0.64)
    ctx.stroke()

    ctx.restore()
  }
}
