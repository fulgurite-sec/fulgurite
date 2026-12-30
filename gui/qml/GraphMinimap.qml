// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import com.fulgurite.gui

Rectangle {
    id: minimap

    required property ThemeBridge theme
    required property string blocksJson
    required property real boundsWidth
    required property real boundsHeight
    required property real viewportWidth
    required property real viewportHeight
    required property real panX
    required property real panY
    required property real zoom

    signal panToWorld(real worldX, real worldY)
    signal zoomInRequested()
    signal zoomOutRequested()
    signal zoomResetRequested()
    signal fitRequested()

    width: 214
    height: 156
    radius: Theme.radiusLg
    color: theme.bgElevated
    border.color: theme.borderStrong
    border.width: 1
    opacity: 0.95

    readonly property real mapPad: 8
    readonly property real mapAreaW: Math.max(1, mapContainer.width - mapPad * 2)
    readonly property real mapAreaH: Math.max(1, mapContainer.height - mapPad * 2)
    readonly property real safeBoundsW: Math.max(1, boundsWidth)
    readonly property real safeBoundsH: Math.max(1, boundsHeight)
    readonly property real mapScale: Math.min(mapAreaW / safeBoundsW, mapAreaH / safeBoundsH)
    readonly property real mapOffX: mapPad + (mapAreaW - safeBoundsW * mapScale) * 0.5
    readonly property real mapOffY: mapPad + (mapAreaH - safeBoundsH * mapScale) * 0.5

    onBlocksJsonChanged: blockCanvas.requestPaint()

    Connections {
        target: minimap.theme
        function onPaletteChanged() {
            blockCanvas.requestPaint()
        }
    }

    ColumnLayout {
        anchors.fill: parent
        anchors.margins: 6
        spacing: 4

        Rectangle {
            id: mapContainer
            Layout.fillWidth: true
            Layout.fillHeight: true
            radius: Theme.radiusSm
            color: theme.bgCanvas
            border.color: theme.borderSubtle
            border.width: 1
            clip: true

            Canvas {
                id: blockCanvas
                anchors.fill: parent
                onWidthChanged: requestPaint()
                onHeightChanged: requestPaint()

                onPaint: {
                    var ctx = getContext("2d")
                    ctx.clearRect(0, 0, width, height)
                    if (!minimap.blocksJson || minimap.blocksJson.length < 2) {
                        return
                    }
                    var list = []
                    try {
                        list = JSON.parse(minimap.blocksJson)
                    } catch (e) {
                        return
                    }
                    var sc = minimap.mapScale
                    var ox = minimap.mapOffX
                    var oy = minimap.mapOffY
                    for (var i = 0; i < list.length; ++i) {
                        var b = list[i]
                        var bx = ox + b[0] * sc
                        var by = oy + b[1] * sc
                        var bw = Math.max(3, b[2] * sc)
                        var bh = Math.max(2, b[3] * sc)
                        var flag = b[4]
                        if (flag === 1) {
                            ctx.fillStyle = minimap.theme.accent
                        } else if (flag === 3) {
                            ctx.fillStyle = minimap.theme.confLow
                        } else if (flag === 2) {
                            ctx.fillStyle = minimap.theme.graphEdgeUncond
                        } else {
                            ctx.fillStyle = minimap.theme.borderStrong
                        }
                        ctx.fillRect(bx, by, bw, bh)
                    }
                }
            }

            // Live viewport rectangle (updates smoothly without repainting Canvas)
            Rectangle {
                visible: minimap.boundsWidth > 0 && minimap.boundsHeight > 0 && minimap.zoom > 0
                x: minimap.mapOffX + (-minimap.panX / minimap.zoom) * minimap.mapScale
                y: minimap.mapOffY + (-minimap.panY / minimap.zoom) * minimap.mapScale
                width: Math.max(12, (minimap.viewportWidth / minimap.zoom) * minimap.mapScale)
                height: Math.max(10, (minimap.viewportHeight / minimap.zoom) * minimap.mapScale)
                color: "transparent"
                border.color: minimap.theme.accent
                border.width: 1.5
                radius: 2
            }

            MouseArea {
                anchors.fill: parent
                cursorShape: Qt.PointingHandCursor

                function jumpToMouse(mx, my) {
                    if (minimap.mapScale <= 0) return
                    var wx = (mx - minimap.mapOffX) / minimap.mapScale
                    var wy = (my - minimap.mapOffY) / minimap.mapScale
                    minimap.panToWorld(wx, wy)
                }

                onPressed: function(mouse) { jumpToMouse(mouse.x, mouse.y) }
                onPositionChanged: function(mouse) {
                    if (pressed) jumpToMouse(mouse.x, mouse.y)
                }
            }
        }

        // Zoom controls bar: -  100%  +  Fit
        RowLayout {
            Layout.fillWidth: true
            spacing: 4

            Button {
                text: "-"
                implicitWidth: 26
                implicitHeight: 22
                onClicked: minimap.zoomOutRequested()
                background: Rectangle {
                    color: parent.hovered ? theme.bgHover : theme.bgSurface
                    border.color: theme.borderSubtle
                    border.width: 1
                    radius: Theme.radiusSm
                }
                contentItem: Text {
                    text: parent.text
                    font.family: Theme.fontMono
                    font.pixelSize: 12
                    color: theme.textPrimary
                    horizontalAlignment: Text.AlignHCenter
                    verticalAlignment: Text.AlignVCenter
                }
            }

            Button {
                Layout.fillWidth: true
                text: Math.round(minimap.zoom * 100) + "%"
                implicitHeight: 22
                onClicked: minimap.zoomResetRequested()
                background: Rectangle {
                    color: parent.hovered ? theme.bgHover : theme.bgSurface
                    border.color: theme.borderSubtle
                    border.width: 1
                    radius: Theme.radiusSm
                }
                contentItem: Text {
                    text: parent.text
                    font.family: Theme.fontMono
                    font.pixelSize: 10
                    color: theme.textSecondary
                    horizontalAlignment: Text.AlignHCenter
                    verticalAlignment: Text.AlignVCenter
                }
            }

            Button {
                text: "+"
                implicitWidth: 26
                implicitHeight: 22
                onClicked: minimap.zoomInRequested()
                background: Rectangle {
                    color: parent.hovered ? theme.bgHover : theme.bgSurface
                    border.color: theme.borderSubtle
                    border.width: 1
                    radius: Theme.radiusSm
                }
                contentItem: Text {
                    text: parent.text
                    font.family: Theme.fontMono
                    font.pixelSize: 12
                    color: theme.textPrimary
                    horizontalAlignment: Text.AlignHCenter
                    verticalAlignment: Text.AlignVCenter
                }
            }

            Button {
                text: "Fit"
                implicitWidth: 38
                implicitHeight: 22
                onClicked: minimap.fitRequested()
                background: Rectangle {
                    color: parent.hovered ? theme.bgHover : theme.bgSurface
                    border.color: theme.borderSubtle
                    border.width: 1
                    radius: Theme.radiusSm
                }
                contentItem: Text {
                    text: parent.text
                    font.family: Theme.fontUi
                    font.pixelSize: 10
                    font.weight: Font.DemiBold
                    color: theme.textPrimary
                    horizontalAlignment: Text.AlignHCenter
                    verticalAlignment: Text.AlignVCenter
                }
            }
        }
    }
}
