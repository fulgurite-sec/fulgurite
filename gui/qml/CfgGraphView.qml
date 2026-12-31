// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import QtQuick.Shapes
import com.fulgurite.gui

Rectangle {
    id: view

    required property ThemeBridge theme
    required property AppController controller
    required property GraphNodeListModel graphModel
    required property GraphStubListModel stubModel

    property real zoom: 1.0
    property real panX: 24.0
    property real panY: 24.0
    property string lastFittedEntry: ""
    property bool pendingInitialFrame: false
    readonly property int renderedBlockCount: blockRepeater.count

    function firstCardWidth() {
        var it = blockRepeater.itemAt(0)
        return it ? it.width : 0
    }

    color: theme.bgCanvas
    clip: true

    onVisibleChanged: {
        if (visible && pendingInitialFrame) {
            initialFrame()
        }
    }

    function fitToView() {
        if (graphModel.boundsWidth <= 0 || graphModel.boundsHeight <= 0) {
            view.zoom = 1.0
            view.panX = 24.0
            view.panY = 24.0
            return
        }
        var vw = Math.max(120, canvasViewport.width - 48)
        var vh = Math.max(120, canvasViewport.height - 48)
        var sx = vw / graphModel.boundsWidth
        var sy = vh / graphModel.boundsHeight
        var targetZoom = Math.max(0.03, Math.min(1.05, Math.min(sx, sy)))
        view.zoom = targetZoom
        view.panX = (canvasViewport.width - graphModel.boundsWidth * targetZoom) * 0.5
        view.panY = (canvasViewport.height - graphModel.boundsHeight * targetZoom) * 0.5
    }

    function focusSelectedBlock(preferredZoom) {
        var bx = graphModel.selectedBlockX()
        var by = graphModel.selectedBlockY()
        var bw = graphModel.selectedBlockWidth()
        var z = Math.max(0.03, Math.min(2.5, preferredZoom))
        view.zoom = z
        view.panX = canvasViewport.width * 0.5 - (bx + bw * 0.5) * z
        view.panY = canvasViewport.height * 0.22 - by * z
    }

    function initialFrame() {
        if (graphModel.boundsWidth <= 0 || graphModel.boundsHeight <= 0) {
            view.pendingInitialFrame = false
            view.fitToView()
            return
        }
        if (!view.visible || canvasViewport.width < 40 || canvasViewport.height < 40) {
            view.pendingInitialFrame = true
            return
        }
        view.pendingInitialFrame = false
        var vw = Math.max(120, canvasViewport.width - 48)
        var vh = Math.max(120, canvasViewport.height - 48)
        var fitZoom = Math.min(vw / graphModel.boundsWidth, vh / graphModel.boundsHeight)
        if (fitZoom >= 0.45) {
            view.fitToView()
        } else {
            view.focusSelectedBlock(0.85)
        }
    }

    function zoomBy(factor, anchorX, anchorY) {
        var oldZoom = view.zoom
        var nextZoom = Math.max(0.03, Math.min(2.5, oldZoom * factor))
        if (Math.abs(nextZoom - oldZoom) < 0.0001) return
        var wx = (anchorX - view.panX) / oldZoom
        var wy = (anchorY - view.panY) / oldZoom
        view.zoom = nextZoom
        view.panX = anchorX - wx * nextZoom
        view.panY = anchorY - wy * nextZoom
    }

    function panToWorldCenter(wx, wy) {
        view.panX = canvasViewport.width * 0.5 - wx * view.zoom
        view.panY = canvasViewport.height * 0.5 - wy * view.zoom
    }

    function resetZoom100() {
        var cx = canvasViewport.width * 0.5
        var cy = canvasViewport.height * 0.5
        var wx = (cx - view.panX) / view.zoom
        var wy = (cy - view.panY) / view.zoom
        view.zoom = 1.0
        view.panX = cx - wx
        view.panY = cy - wy
    }

    Connections {
        target: view.graphModel
        function onGraphReloaded() {
            if (view.lastFittedEntry !== view.graphModel.functionEntryHex || view.graphModel.rowTotal > 0) {
                view.lastFittedEntry = view.graphModel.functionEntryHex
                view.initialFrame()
            }
        }
    }

    Connections {
        target: view.theme
        function onPaletteChanged() {
            gridCanvas.requestPaint()
        }
    }

    ColumnLayout {
        anchors.fill: parent
        spacing: 0

        // Top Graph Toolbar
        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: 36
            color: theme.bgElevated

            RowLayout {
                anchors.fill: parent
                anchors.leftMargin: 12
                anchors.rightMargin: 12
                spacing: 10

                Text {
                    text: graphModel.functionName.length > 0 ? graphModel.functionName : "CFG Graph"
                    font.family: Theme.fontMono
                    font.pixelSize: 12
                    font.weight: Font.DemiBold
                    color: theme.textPrimary
                    elide: Text.ElideRight
                }

                Text {
                    visible: graphModel.functionEntryHex.length > 0
                    text: graphModel.functionEntryHex
                    font.family: Theme.fontMono
                    font.pixelSize: 11
                    color: theme.syntaxAddr
                }

                Text {
                    visible: graphModel.totalBlocks > 0
                    text: graphModel.shownBlocks === graphModel.totalBlocks
                          ? ("· " + graphModel.shownBlocks + " block" + (graphModel.shownBlocks === 1 ? "" : "s"))
                          : ("· " + graphModel.shownBlocks + " / " + graphModel.totalBlocks + " blocks")
                    font.family: Theme.fontUi
                    font.pixelSize: 11
                    color: theme.textSecondary
                }

                // Asm | MIR segmented toggle
                Rectangle {
                    height: 24
                    implicitWidth: modeRow.implicitWidth + 4
                    radius: Theme.radiusSm
                    color: theme.bgSurface
                    border.color: theme.borderSubtle
                    border.width: 1

                    RowLayout {
                        id: modeRow
                        anchors.centerIn: parent
                        spacing: 2

                        Rectangle {
                            height: 18
                            implicitWidth: 38
                            radius: 3
                            color: controller.graphContentMode === "asm" ? theme.bgSelection : "transparent"
                            Text {
                                anchors.centerIn: parent
                                text: "Asm"
                                font.family: Theme.fontUi
                                font.pixelSize: 11
                                font.weight: controller.graphContentMode === "asm" ? Font.DemiBold : Font.Normal
                                color: controller.graphContentMode === "asm" ? theme.textPrimary : theme.textSecondary
                            }
                            MouseArea {
                                anchors.fill: parent
                                cursorShape: Qt.PointingHandCursor
                                onClicked: controller.setGraphContent("asm")
                            }
                        }

                        Rectangle {
                            height: 18
                            implicitWidth: 38
                            radius: 3
                            color: controller.graphContentMode === "mir" ? theme.bgSelection : "transparent"
                            Text {
                                anchors.centerIn: parent
                                text: "MIR"
                                font.family: Theme.fontUi
                                font.pixelSize: 11
                                font.weight: controller.graphContentMode === "mir" ? Font.DemiBold : Font.Normal
                                color: controller.graphContentMode === "mir" ? theme.textPrimary : theme.textSecondary
                            }
                            MouseArea {
                                anchors.fill: parent
                                cursorShape: Qt.PointingHandCursor
                                onClicked: controller.setGraphContent("mir")
                            }
                        }
                    }
                }

                Button {
                    text: "Reset Layout"
                    implicitHeight: 24
                    onClicked: {
                        controller.resetGraphLayout()
                        view.fitToView()
                    }
                    background: Rectangle {
                        color: parent.hovered ? theme.bgHover : theme.bgSurface
                        border.color: theme.borderSubtle
                        border.width: 1
                        radius: Theme.radiusSm
                    }
                    contentItem: Text {
                        text: parent.text
                        font.family: Theme.fontUi
                        font.pixelSize: 11
                        color: theme.textPrimary
                        leftPadding: 8
                        rightPadding: 8
                        horizontalAlignment: Text.AlignHCenter
                        verticalAlignment: Text.AlignVCenter
                    }
                }

                Item { Layout.fillWidth: true }

                // Edge Color Legend
                RowLayout {
                    spacing: 12

                    RowLayout {
                        spacing: 4
                        Rectangle { width: 12; height: 2; radius: 1; color: theme.graphEdgeTrue }
                        Text { text: "True"; font.family: Theme.fontUi; font.pixelSize: 10; color: theme.textSecondary }
                    }
                    RowLayout {
                        spacing: 4
                        Rectangle { width: 12; height: 2; radius: 1; color: theme.graphEdgeFalse }
                        Text { text: "False"; font.family: Theme.fontUi; font.pixelSize: 10; color: theme.textSecondary }
                    }
                    RowLayout {
                        spacing: 4
                        Rectangle { width: 12; height: 2; radius: 1; color: theme.graphEdgeUncond }
                        Text { text: "Loop / Uncond"; font.family: Theme.fontUi; font.pixelSize: 10; color: theme.textSecondary }
                    }
                    RowLayout {
                        spacing: 4
                        Row {
                            spacing: 2
                            Rectangle { width: 5; height: 2; color: theme.graphEdgeIndirect }
                            Rectangle { width: 5; height: 2; color: theme.graphEdgeIndirect }
                        }
                        Text { text: "Indirect"; font.family: Theme.fontUi; font.pixelSize: 10; color: theme.textSecondary }
                    }
                }
            }

            Rectangle {
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.bottom: parent.bottom
                height: 1
                color: theme.borderSubtle
            }
        }

        // Large-Function / Layout Mode / Busy Banner
        Rectangle {
            visible: graphModel.isLargeFunction
                     || graphModel.modeUsed === "neighborhood"
                     || controller.graphBusy
                     || graphModel.fallbackNote.length > 0
                     || controller.graphStatusBanner.length > 0
            Layout.fillWidth: true
            Layout.preferredHeight: 34
            color: theme.bgSurface

            RowLayout {
                anchors.fill: parent
                anchors.leftMargin: 12
                anchors.rightMargin: 12
                spacing: 8

                Rectangle {
                    width: 7
                    height: 7
                    radius: 4
                    color: controller.graphBusy
                           ? theme.accent
                           : (graphModel.isLargeFunction ? theme.confMedium : theme.badgeInfo)
                }

                Text {
                    Layout.fillWidth: true
                    text: {
                        if (controller.graphBusy) {
                            return controller.graphStatusBanner.length > 0
                                   ? controller.graphStatusBanner
                                   : "Computing CFG layout..."
                        }
                        if (controller.graphStatusBanner.length > 0) {
                            return controller.graphStatusBanner
                        }
                        if (graphModel.fallbackNote.length > 0) {
                            return graphModel.fallbackNote
                        }
                        if (graphModel.isLargeFunction && graphModel.modeUsed === "neighborhood") {
                            return "Large function (" + graphModel.totalBlocks + " blocks) · Showing "
                                   + graphModel.neighborhoodHops + "-hop neighborhood around "
                                   + graphModel.neighborhoodCenterHex + " (" + graphModel.shownBlocks + " blocks)"
                        }
                        if (graphModel.isLargeFunction) {
                            return "Large function (" + graphModel.totalBlocks + " blocks) · Mode: " + graphModel.modeUsed
                        }
                        return "Neighborhood mode (" + graphModel.neighborhoodHops + " hops around "
                               + graphModel.neighborhoodCenterHex + " · " + graphModel.shownBlocks
                               + " / " + graphModel.totalBlocks + " blocks)"
                    }
                    font.family: Theme.fontUi
                    font.pixelSize: 11
                    color: theme.textSecondary
                    elide: Text.ElideRight
                }

                // Hop radius buttons in Neighborhood mode
                RowLayout {
                    visible: !controller.graphBusy && (graphModel.isLargeFunction || graphModel.modeUsed === "neighborhood")
                    spacing: 3

                    Text {
                        text: "Hops:"
                        font.family: Theme.fontUi
                        font.pixelSize: 10
                        color: theme.textMuted
                    }

                    Repeater {
                        model: [1, 2, 3]
                        delegate: Rectangle {
                            required property int modelData
                            height: 20
                            width: 22
                            radius: 3
                            color: (graphModel.modeUsed === "neighborhood" && controller.graphHops === modelData)
                                   ? theme.bgSelection
                                   : theme.bgElevated
                            border.color: (graphModel.modeUsed === "neighborhood" && controller.graphHops === modelData)
                                          ? theme.accent
                                          : theme.borderSubtle
                            border.width: 1
                            Text {
                                anchors.centerIn: parent
                                text: modelData
                                font.family: Theme.fontMono
                                font.pixelSize: 10
                                color: theme.textPrimary
                            }
                            MouseArea {
                                anchors.fill: parent
                                cursorShape: Qt.PointingHandCursor
                                onClicked: controller.setGraphHopRadius(modelData)
                            }
                        }
                    }
                }

                Button {
                    visible: !controller.graphBusy
                    text: "Neighborhood"
                    implicitHeight: 22
                    onClicked: controller.setGraphMode("neighborhood")
                    background: Rectangle {
                        color: graphModel.modeUsed === "neighborhood"
                               ? theme.bgSelection
                               : (parent.hovered ? theme.bgHover : theme.bgElevated)
                        border.color: graphModel.modeUsed === "neighborhood" ? theme.accent : theme.borderSubtle
                        border.width: 1
                        radius: Theme.radiusSm
                    }
                    contentItem: Text {
                        text: parent.text
                        font.family: Theme.fontUi
                        font.pixelSize: 10
                        color: theme.textPrimary
                        leftPadding: 7
                        rightPadding: 7
                        horizontalAlignment: Text.AlignHCenter
                        verticalAlignment: Text.AlignVCenter
                    }
                }

                Button {
                    visible: !controller.graphBusy
                    text: "Fast Layout"
                    implicitHeight: 22
                    onClicked: controller.setGraphMode("fast")
                    background: Rectangle {
                        color: graphModel.modeUsed === "fast"
                               ? theme.bgSelection
                               : (parent.hovered ? theme.bgHover : theme.bgElevated)
                        border.color: graphModel.modeUsed === "fast" ? theme.accent : theme.borderSubtle
                        border.width: 1
                        radius: Theme.radiusSm
                    }
                    contentItem: Text {
                        text: parent.text
                        font.family: Theme.fontUi
                        font.pixelSize: 10
                        color: theme.textPrimary
                        leftPadding: 7
                        rightPadding: 7
                        horizontalAlignment: Text.AlignHCenter
                        verticalAlignment: Text.AlignVCenter
                    }
                }

                Button {
                    visible: !controller.graphBusy
                    text: graphModel.isLargeFunction ? "Render Full Graph Anyway" : "Full Layout"
                    implicitHeight: 22
                    onClicked: controller.setGraphMode("full")
                    background: Rectangle {
                        color: graphModel.modeUsed === "full"
                               ? theme.bgSelection
                               : (parent.hovered ? theme.bgHover : theme.bgElevated)
                        border.color: graphModel.modeUsed === "full" ? theme.accent : theme.borderSubtle
                        border.width: 1
                        radius: Theme.radiusSm
                    }
                    contentItem: Text {
                        text: parent.text
                        font.family: Theme.fontUi
                        font.pixelSize: 10
                        color: theme.textPrimary
                        leftPadding: 7
                        rightPadding: 7
                        horizontalAlignment: Text.AlignHCenter
                        verticalAlignment: Text.AlignVCenter
                    }
                }

                Button {
                    visible: controller.graphBusy
                    text: "Cancel"
                    implicitHeight: 22
                    onClicked: controller.cancelGraphLayout()
                    background: Rectangle {
                        color: parent.hovered ? Qt.lighter(theme.confLow, 1.1) : theme.confLow
                        radius: Theme.radiusSm
                    }
                    contentItem: Text {
                        text: parent.text
                        font.family: Theme.fontUi
                        font.pixelSize: 10
                        font.weight: Font.DemiBold
                        color: theme.accentFg
                        leftPadding: 10
                        rightPadding: 10
                        horizontalAlignment: Text.AlignHCenter
                        verticalAlignment: Text.AlignVCenter
                    }
                }
            }

            Rectangle {
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.bottom: parent.bottom
                height: 1
                color: theme.borderSubtle
            }
        }

        // Interactive Pan/Zoom Canvas
        Item {
            id: canvasViewport
            Layout.fillWidth: true
            Layout.fillHeight: true
            clip: true

            onWidthChanged: {
                if (view.pendingInitialFrame) view.initialFrame()
            }
            onHeightChanged: {
                if (view.pendingInitialFrame) view.initialFrame()
            }

            // Subtle dotted background grid matching approved mockup
            Canvas {
                id: gridCanvas
                anchors.fill: parent
                onWidthChanged: requestPaint()
                onHeightChanged: requestPaint()
                onPaint: {
                    var ctx = getContext("2d")
                    ctx.clearRect(0, 0, width, height)
                    ctx.fillStyle = view.theme.borderSubtle
                    ctx.globalAlpha = 0.45
                    var step = 24
                    for (var y = 12; y < height; y += step) {
                        for (var x = 12; x < width; x += step) {
                            ctx.fillRect(x, y, 1.5, 1.5)
                        }
                    }
                }
            }

            // Background click-drag pan layer
            MouseArea {
                id: panArea
                anchors.fill: parent
                acceptedButtons: Qt.LeftButton | Qt.MiddleButton
                cursorShape: pressed ? Qt.ClosedHandCursor : Qt.OpenHandCursor

                property real lastX: 0
                property real lastY: 0

                onPressed: function(mouse) {
                    lastX = mouse.x
                    lastY = mouse.y
                }
                onPositionChanged: function(mouse) {
                    if (pressed) {
                        view.panX += (mouse.x - lastX)
                        view.panY += (mouse.y - lastY)
                        lastX = mouse.x
                        lastY = mouse.y
                    }
                }
            }

            // Native two-finger pinch-to-zoom (Wayland/X11/macOS/Windows trackpads & touch)
            PinchHandler {
                id: graphPinch
                target: null
                grabPermissions: PointerHandler.CanTakeOverFromAnything

                property real startZoom: 1.0
                property real startPanX: 0.0
                property real startPanY: 0.0
                property real startCx: 0.0
                property real startCy: 0.0

                function applyPinch() {
                    if (!active || startZoom <= 0) return
                    var nextZoom = Math.max(0.03, Math.min(2.5, startZoom * activeScale))
                    var wx = (startCx - startPanX) / startZoom
                    var wy = (startCy - startPanY) / startZoom
                    view.zoom = nextZoom
                    view.panX = centroid.position.x - wx * nextZoom
                    view.panY = centroid.position.y - wy * nextZoom
                }

                onActiveChanged: {
                    if (active) {
                        startZoom = view.zoom
                        startPanX = view.panX
                        startPanY = view.panY
                        startCx = centroid.position.x
                        startCy = centroid.position.y
                    }
                }
                onActiveScaleChanged: applyPinch()
                onCentroidChanged: applyPinch()
            }

            // Proportional wheel zoom (mouse wheel & Ctrl+scroll) and smooth touchpad pan
            WheelHandler {
                id: graphWheel
                target: null
                acceptedDevices: PointerDevice.Mouse | PointerDevice.TouchPad
                acceptedModifiers: Qt.NoModifier | Qt.ControlModifier | Qt.ShiftModifier
                onWheel: function(event) {
                    if ((event.modifiers & Qt.ControlModifier) !== 0) {
                        var dz = event.angleDelta.y !== 0 ? event.angleDelta.y : (event.pixelDelta.y * 2.0)
                        if (dz !== 0) {
                            view.zoomBy(Math.pow(1.0018, dz), event.x, event.y)
                        }
                    } else if (event.pixelDelta.x !== 0 || event.pixelDelta.y !== 0) {
                        view.panX += event.pixelDelta.x
                        view.panY += event.pixelDelta.y
                    } else if (event.angleDelta.y !== 0) {
                        view.zoomBy(Math.pow(1.0012, event.angleDelta.y), event.x, event.y)
                    }
                    event.accepted = true
                }
            }

            // Transformed World Container
            Item {
                id: world
                x: view.panX
                y: view.panY
                scale: view.zoom
                transformOrigin: Item.TopLeft
                width: Math.max(1, graphModel.boundsWidth)
                height: Math.max(1, graphModel.boundsHeight)
                visible: graphModel.rowTotal > 0

                // Subtle accent glow underneath edges incident to the selected block
                Shape {
                    anchors.fill: parent
                    preferredRendererType: Shape.CurveRenderer
                    containsMode: Shape.BoundingRectContains
                    opacity: 0.38

                    ShapePath {
                        fillColor: "transparent"
                        strokeColor: theme.accent
                        strokeWidth: 5.5
                        capStyle: ShapePath.RoundCap
                        PathSvg { path: graphModel.selectedEdgesPath }
                    }
                }

                // GPU-accelerated batched Bezier edges + arrowheads via CurveRenderer
                Shape {
                    id: edgesShape
                    anchors.fill: parent
                    preferredRendererType: Shape.CurveRenderer
                    containsMode: Shape.BoundingRectContains

                    // 1. True branch edges (green)
                    ShapePath {
                        fillColor: "transparent"
                        strokeColor: theme.graphEdgeTrue
                        strokeWidth: 2.0
                        capStyle: ShapePath.RoundCap
                        PathSvg { path: graphModel.edgesTruePath }
                    }
                    ShapePath {
                        fillColor: theme.graphEdgeTrue
                        strokeColor: "transparent"
                        PathSvg { path: graphModel.arrowsTruePath }
                    }

                    // 2. False branch edges (red)
                    ShapePath {
                        fillColor: "transparent"
                        strokeColor: theme.graphEdgeFalse
                        strokeWidth: 2.0
                        capStyle: ShapePath.RoundCap
                        PathSvg { path: graphModel.edgesFalsePath }
                    }
                    ShapePath {
                        fillColor: theme.graphEdgeFalse
                        strokeColor: "transparent"
                        PathSvg { path: graphModel.arrowsFalsePath }
                    }

                    // 3. Unconditional edges (blue)
                    ShapePath {
                        fillColor: "transparent"
                        strokeColor: theme.graphEdgeUncond
                        strokeWidth: 1.8
                        capStyle: ShapePath.RoundCap
                        PathSvg { path: graphModel.edgesUncondPath }
                    }
                    ShapePath {
                        fillColor: theme.graphEdgeUncond
                        strokeColor: "transparent"
                        PathSvg { path: graphModel.arrowsUncondPath }
                    }

                    // 4. Loop back-edges (blue, slightly heavier)
                    ShapePath {
                        fillColor: "transparent"
                        strokeColor: theme.graphEdgeUncond
                        strokeWidth: 2.1
                        capStyle: ShapePath.RoundCap
                        PathSvg { path: graphModel.edgesLoopPath }
                    }
                    ShapePath {
                        fillColor: theme.graphEdgeUncond
                        strokeColor: "transparent"
                        PathSvg { path: graphModel.arrowsLoopPath }
                    }

                    // 5. Indirect / jump-table edges & stub connectors (dashed amber)
                    ShapePath {
                        fillColor: "transparent"
                        strokeColor: theme.graphEdgeIndirect
                        strokeWidth: 1.8
                        strokeStyle: ShapePath.DashLine
                        dashPattern: [5, 4]
                        capStyle: ShapePath.FlatCap
                        PathSvg { path: graphModel.edgesIndirectPath }
                    }
                    ShapePath {
                        fillColor: theme.graphEdgeIndirect
                        strokeColor: "transparent"
                        PathSvg { path: graphModel.arrowsIndirectPath }
                    }
                }

                // Basic Block Cards
                Repeater {
                    id: blockRepeater
                    model: view.graphModel
                    delegate: BasicBlockCard {
                        theme: view.theme
                        isSelected: view.graphModel.selectedBlockIndex === index
                        selectedLineIndex: view.graphModel.selectedBlockIndex === index
                                           ? view.graphModel.selectedLineIndex
                                           : -1

                        onLineClicked: function(bIdx, lIdx) {
                            var vaHex = view.graphModel.lineVaHex(bIdx, lIdx)
                            if (vaHex.length > 0) {
                                view.controller.syncCursor(vaHex)
                            }
                        }
                        onLineDoubleClicked: function(bIdx, lIdx) {
                            var target = view.graphModel.lineTargetVaHex(bIdx, lIdx)
                            if (target.length > 0) {
                                view.controller.navigateVa(target)
                            }
                        }
                        onRecenterRequested: function(vaHex) {
                            view.controller.recenterGraphNeighborhood(vaHex)
                        }
                    }
                }

                // Indirect Jump / Switch-Table Stub Badges
                Repeater {
                    model: view.stubModel
                    delegate: Rectangle {
                        id: stubCard
                        required property string fromHex
                        required property string label
                        required property bool resolved
                        required property real stubX
                        required property real stubY
                        required property real stubWidth
                        required property real stubHeight

                        x: stubX
                        y: stubY
                        width: stubWidth
                        height: stubHeight
                        radius: Theme.radiusMd
                        color: stubMa.containsMouse ? theme.bgHover : theme.bgElevated
                        border.color: theme.graphEdgeIndirect
                        border.width: 1

                        RowLayout {
                            anchors.fill: parent
                            anchors.leftMargin: 10
                            anchors.rightMargin: 10
                            spacing: 6

                            Rectangle {
                                width: 6
                                height: 6
                                radius: 3
                                color: theme.graphEdgeIndirect
                            }

                            Text {
                                Layout.fillWidth: true
                                text: stubCard.label
                                font.family: Theme.fontMono
                                font.pixelSize: 10
                                font.weight: Font.DemiBold
                                color: theme.graphEdgeIndirect
                                elide: Text.ElideRight
                            }
                        }

                        MouseArea {
                            id: stubMa
                            anchors.fill: parent
                            hoverEnabled: true
                            cursorShape: Qt.PointingHandCursor
                            onClicked: view.controller.syncCursor(stubCard.fromHex)
                        }
                    }
                }
            }

            // Empty state when no function is selected
            Text {
                anchors.centerIn: parent
                visible: graphModel.rowTotal === 0 && !controller.graphBusy
                text: controller.hasBinary
                      ? "Select a recovered function to inspect its Control Flow Graph"
                      : "Open a binary to view Control Flow Graphs"
                font.family: Theme.fontUi
                font.pixelSize: 13
                color: theme.textMuted
            }

            // Floating Interactive Minimap + Zoom Controls
            GraphMinimap {
                visible: graphModel.rowTotal > 0
                anchors.right: parent.right
                anchors.bottom: parent.bottom
                anchors.margins: 14
                theme: view.theme
                blocksJson: graphModel.minimapBlocksJson
                boundsWidth: graphModel.boundsWidth
                boundsHeight: graphModel.boundsHeight
                viewportWidth: canvasViewport.width
                viewportHeight: canvasViewport.height
                panX: view.panX
                panY: view.panY
                zoom: view.zoom

                onPanToWorld: function(wx, wy) { view.panToWorldCenter(wx, wy) }
                onZoomInRequested: view.zoomBy(1.18, canvasViewport.width * 0.5, canvasViewport.height * 0.5)
                onZoomOutRequested: view.zoomBy(1.0 / 1.18, canvasViewport.width * 0.5, canvasViewport.height * 0.5)
                onZoomResetRequested: view.resetZoom100()
                onFitRequested: view.fitToView()
            }
        }
    }
}
