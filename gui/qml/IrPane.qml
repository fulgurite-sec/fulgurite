// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import com.fulgurite.gui

Rectangle {
    id: pane
    required property ThemeBridge theme
    required property AppController controller
    required property IrListModel model

    signal copyRequested(string text, string label)

    property bool findOpen: false
    property int lastFindRow: -1
    property int findMatchCount: 0

    color: theme.bgSurface

    function scrollToRow(rowIdx) {
        if (pane.visible && irList.height > 0 && rowIdx >= 0 && rowIdx < irList.count) {
            irList.positionViewAtIndex(rowIdx, ListView.Contain)
        }
    }

    function openFind() {
        pane.findOpen = true
        irFindInput.forceActiveFocus()
        irFindInput.selectAll()
    }

    function runFind(backwards) {
        var q = irFindInput.text
        pane.findMatchCount = pane.model.countMatches(q)
        if (pane.findMatchCount <= 0) {
            pane.lastFindRow = -1
            return
        }
        var start = backwards ? (pane.lastFindRow > 0 ? pane.lastFindRow - 1 : irList.count - 1)
                              : (pane.lastFindRow >= 0 ? pane.lastFindRow + 1 : 0)
        var hit = pane.model.findNext(q, start, backwards)
        if (hit >= 0) {
            pane.lastFindRow = hit
            pane.scrollToRow(hit)
            var va = pane.model.originVaAtRow(hit)
            if (va.length > 0) controller.syncCursor(va)
        }
    }

    ColumnLayout {
        anchors.fill: parent
        spacing: 0

        // Pane header with LIR | MIR, SSA, Flat | Fold, Origins + reserved Pseudocode (M3)
        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: Theme.paneHeaderHeight
            color: theme.bgElevated

            RowLayout {
                anchors.fill: parent
                anchors.leftMargin: 8
                anchors.rightMargin: 8
                spacing: 4

                // LIR / MIR pills
                Repeater {
                    model: [
                        { id: "lir", label: "LIR" },
                        { id: "mir", label: "MIR" }
                    ]
                    delegate: Rectangle {
                        required property var modelData
                        height: 20
                        implicitWidth: tLbl.implicitWidth + 12
                        radius: 3
                        color: controller.irTier === modelData.id ? theme.bgSelection : theme.bgSurface
                        border.color: controller.irTier === modelData.id ? theme.accent : theme.borderSubtle
                        border.width: 1
                        Text {
                            id: tLbl
                            anchors.centerIn: parent
                            text: modelData.label
                            font.family: Theme.fontUi
                            font.pixelSize: 10
                            font.weight: controller.irTier === modelData.id ? Font.DemiBold : Font.Normal
                            color: controller.irTier === modelData.id ? theme.textPrimary : theme.textSecondary
                        }
                        MouseArea {
                            anchors.fill: parent
                            cursorShape: Qt.PointingHandCursor
                            onClicked: controller.setIrTierMode(modelData.id)
                        }
                    }
                }

                // SSA toggle
                Rectangle {
                    height: 20
                    implicitWidth: ssaLbl.implicitWidth + 12
                    radius: 3
                    color: controller.irSsa ? theme.bgSelection : theme.bgSurface
                    border.color: controller.irSsa ? theme.accent : theme.borderSubtle
                    border.width: 1
                    Text {
                        id: ssaLbl
                        anchors.centerIn: parent
                        text: "SSA"
                        font.family: Theme.fontUi
                        font.pixelSize: 10
                        font.weight: controller.irSsa ? Font.DemiBold : Font.Normal
                        color: controller.irSsa ? theme.textPrimary : theme.textSecondary
                    }
                    MouseArea {
                        anchors.fill: parent
                        cursorShape: Qt.PointingHandCursor
                        onClicked: controller.toggleIrSsa()
                    }
                }

                // Flat | Fold toggle
                Rectangle {
                    height: 20
                    implicitWidth: flatLbl.implicitWidth + 10
                    radius: 3
                    color: !controller.irFold ? theme.bgSelection : theme.bgSurface
                    border.color: !controller.irFold ? theme.accent : theme.borderSubtle
                    border.width: 1
                    Text {
                        id: flatLbl
                        anchors.centerIn: parent
                        text: "Flat"
                        font.family: Theme.fontUi
                        font.pixelSize: 10
                        color: !controller.irFold ? theme.textPrimary : theme.textSecondary
                    }
                    MouseArea {
                        anchors.fill: parent
                        cursorShape: Qt.PointingHandCursor
                        onClicked: controller.setIrFoldMode(false)
                    }
                }
                Rectangle {
                    height: 20
                    implicitWidth: foldLbl.implicitWidth + 10
                    radius: 3
                    color: controller.irFold ? theme.bgSelection : theme.bgSurface
                    border.color: controller.irFold ? theme.accent : theme.borderSubtle
                    border.width: 1
                    Text {
                        id: foldLbl
                        anchors.centerIn: parent
                        text: "Fold"
                        font.family: Theme.fontUi
                        font.pixelSize: 10
                        color: controller.irFold ? theme.textPrimary : theme.textSecondary
                    }
                    MouseArea {
                        anchors.fill: parent
                        cursorShape: Qt.PointingHandCursor
                        onClicked: controller.setIrFoldMode(true)
                    }
                }

                // Origins toggle
                Rectangle {
                    height: 20
                    implicitWidth: origLbl.implicitWidth + 10
                    radius: 3
                    color: controller.irOrigins ? theme.bgSelection : theme.bgSurface
                    border.color: controller.irOrigins ? theme.accent : theme.borderSubtle
                    border.width: 1
                    Text {
                        id: origLbl
                        anchors.centerIn: parent
                        text: "Origins"
                        font.family: Theme.fontUi
                        font.pixelSize: 10
                        color: controller.irOrigins ? theme.textPrimary : theme.textSecondary
                    }
                    MouseArea {
                        anchors.fill: parent
                        cursorShape: Qt.PointingHandCursor
                        onClicked: controller.toggleIrOrigins()
                    }
                }

                // Reserved Pseudocode (M4) slot
                Text {
                    text: "Pseudocode (M4)"
                    font.family: Theme.fontUi
                    font.pixelSize: 10
                    color: theme.textMuted
                    leftPadding: 4
                    ToolTip.visible: m4Ma.containsMouse
                    ToolTip.text: "C Pseudocode decompiler plugs in at Milestone M4"
                    MouseArea {
                        id: m4Ma
                        anchors.fill: parent
                        hoverEnabled: true
                    }
                }

                Item { Layout.fillWidth: true }

                Rectangle {
                    height: 20
                    implicitWidth: irFindLbl.implicitWidth + 10
                    radius: 3
                    color: pane.findOpen ? theme.bgSelection : (irFindBtnMa.containsMouse ? theme.bgHover : theme.bgSurface)
                    border.color: pane.findOpen ? theme.accent : theme.borderSubtle
                    border.width: 1
                    Text {
                        id: irFindLbl
                        anchors.centerIn: parent
                        text: "Find"
                        font.family: Theme.fontUi
                        font.pixelSize: 10
                        color: pane.findOpen ? theme.textPrimary : theme.textSecondary
                    }
                    MouseArea {
                        id: irFindBtnMa
                        anchors.fill: parent
                        hoverEnabled: true
                        cursorShape: Qt.PointingHandCursor
                        onClicked: {
                            if (pane.findOpen) pane.findOpen = false
                            else pane.openFind()
                        }
                    }
                }

                // Exactness / promoted-slots pill
                Rectangle {
                    visible: controller.irStatsBadge.length > 0
                    height: 18
                    implicitWidth: statsTxt.implicitWidth + 10
                    radius: 3
                    color: theme.bgSurface
                    border.color: theme.confCertain
                    border.width: 1
                    Text {
                        id: statsTxt
                        anchors.centerIn: parent
                        text: controller.irStatsBadge
                        font.family: Theme.fontMono
                        font.pixelSize: 9
                        font.weight: Font.DemiBold
                        color: theme.confCertain
                    }
                }
            }

            Rectangle {
                anchors.bottom: parent.bottom
                anchors.left: parent.left
                anchors.right: parent.right
                height: 1
                color: theme.borderSubtle
            }
        }

        // Toggleable IR Find bar
        Rectangle {
            visible: pane.findOpen
            Layout.fillWidth: true
            Layout.preferredHeight: 30
            color: theme.bgElevated

            RowLayout {
                anchors.fill: parent
                anchors.leftMargin: 10
                anchors.rightMargin: 10
                spacing: 6

                TextField {
                    id: irFindInput
                    Layout.fillWidth: true
                    implicitHeight: 22
                    placeholderText: "Find IR op, variable, or origin address..."
                    placeholderTextColor: theme.textMuted
                    color: theme.textPrimary
                    font.family: Theme.fontMono
                    font.pixelSize: 11
                    topPadding: 2
                    bottomPadding: 2
                    leftPadding: 8
                    rightPadding: 8
                    selectByMouse: true
                    background: Rectangle {
                        color: theme.bgCanvas
                        border.color: parent.activeFocus ? theme.accent : theme.borderSubtle
                        border.width: 1
                        radius: 3
                    }
                    onTextChanged: {
                        pane.lastFindRow = -1
                        pane.findMatchCount = pane.model.countMatches(text)
                        if (pane.findMatchCount > 0) pane.runFind(false)
                    }
                    Keys.onReturnPressed: function(ev) {
                        pane.runFind((ev.modifiers & Qt.ShiftModifier) !== 0)
                    }
                    Keys.onEscapePressed: pane.findOpen = false
                }

                Text {
                    text: irFindInput.text.length === 0 ? "" : (pane.findMatchCount + " matches")
                    font.family: Theme.fontMono
                    font.pixelSize: 10
                    color: pane.findMatchCount > 0 ? theme.accent : theme.confLow
                }

                Rectangle {
                    width: 22; height: 20; radius: 3
                    color: irPrevMa.containsMouse ? theme.bgHover : theme.bgSurface
                    border.color: theme.borderSubtle; border.width: 1
                    Text { anchors.centerIn: parent; text: "<"; font.family: Theme.fontMono; font.pixelSize: 10; color: theme.textSecondary }
                    MouseArea { id: irPrevMa; anchors.fill: parent; hoverEnabled: true; cursorShape: Qt.PointingHandCursor; onClicked: pane.runFind(true) }
                }

                Rectangle {
                    width: 22; height: 20; radius: 3
                    color: irNextMa.containsMouse ? theme.bgHover : theme.bgSurface
                    border.color: theme.borderSubtle; border.width: 1
                    Text { anchors.centerIn: parent; text: ">"; font.family: Theme.fontMono; font.pixelSize: 10; color: theme.textSecondary }
                    MouseArea { id: irNextMa; anchors.fill: parent; hoverEnabled: true; cursorShape: Qt.PointingHandCursor; onClicked: pane.runFind(false) }
                }

                Rectangle {
                    width: 22; height: 20; radius: 3
                    color: irCloseMa.containsMouse ? theme.bgHover : "transparent"
                    Text { anchors.centerIn: parent; text: "×"; font.family: Theme.fontUi; font.pixelSize: 13; color: theme.textSecondary }
                    MouseArea { id: irCloseMa; anchors.fill: parent; hoverEnabled: true; cursorShape: Qt.PointingHandCursor; onClicked: pane.findOpen = false }
                }
            }

            Rectangle {
                anchors.bottom: parent.bottom
                anchors.left: parent.left
                anchors.right: parent.right
                height: 1
                color: theme.borderSubtle
            }
        }

        // Virtualized IR ListView
        ListView {
            id: irList
            Layout.fillWidth: true
            Layout.fillHeight: true
            clip: true
            model: pane.model
            boundsBehavior: Flickable.StopAtBounds
            ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }

            delegate: Rectangle {
                id: irRow
                required property string rowKind
                required property string richText
                required property string plainText
                required property string originVaHex
                required property bool isLinked

                width: irList.width
                height: rowKind === "block" ? Theme.labelRowHeight : Theme.codeRowHeight
                color: isLinked
                       ? theme.bgLinkedHighlight
                       : (irMa.containsMouse && rowKind === "inst" ? theme.bgHover : "transparent")

                // Linked provenance accent strip
                Rectangle {
                    visible: irRow.isLinked
                    anchors.left: parent.left
                    anchors.top: parent.top
                    anchors.bottom: parent.bottom
                    width: 2
                    color: theme.accent
                }

                RowLayout {
                    anchors.fill: parent
                    anchors.leftMargin: irRow.rowKind === "inst" ? 18 : 10
                    anchors.rightMargin: 10
                    spacing: 8

                    Text {
                        Layout.fillWidth: true
                        Layout.minimumWidth: 0
                        clip: true
                        text: irRow.richText
                        textFormat: Text.RichText
                        font.family: Theme.fontMono
                        font.pixelSize: Theme.fontSizeCode
                        elide: Text.ElideRight
                    }

                    Text {
                        visible: irRow.originVaHex.length > 0 && irRow.rowKind === "inst"
                        Layout.alignment: Qt.AlignRight | Qt.AlignVCenter
                        text: irRow.originVaHex
                        font.family: Theme.fontMono
                        font.pixelSize: Math.max(8, Math.round(10 * Theme.workbenchZoom))
                        color: irRow.isLinked ? theme.accent : theme.textMuted
                    }
                }

                MouseArea {
                    id: irMa
                    anchors.fill: parent
                    hoverEnabled: true
                    acceptedButtons: Qt.LeftButton | Qt.RightButton
                    cursorShape: irRow.originVaHex.length > 0 ? Qt.PointingHandCursor : Qt.ArrowCursor
                    onClicked: function(mouse) {
                        if (irRow.originVaHex.length > 0) {
                            controller.syncCursor(irRow.originVaHex)
                        }
                        if (mouse.button === Qt.RightButton) {
                            irRowMenu.popup()
                        }
                    }
                }

                Menu {
                    id: irRowMenu
                    MenuItem {
                        text: "Copy IR Line"
                        onTriggered: pane.copyRequested(irRow.plainText, "IR line")
                    }
                    MenuItem {
                        text: "Copy Origin Address"
                        enabled: irRow.originVaHex.length > 0
                        onTriggered: pane.copyRequested(irRow.originVaHex.replace(/^@/, ""), "origin address")
                    }
                }
            }
        }
    }
}
