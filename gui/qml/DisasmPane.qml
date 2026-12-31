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
    required property DisasmListModel model
    required property bool showBytes

    signal toggleBytes()
    signal openGoto()
    signal focusXrefs()
    signal requestRename(string vaHex)
    signal requestComment(string vaHex)
    signal copyRequested(string text, string label)

    property bool findOpen: false
    property int lastFindRow: -1
    property int findMatchCount: 0

    color: theme.bgSurface

    function scrollToRow(rowIdx) {
        if (pane.visible && disasmList.height > 0 && rowIdx >= 0 && rowIdx < disasmList.count) {
            disasmList.positionViewAtIndex(rowIdx, ListView.Contain)
        }
    }

    function openFind() {
        pane.findOpen = true
        findInput.forceActiveFocus()
        findInput.selectAll()
    }

    function runFind(backwards) {
        var q = findInput.text
        pane.findMatchCount = pane.model.countMatches(q)
        if (pane.findMatchCount <= 0) {
            pane.lastFindRow = -1
            return
        }
        var start = backwards ? (pane.lastFindRow > 0 ? pane.lastFindRow - 1 : disasmList.count - 1)
                              : (pane.lastFindRow >= 0 ? pane.lastFindRow + 1 : 0)
        var hit = pane.model.findNext(q, start, backwards)
        if (hit >= 0) {
            pane.lastFindRow = hit
            pane.scrollToRow(hit)
            var va = pane.model.vaAtRow(hit)
            if (va.length > 0) controller.syncCursor(va)
        }
    }

    ColumnLayout {
        anchors.fill: parent
        spacing: 0

        // Pane header
        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: Theme.paneHeaderHeight
            color: theme.bgElevated

            RowLayout {
                anchors.fill: parent
                anchors.leftMargin: 10
                anchors.rightMargin: 10
                spacing: 8

                Text {
                    text: "Disassembly"
                    font.family: Theme.fontUi
                    font.pixelSize: 12
                    font.weight: Font.DemiBold
                    color: theme.textSecondary
                }

                Text {
                    text: controller.functionHeader
                    font.family: Theme.fontMono
                    font.pixelSize: 12
                    font.weight: Font.DemiBold
                    color: theme.syntaxSym
                    elide: Text.ElideRight
                    Layout.fillWidth: true
                }

                Text {
                    visible: controller.convBadge.length > 0
                    text: controller.convBadge
                    font.family: Theme.fontMono
                    font.pixelSize: 10
                    color: theme.textMuted
                }

                Rectangle {
                    visible: controller.xrefInCount > 0
                    height: 20
                    implicitWidth: xrLbl.implicitWidth + 12
                    radius: 3
                    color: xrMa.containsMouse ? theme.bgHover : theme.bgSelection
                    border.color: theme.accent
                    border.width: 1
                    Text {
                        id: xrLbl
                        anchors.centerIn: parent
                        text: controller.xrefInCount + " xrefs"
                        font.family: Theme.fontMono
                        font.pixelSize: 10
                        color: theme.accent
                    }
                    MouseArea {
                        id: xrMa
                        anchors.fill: parent
                        hoverEnabled: true
                        cursorShape: Qt.PointingHandCursor
                        onClicked: pane.focusXrefs()
                    }
                }

                Rectangle {
                    height: 20
                    implicitWidth: bytesLbl.implicitWidth + 12
                    radius: 3
                    color: pane.showBytes ? theme.bgSelection : theme.bgSurface
                    border.color: pane.showBytes ? theme.accent : theme.borderSubtle
                    border.width: 1
                    Text {
                        id: bytesLbl
                        anchors.centerIn: parent
                        text: "Bytes"
                        font.family: Theme.fontUi
                        font.pixelSize: 10
                        color: pane.showBytes ? theme.textPrimary : theme.textSecondary
                    }
                    MouseArea {
                        anchors.fill: parent
                        cursorShape: Qt.PointingHandCursor
                        onClicked: pane.toggleBytes()
                    }
                }

                Rectangle {
                    height: 20
                    implicitWidth: findLbl.implicitWidth + 12
                    radius: 3
                    color: pane.findOpen ? theme.bgSelection : (findBtnMa.containsMouse ? theme.bgHover : theme.bgSurface)
                    border.color: pane.findOpen ? theme.accent : theme.borderSubtle
                    border.width: 1
                    Text {
                        id: findLbl
                        anchors.centerIn: parent
                        text: "Find"
                        font.family: Theme.fontUi
                        font.pixelSize: 10
                        color: pane.findOpen ? theme.textPrimary : theme.textSecondary
                    }
                    MouseArea {
                        id: findBtnMa
                        anchors.fill: parent
                        hoverEnabled: true
                        cursorShape: Qt.PointingHandCursor
                        onClicked: {
                            if (pane.findOpen) {
                                pane.findOpen = false
                            } else {
                                pane.openFind()
                            }
                        }
                    }
                }

                Rectangle {
                    height: 20
                    implicitWidth: gotoLbl.implicitWidth + 12
                    radius: 3
                    color: gotoMa.containsMouse ? theme.bgHover : theme.bgSurface
                    border.color: theme.borderSubtle
                    border.width: 1
                    Text {
                        id: gotoLbl
                        anchors.centerIn: parent
                        text: "Go to (G)"
                        font.family: Theme.fontUi
                        font.pixelSize: 10
                        color: theme.textSecondary
                    }
                    MouseArea {
                        id: gotoMa
                        anchors.fill: parent
                        hoverEnabled: true
                        cursorShape: Qt.PointingHandCursor
                        onClicked: pane.openGoto()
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

        // Toggleable in-function Find bar (Ctrl+F)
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
                    id: findInput
                    Layout.fillWidth: true
                    implicitHeight: 22
                    placeholderText: "Find mnemonic, register, address, or bytes..."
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
                    text: findInput.text.length === 0 ? "" : (pane.findMatchCount + " matches")
                    font.family: Theme.fontMono
                    font.pixelSize: 10
                    color: pane.findMatchCount > 0 ? theme.accent : theme.confLow
                }

                Rectangle {
                    width: 22; height: 20; radius: 3
                    color: prevFMa.containsMouse ? theme.bgHover : theme.bgSurface
                    border.color: theme.borderSubtle; border.width: 1
                    Text { anchors.centerIn: parent; text: "<"; font.family: Theme.fontMono; font.pixelSize: 10; color: theme.textSecondary }
                    MouseArea { id: prevFMa; anchors.fill: parent; hoverEnabled: true; cursorShape: Qt.PointingHandCursor; onClicked: pane.runFind(true) }
                }

                Rectangle {
                    width: 22; height: 20; radius: 3
                    color: nextFMa.containsMouse ? theme.bgHover : theme.bgSurface
                    border.color: theme.borderSubtle; border.width: 1
                    Text { anchors.centerIn: parent; text: ">"; font.family: Theme.fontMono; font.pixelSize: 10; color: theme.textSecondary }
                    MouseArea { id: nextFMa; anchors.fill: parent; hoverEnabled: true; cursorShape: Qt.PointingHandCursor; onClicked: pane.runFind(false) }
                }

                Rectangle {
                    width: 22; height: 20; radius: 3
                    color: closeFMa.containsMouse ? theme.bgHover : "transparent"
                    Text { anchors.centerIn: parent; text: "×"; font.family: Theme.fontUi; font.pixelSize: 13; color: theme.textSecondary }
                    MouseArea { id: closeFMa; anchors.fill: parent; hoverEnabled: true; cursorShape: Qt.PointingHandCursor; onClicked: pane.findOpen = false }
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

        // Virtualized disassembly ListView
        ListView {
            id: disasmList
            Layout.fillWidth: true
            Layout.fillHeight: true
            clip: true
            model: pane.model
            boundsBehavior: Flickable.StopAtBounds
            ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }

            delegate: Rectangle {
                id: rowItem
                required property string rowKind
                required property string vaHex
                required property string bytesHex
                required property string richText
                required property string plainText
                required property bool isSelected
                required property bool overlapsLabel
                required property string targetVaHex
                required property bool hasTarget

                width: disasmList.width
                height: rowKind === "label" ? Theme.labelRowHeight : Theme.codeRowHeight
                color: isSelected
                       ? theme.bgLinkedHighlight
                       : (rowMa.containsMouse && rowKind === "insn" ? theme.bgHover : "transparent")

                // Selected left accent strip
                Rectangle {
                    visible: rowItem.isSelected
                    anchors.left: parent.left
                    anchors.top: parent.top
                    anchors.bottom: parent.bottom
                    width: 2
                    color: theme.accent
                }

                RowLayout {
                    anchors.fill: parent
                    anchors.leftMargin: 10
                    anchors.rightMargin: 10
                    spacing: 10

                    // Virtual address column
                    Text {
                        visible: rowItem.rowKind === "insn" || rowItem.rowKind === "bad"
                        Layout.preferredWidth: Math.round(96 * Theme.workbenchZoom)
                        clip: true
                        text: rowItem.vaHex
                        font.family: Theme.fontMono
                        font.pixelSize: Theme.fontSizeCode
                        color: rowItem.isSelected ? theme.textPrimary : theme.syntaxAddr
                    }

                    // Raw hex bytes column
                    Text {
                        visible: pane.showBytes && (rowItem.rowKind === "insn" || rowItem.rowKind === "bad")
                        Layout.preferredWidth: Math.round(140 * Theme.workbenchZoom)
                        clip: true
                        text: rowItem.bytesHex
                        font.family: Theme.fontMono
                        font.pixelSize: Theme.fontSizeHex
                        color: theme.syntaxBytes
                        elide: Text.ElideRight
                    }

                    // Syntax-highlighted instruction / label / region
                    Text {
                        Layout.fillWidth: true
                        Layout.minimumWidth: 0
                        clip: true
                        text: rowItem.richText
                        textFormat: Text.RichText
                        font.family: Theme.fontMono
                        font.pixelSize: Theme.fontSizeCode
                        elide: Text.ElideRight
                    }

                    // Target jump affordance indicator
                    Text {
                        visible: rowItem.hasTarget && rowMa.containsMouse
                        text: "->"
                        font.family: Theme.fontMono
                        font.pixelSize: 10
                        color: theme.accent
                    }
                }

                MouseArea {
                    id: rowMa
                    anchors.fill: parent
                    hoverEnabled: true
                    acceptedButtons: Qt.LeftButton | Qt.RightButton
                    cursorShape: rowItem.rowKind === "insn" ? Qt.PointingHandCursor : Qt.ArrowCursor
                    onClicked: function(mouse) {
                        if (rowItem.vaHex.length > 0) {
                            controller.syncCursor(rowItem.vaHex)
                        }
                        if (mouse.button === Qt.RightButton && rowItem.vaHex.length > 0) {
                            rowMenu.popup()
                        }
                    }
                    onDoubleClicked: {
                        if (rowItem.hasTarget && rowItem.targetVaHex.length > 0) {
                            controller.navigateVa(rowItem.targetVaHex)
                        }
                    }
                }

                Menu {
                    id: rowMenu
                    MenuItem {
                        text: "Copy Address"
                        onTriggered: pane.copyRequested(rowItem.vaHex, rowItem.vaHex)
                    }
                    MenuItem {
                        text: "Copy Instruction (Ctrl+C)"
                        onTriggered: pane.copyRequested(rowItem.vaHex + "  " + rowItem.plainText, "instruction")
                    }
                    MenuItem {
                        text: "Copy Hex Bytes"
                        enabled: rowItem.bytesHex.length > 0
                        onTriggered: pane.copyRequested(rowItem.bytesHex, "hex bytes")
                    }
                    MenuSeparator {}
                    MenuItem {
                        text: "Rename Symbol (N)"
                        onTriggered: pane.requestRename(rowItem.vaHex)
                    }
                    MenuItem {
                        text: "Edit Comment (;)"
                        onTriggered: pane.requestComment(rowItem.vaHex)
                    }
                }
            }
        }
    }
}
