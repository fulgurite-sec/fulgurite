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

    color: theme.bgSurface

    function scrollToRow(rowIdx) {
        if (pane.visible && disasmList.height > 0 && rowIdx >= 0 && rowIdx < disasmList.count) {
            disasmList.positionViewAtIndex(rowIdx, ListView.Contain)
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
                required property bool isSelected
                required property bool overlapsLabel
                required property string targetVaHex
                required property bool hasTarget

                width: disasmList.width
                height: rowKind === "label" ? 26 : Theme.codeRowHeight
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
                        Layout.preferredWidth: 104
                        text: rowItem.vaHex
                        font.family: Theme.fontMono
                        font.pixelSize: Theme.fontSizeCode
                        color: rowItem.isSelected ? theme.textPrimary : theme.syntaxAddr
                    }

                    // Raw hex bytes column
                    Text {
                        visible: pane.showBytes && (rowItem.rowKind === "insn" || rowItem.rowKind === "bad")
                        Layout.preferredWidth: 152
                        text: rowItem.bytesHex
                        font.family: Theme.fontMono
                        font.pixelSize: 11
                        color: theme.syntaxBytes
                        elide: Text.ElideRight
                    }

                    // Syntax-highlighted instruction / label / region
                    Text {
                        Layout.fillWidth: true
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
