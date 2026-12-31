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
    required property HexListModel model

    property bool followCursor: true

    signal copyRequested(string text, string label)

    color: theme.bgSurface

    function scrollToRow(rowIdx) {
        if (followCursor && pane.visible && hexList.height > 0 && rowIdx >= 0 && rowIdx < hexList.count) {
            hexList.positionViewAtIndex(rowIdx, ListView.Center)
        }
    }

    ColumnLayout {
        anchors.fill: parent
        spacing: 0

        // Sub-header: Synced range + page controls + Go-To VA/file-offset
        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: 28
            color: theme.bgElevated

            RowLayout {
                anchors.fill: parent
                anchors.leftMargin: 10
                anchors.rightMargin: 10
                spacing: 6

                Text {
                    text: model.syncedRangeLabel.length > 0 ? model.syncedRangeLabel : "Hex View"
                    font.family: Theme.fontMono
                    font.pixelSize: 10
                    color: model.syncedRangeLabel.length > 0 ? theme.accent : theme.textMuted
                    elide: Text.ElideRight
                    Layout.fillWidth: true
                }

                // Page Prev / Next
                Rectangle {
                    height: 20
                    width: 22
                    radius: 3
                    color: prevMa.containsMouse ? theme.bgHover : theme.bgSurface
                    border.color: theme.borderSubtle
                    border.width: 1
                    Text {
                        anchors.centerIn: parent
                        text: "<"
                        font.family: Theme.fontMono
                        font.pixelSize: 10
                        color: theme.textSecondary
                    }
                    MouseArea {
                        id: prevMa
                        anchors.fill: parent
                        hoverEnabled: true
                        cursorShape: Qt.PointingHandCursor
                        onClicked: controller.hexPagePrev()
                    }
                }

                Rectangle {
                    height: 20
                    width: 22
                    radius: 3
                    color: nextMa.containsMouse ? theme.bgHover : theme.bgSurface
                    border.color: theme.borderSubtle
                    border.width: 1
                    Text {
                        anchors.centerIn: parent
                        text: ">"
                        font.family: Theme.fontMono
                        font.pixelSize: 10
                        color: theme.textSecondary
                    }
                    MouseArea {
                        id: nextMa
                        anchors.fill: parent
                        hoverEnabled: true
                        cursorShape: Qt.PointingHandCursor
                        onClicked: controller.hexPageNext()
                    }
                }

                // Compact VA / file-offset jump input
                TextField {
                    id: hexJumpInput
                    Layout.preferredWidth: 136
                    implicitHeight: 20
                    placeholderText: "0xVA or off:0x..."
                    placeholderTextColor: theme.textMuted
                    color: theme.textPrimary
                    font.family: Theme.fontMono
                    font.pixelSize: 10
                    topPadding: 1
                    bottomPadding: 1
                    leftPadding: 6
                    rightPadding: 6
                    selectByMouse: true
                    background: Rectangle {
                        color: theme.bgCanvas
                        border.color: parent.activeFocus ? theme.accent : theme.borderSubtle
                        border.width: 1
                        radius: 3
                    }
                    Keys.onReturnPressed: {
                        controller.hexGoto(hexJumpInput.text)
                        hexJumpInput.focus = false
                    }
                }

                Rectangle {
                    height: 20
                    implicitWidth: followTxt.implicitWidth + 10
                    radius: 3
                    color: pane.followCursor ? theme.bgSelection : theme.bgSurface
                    border.color: pane.followCursor ? theme.accent : theme.borderSubtle
                    border.width: 1
                    Text {
                        id: followTxt
                        anchors.centerIn: parent
                        text: "Follow"
                        font.family: Theme.fontUi
                        font.pixelSize: 10
                        color: pane.followCursor ? theme.textPrimary : theme.textSecondary
                    }
                    MouseArea {
                        anchors.fill: parent
                        cursorShape: Qt.PointingHandCursor
                        onClicked: pane.followCursor = !pane.followCursor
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

        // Column header
        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: 22
            color: theme.bgCanvas

            RowLayout {
                anchors.fill: parent
                anchors.leftMargin: 10
                anchors.rightMargin: 10
                spacing: 12

                Text {
                    Layout.preferredWidth: 82
                    text: "VA"
                    font.family: Theme.fontMono
                    font.pixelSize: 10
                    font.weight: Font.DemiBold
                    color: theme.textMuted
                }
                Text {
                    Layout.preferredWidth: 82
                    text: "FILE OFF"
                    font.family: Theme.fontMono
                    font.pixelSize: 10
                    font.weight: Font.DemiBold
                    color: theme.textMuted
                }
                Text {
                    Layout.preferredWidth: 368
                    text: "00 01 02 03 04 05 06 07  08 09 0a 0b 0c 0d 0e 0f"
                    font.family: Theme.fontMono
                    font.pixelSize: 10
                    font.weight: Font.DemiBold
                    color: theme.textMuted
                }
                Text {
                    Layout.fillWidth: true
                    text: "ASCII"
                    font.family: Theme.fontMono
                    font.pixelSize: 10
                    font.weight: Font.DemiBold
                    color: theme.textMuted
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

        // Virtualized 16-byte rows
        ListView {
            id: hexList
            Layout.fillWidth: true
            Layout.fillHeight: true
            clip: true
            model: pane.model
            boundsBehavior: Flickable.StopAtBounds
            ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }

            delegate: Rectangle {
                id: hexRow
                required property int index
                required property string vaHex
                required property string fileOffHex
                required property string bytesHtml
                required property string asciiHtml
                required property bool hasHighlight

                width: hexList.width
                height: Theme.hexRowHeight
                color: hasHighlight
                       ? theme.bgLinkedHighlight
                       : (rowHover.containsMouse ? theme.bgHover : "transparent")

                MouseArea {
                    id: rowHover
                    anchors.fill: parent
                    hoverEnabled: true
                    acceptedButtons: Qt.RightButton
                    onClicked: hexRowMenu.popup()
                }

                Menu {
                    id: hexRowMenu
                    MenuItem {
                        text: "Copy Row VA"
                        onTriggered: pane.copyRequested(hexRow.vaHex, hexRow.vaHex)
                    }
                    MenuItem {
                        text: "Copy File Offset"
                        enabled: hexRow.fileOffHex.length > 0
                        onTriggered: pane.copyRequested(hexRow.fileOffHex, "file offset")
                    }
                    MenuItem {
                        text: "Copy Row Bytes"
                        onTriggered: pane.copyRequested(pane.model.rowBytesText(hexRow.index), "hex bytes")
                    }
                }

                RowLayout {
                    anchors.fill: parent
                    anchors.leftMargin: 10
                    anchors.rightMargin: 10
                    spacing: 12

                    Text {
                        Layout.preferredWidth: Math.round(82 * Theme.workbenchZoom)
                        text: hexRow.vaHex
                        font.family: Theme.fontMono
                        font.pixelSize: Theme.fontSizeHex
                        color: hexRow.hasHighlight ? theme.textPrimary : theme.syntaxAddr
                    }

                    Text {
                        Layout.preferredWidth: Math.round(82 * Theme.workbenchZoom)
                        text: hexRow.fileOffHex
                        font.family: Theme.fontMono
                        font.pixelSize: Theme.fontSizeHex
                        color: theme.textMuted
                    }

                    Item {
                        Layout.preferredWidth: Math.round(368 * Theme.workbenchZoom)
                        Layout.fillHeight: true

                        Text {
                            id: hexBytesTxt
                            anchors.verticalCenter: parent.verticalCenter
                            text: hexRow.bytesHtml
                            textFormat: Text.RichText
                            font.family: Theme.fontMono
                            font.pixelSize: Theme.fontSizeHex
                        }

                        MouseArea {
                            anchors.fill: parent
                            cursorShape: Qt.PointingHandCursor
                            onClicked: function(mouse) {
                                var frac = hexBytesTxt.width > 0 ? (mouse.x / hexBytesTxt.width) : 0
                                var col = Math.max(0, Math.min(15, Math.floor(frac * 16)))
                                var target = pane.model.byteVaAt(hexRow.index, col)
                                if (target.length > 0) {
                                    controller.syncCursor(target)
                                }
                            }
                        }
                    }

                    Item {
                        Layout.fillWidth: true
                        Layout.fillHeight: true

                        Text {
                            id: asciiTxt
                            anchors.verticalCenter: parent.verticalCenter
                            text: hexRow.asciiHtml
                            textFormat: Text.RichText
                            font.family: Theme.fontMono
                            font.pixelSize: Theme.fontSizeHex
                        }

                        MouseArea {
                            anchors.fill: parent
                            cursorShape: Qt.PointingHandCursor
                            onClicked: function(mouse) {
                                var frac = asciiTxt.width > 0 ? (mouse.x / asciiTxt.width) : 0
                                var col = Math.max(0, Math.min(15, Math.floor(frac * 16)))
                                var target = pane.model.byteVaAt(hexRow.index, col)
                                if (target.length > 0) {
                                    controller.syncCursor(target)
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
