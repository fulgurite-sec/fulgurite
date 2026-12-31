// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import com.fulgurite.gui

Popup {
    id: popup
    required property ThemeBridge theme
    required property CommandListModel model

    signal executeAction(string actionId, string actionArg)

    anchors.centerIn: Overlay.overlay
    width: 560
    height: 400
    padding: 0
    modal: true
    focus: true
    closePolicy: Popup.CloseOnEscape | Popup.CloseOnPressOutside

    function openPalette() {
        searchField.text = ""
        listView.currentIndex = 0
        popup.open()
        searchField.forceActiveFocus()
    }

    function activateCurrent() {
        if (listView.currentItem) {
            var aId = listView.currentItem.actionId
            var aArg = listView.currentItem.actionArg
            popup.close()
            popup.executeAction(aId, aArg)
        }
    }

    background: Rectangle {
        color: theme.bgElevated
        border.color: theme.borderStrong
        border.width: 1
        radius: Theme.radiusLg
    }

    ColumnLayout {
        anchors.fill: parent
        spacing: 0

        TextField {
            id: searchField
            Layout.fillWidth: true
            Layout.preferredHeight: 42
            leftPadding: 14
            rightPadding: 14
            placeholderText: "Type a command, function name, or theme..."
            placeholderTextColor: theme.textMuted
            color: theme.textPrimary
            font.family: Theme.fontUi
            font.pixelSize: 13
            selectByMouse: true
            onTextChanged: {
                popup.model.rebuild(text)
                listView.currentIndex = 0
            }
            Keys.onDownPressed: {
                if (listView.currentIndex + 1 < listView.count) {
                    listView.currentIndex += 1
                }
            }
            Keys.onUpPressed: {
                if (listView.currentIndex > 0) {
                    listView.currentIndex -= 1
                }
            }
            Keys.onReturnPressed: popup.activateCurrent()
            background: Rectangle {
                color: "transparent"
                Rectangle {
                    anchors.bottom: parent.bottom
                    anchors.left: parent.left
                    anchors.right: parent.right
                    height: 1
                    color: theme.borderSubtle
                }
            }
        }

        ListView {
            id: listView
            Layout.fillWidth: true
            Layout.fillHeight: true
            clip: true
            cacheBuffer: 0
            model: popup.model
            currentIndex: 0
            boundsBehavior: Flickable.StopAtBounds
            ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }

            delegate: Rectangle {
                id: itemRow
                required property int index
                required property string kind
                required property string title
                required property string subtitle
                required property string shortcut
                required property string actionId
                required property string actionArg

                width: listView.width
                height: 44
                color: index === listView.currentIndex
                       ? theme.bgSelection
                       : (ma.containsMouse ? theme.bgHover : "transparent")

                RowLayout {
                    anchors.fill: parent
                    anchors.leftMargin: 12
                    anchors.rightMargin: 12
                    spacing: 10

                    Rectangle {
                        height: 18
                        implicitWidth: 42
                        radius: 3
                        color: theme.bgSurface
                        border.color: theme.borderSubtle
                        Text {
                            anchors.centerIn: parent
                            text: itemRow.kind.toUpperCase()
                            font.family: Theme.fontMono
                            font.pixelSize: 9
                            color: itemRow.kind === "fn" ? theme.syntaxSym
                                   : (itemRow.kind === "theme" ? theme.accent : theme.textSecondary)
                        }
                    }

                    ColumnLayout {
                        Layout.fillWidth: true
                        spacing: 1
                        Text {
                            Layout.fillWidth: true
                            text: itemRow.title
                            font.family: itemRow.kind === "fn" ? Theme.fontMono : Theme.fontUi
                            font.pixelSize: 12
                            font.weight: Font.Medium
                            color: theme.textPrimary
                            elide: Text.ElideRight
                        }
                        Text {
                            Layout.fillWidth: true
                            text: itemRow.subtitle
                            font.family: Theme.fontMono
                            font.pixelSize: 10
                            color: theme.textMuted
                            elide: Text.ElideRight
                        }
                    }

                    Text {
                        visible: itemRow.shortcut.length > 0
                        text: itemRow.shortcut
                        font.family: Theme.fontMono
                        font.pixelSize: 10
                        color: theme.textSecondary
                    }
                }

                MouseArea {
                    id: ma
                    anchors.fill: parent
                    hoverEnabled: true
                    cursorShape: Qt.PointingHandCursor
                    onEntered: listView.currentIndex = itemRow.index
                    onClicked: {
                        popup.close()
                        popup.executeAction(itemRow.actionId, itemRow.actionArg)
                    }
                }
            }
        }
    }
}
