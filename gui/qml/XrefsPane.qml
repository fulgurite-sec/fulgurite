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
    required property XrefsListModel model

    color: theme.bgSurface

    function kindColor(tier) {
        if (tier === "call") return theme.syntaxSym
        if (tier === "branch") return theme.syntaxFlow
        if (tier === "ptr") return theme.confMedium
        return theme.syntaxImm
    }

    ColumnLayout {
        anchors.fill: parent
        spacing: 0

        // Header: Xrefs (IN) | Calls Out (OUT) tabs + Fn|Cursor scope + target label
        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: Theme.paneHeaderHeight
            color: theme.bgElevated

            RowLayout {
                anchors.fill: parent
                anchors.leftMargin: 10
                anchors.rightMargin: 10
                spacing: 6

                // Xrefs IN tab
                Rectangle {
                    height: 22
                    implicitWidth: inTabRow.implicitWidth + 14
                    radius: 3
                    color: model.activeTab === "in" ? theme.bgSelection : "transparent"
                    border.color: model.activeTab === "in" ? theme.accent : "transparent"
                    border.width: 1
                    RowLayout {
                        id: inTabRow
                        anchors.centerIn: parent
                        spacing: 5
                        Text {
                            text: "Xrefs"
                            font.family: Theme.fontUi
                            font.pixelSize: 11
                            font.weight: model.activeTab === "in" ? Font.DemiBold : Font.Normal
                            color: model.activeTab === "in" ? theme.textPrimary : theme.textSecondary
                        }
                        Text {
                            text: String(model.inCount)
                            font.family: Theme.fontMono
                            font.pixelSize: 10
                            color: theme.textMuted
                        }
                    }
                    MouseArea {
                        anchors.fill: parent
                        cursorShape: Qt.PointingHandCursor
                        onClicked: model.setTab("in")
                    }
                }

                // Calls Out tab
                Rectangle {
                    height: 22
                    implicitWidth: outTabRow.implicitWidth + 14
                    radius: 3
                    color: model.activeTab === "out" ? theme.bgSelection : "transparent"
                    border.color: model.activeTab === "out" ? theme.accent : "transparent"
                    border.width: 1
                    RowLayout {
                        id: outTabRow
                        anchors.centerIn: parent
                        spacing: 5
                        Text {
                            text: "Calls Out"
                            font.family: Theme.fontUi
                            font.pixelSize: 11
                            font.weight: model.activeTab === "out" ? Font.DemiBold : Font.Normal
                            color: model.activeTab === "out" ? theme.textPrimary : theme.textSecondary
                        }
                        Text {
                            text: String(model.outCount)
                            font.family: Theme.fontMono
                            font.pixelSize: 10
                            color: theme.textMuted
                        }
                    }
                    MouseArea {
                        anchors.fill: parent
                        cursorShape: Qt.PointingHandCursor
                        onClicked: model.setTab("out")
                    }
                }

                Item { Layout.fillWidth: true }

                // Scope toggle: Fn | Cursor
                Rectangle {
                    height: 20
                    implicitWidth: scopeRow.implicitWidth + 4
                    radius: 3
                    color: theme.bgSurface
                    border.color: theme.borderSubtle
                    border.width: 1
                    RowLayout {
                        id: scopeRow
                        anchors.centerIn: parent
                        spacing: 2
                        Rectangle {
                            height: 16
                            implicitWidth: 26
                            radius: 2
                            color: controller.xrefScope === "function" ? theme.bgSelection : "transparent"
                            Text {
                                anchors.centerIn: parent
                                text: "Fn"
                                font.family: Theme.fontUi
                                font.pixelSize: 9
                                color: controller.xrefScope === "function" ? theme.textPrimary : theme.textMuted
                            }
                            MouseArea {
                                anchors.fill: parent
                                cursorShape: Qt.PointingHandCursor
                                onClicked: controller.setXrefScopeMode("function")
                            }
                        }
                        Rectangle {
                            height: 16
                            implicitWidth: 40
                            radius: 2
                            color: controller.xrefScope === "cursor" ? theme.bgSelection : "transparent"
                            Text {
                                anchors.centerIn: parent
                                text: "Cursor"
                                font.family: Theme.fontUi
                                font.pixelSize: 9
                                color: controller.xrefScope === "cursor" ? theme.textPrimary : theme.textMuted
                            }
                            MouseArea {
                                anchors.fill: parent
                                cursorShape: Qt.PointingHandCursor
                                onClicked: controller.setXrefScopeMode("cursor")
                            }
                        }
                    }
                }

                Text {
                    text: controller.xrefTargetLabel
                    font.family: Theme.fontMono
                    font.pixelSize: 10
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

        // Column header
        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: 22
            color: theme.bgCanvas

            RowLayout {
                anchors.fill: parent
                anchors.leftMargin: 10
                anchors.rightMargin: 10
                spacing: 8

                Text {
                    Layout.preferredWidth: 30
                    text: "DIR"
                    font.family: Theme.fontMono
                    font.pixelSize: 10
                    font.weight: Font.DemiBold
                    color: theme.textMuted
                }
                Text {
                    Layout.preferredWidth: 84
                    text: model.activeTab === "in" ? "FROM VA" : "TO VA"
                    font.family: Theme.fontMono
                    font.pixelSize: 10
                    font.weight: Font.DemiBold
                    color: theme.textMuted
                }
                Text {
                    Layout.fillWidth: true
                    text: "SITE"
                    font.family: Theme.fontMono
                    font.pixelSize: 10
                    font.weight: Font.DemiBold
                    color: theme.textMuted
                }
                Text {
                    Layout.preferredWidth: 66
                    text: "KIND"
                    font.family: Theme.fontMono
                    font.pixelSize: 10
                    font.weight: Font.DemiBold
                    color: theme.textMuted
                }
                Text {
                    Layout.preferredWidth: 22
                    text: "OK"
                    horizontalAlignment: Text.AlignHCenter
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

        // Empty state
        Item {
            Layout.fillWidth: true
            Layout.fillHeight: true
            visible: model.rowTotal === 0

            Text {
                anchors.centerIn: parent
                text: model.activeTab === "in" ? "No incoming cross-references" : "No outgoing cross-references"
                font.family: Theme.fontUi
                font.pixelSize: 11
                color: theme.textMuted
            }
        }

        // Virtualized Xrefs ListView
        ListView {
            id: xrefList
            Layout.fillWidth: true
            Layout.fillHeight: true
            visible: model.rowTotal > 0
            clip: true
            model: pane.model
            boundsBehavior: Flickable.StopAtBounds
            ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }

            delegate: Rectangle {
                id: xRow
                required property string direction
                required property string vaHex
                required property string site
                required property string kindLabel
                required property string kindTier
                required property string via
                required property bool certain

                width: xrefList.width
                height: 24
                color: xMa.containsMouse ? theme.bgHover : "transparent"

                RowLayout {
                    anchors.fill: parent
                    anchors.leftMargin: 10
                    anchors.rightMargin: 10
                    spacing: 8

                    Text {
                        Layout.preferredWidth: 30
                        text: xRow.direction
                        font.family: Theme.fontMono
                        font.pixelSize: 10
                        font.weight: Font.DemiBold
                        color: xRow.direction === "IN" ? theme.confHigh : theme.accent
                    }

                    Text {
                        Layout.preferredWidth: 84
                        text: xRow.vaHex
                        font.family: Theme.fontMono
                        font.pixelSize: 11
                        color: theme.syntaxAddr
                    }

                    Text {
                        Layout.fillWidth: true
                        text: xRow.site
                        font.family: Theme.fontMono
                        font.pixelSize: 11
                        color: theme.textPrimary
                        elide: Text.ElideRight
                    }

                    Rectangle {
                        Layout.preferredWidth: 66
                        height: 17
                        radius: 3
                        color: theme.bgElevated
                        border.color: pane.kindColor(xRow.kindTier)
                        border.width: 1
                        Text {
                            anchors.centerIn: parent
                            text: xRow.kindLabel
                            font.family: Theme.fontMono
                            font.pixelSize: 9
                            font.weight: Font.DemiBold
                            color: pane.kindColor(xRow.kindTier)
                        }
                    }

                    Text {
                        Layout.preferredWidth: 22
                        horizontalAlignment: Text.AlignHCenter
                        text: xRow.certain ? "●" : "?"
                        font.family: Theme.fontMono
                        font.pixelSize: 10
                        color: xRow.certain ? theme.confCertain : theme.confMedium
                    }
                }

                ToolTip.visible: xMa.containsMouse
                ToolTip.delay: 400
                ToolTip.text: (xRow.certain ? "Certain" : "Heuristic guess") + " · via " + xRow.via + " (double-click to jump)"

                MouseArea {
                    id: xMa
                    anchors.fill: parent
                    hoverEnabled: true
                    cursorShape: Qt.PointingHandCursor
                    onDoubleClicked: controller.navigateVa(xRow.vaHex)
                }
            }
        }
    }
}
