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
    required property FunctionListModel model

    signal requestRenameFunction(string entryHex, string currentName)
    signal requestRejectFunction(string entryHex, string currentName)

    color: theme.bgSurface

    function confColor(tier) {
        if (tier === "certain") return theme.confCertain
        if (tier === "strong") return theme.confHigh
        if (tier === "weak") return theme.confMedium
        if (tier === "user") return theme.accent
        return theme.confLow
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
                spacing: 6

                Text {
                    text: "Functions"
                    font.family: Theme.fontUi
                    font.pixelSize: 12
                    font.weight: Font.DemiBold
                    color: theme.textPrimary
                }

                Rectangle {
                    height: 17
                    implicitWidth: countTxt.implicitWidth + 10
                    radius: 3
                    color: theme.bgSurface
                    Text {
                        id: countTxt
                        anchors.centerIn: parent
                        text: model.filteredCount === model.totalCount
                              ? String(model.totalCount)
                              : (model.filteredCount + "/" + model.totalCount)
                        font.family: Theme.fontMono
                        font.pixelSize: 10
                        color: theme.textSecondary
                    }
                }

                Item { Layout.fillWidth: true }

                Text {
                    text: controller.formatTag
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

        // Filter + Sort controls
        ColumnLayout {
            Layout.fillWidth: true
            Layout.margins: 8
            spacing: 6

            TextField {
                id: filterBox
                Layout.fillWidth: true
                implicitHeight: 28
                placeholderText: "Filter functions..."
                placeholderTextColor: theme.textMuted
                color: theme.textPrimary
                font.family: Theme.fontUi
                font.pixelSize: 11
                selectByMouse: true
                onTextChanged: model.setFilter(text)
                background: Rectangle {
                    color: theme.bgCanvas
                    border.color: parent.activeFocus ? theme.accent : theme.borderSubtle
                    border.width: 1
                    radius: Theme.radiusSm
                }
            }

            RowLayout {
                Layout.fillWidth: true
                spacing: 4

                Text {
                    text: "Sort"
                    font.family: Theme.fontUi
                    font.pixelSize: 10
                    color: theme.textMuted
                }

                Item { Layout.fillWidth: true }

                Repeater {
                    model: [
                        { id: "addr", label: "Addr" },
                        { id: "size", label: "Size" },
                        { id: "conf", label: "Conf" }
                    ]
                    delegate: Rectangle {
                        required property var modelData
                        height: 20
                        implicitWidth: sLbl.implicitWidth + 12
                        radius: 3
                        color: pane.model.sortMode === modelData.id ? theme.bgSelection : theme.bgElevated
                        border.color: pane.model.sortMode === modelData.id ? theme.accent : theme.borderSubtle
                        border.width: 1
                        Text {
                            id: sLbl
                            anchors.centerIn: parent
                            text: modelData.label
                            font.family: Theme.fontUi
                            font.pixelSize: 10
                            color: pane.model.sortMode === modelData.id ? theme.textPrimary : theme.textSecondary
                        }
                        MouseArea {
                            anchors.fill: parent
                            cursorShape: Qt.PointingHandCursor
                            onClicked: pane.model.setSort(modelData.id)
                        }
                    }
                }
            }
        }

        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: 1
            color: theme.borderSubtle
        }

        // Virtualized functions list
        ListView {
            id: listView
            Layout.fillWidth: true
            Layout.fillHeight: true
            clip: true
            model: pane.model
            boundsBehavior: Flickable.StopAtBounds
            ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }

            delegate: Rectangle {
                id: fnRow
                required property string entryHex
                required property string displayName
                required property string sizeText
                required property string blocksText
                required property string confidenceText
                required property string confidenceTier
                required property bool isNoReturn
                required property bool isSelected

                width: listView.width
                height: Theme.funcRowHeight
                color: isSelected ? theme.bgSelection : (fnMa.containsMouse ? theme.bgHover : "transparent")

                // Active left indicator bar
                Rectangle {
                    visible: fnRow.isSelected
                    anchors.left: parent.left
                    anchors.top: parent.top
                    anchors.bottom: parent.bottom
                    width: 2
                    color: theme.accent
                }

                ColumnLayout {
                    anchors.fill: parent
                    anchors.leftMargin: 10
                    anchors.rightMargin: 10
                    anchors.topMargin: 5
                    anchors.bottomMargin: 5
                    spacing: 2

                    RowLayout {
                        Layout.fillWidth: true
                        spacing: 6

                        Text {
                            Layout.fillWidth: true
                            text: fnRow.displayName
                            font.family: Theme.fontMono
                            font.pixelSize: 11
                            font.weight: fnRow.isSelected ? Font.DemiBold : Font.Medium
                            color: fnRow.isSelected ? theme.textPrimary : theme.syntaxSym
                            elide: Text.ElideRight
                        }

                        Text {
                            visible: fnRow.isNoReturn
                            text: "NORET"
                            font.family: Theme.fontMono
                            font.pixelSize: 9
                            font.weight: Font.Bold
                            color: theme.confLow
                        }

                        Text {
                            text: fnRow.confidenceText
                            font.family: Theme.fontMono
                            font.pixelSize: 10
                            font.weight: Font.DemiBold
                            color: pane.confColor(fnRow.confidenceTier)
                        }
                    }

                    RowLayout {
                        Layout.fillWidth: true
                        spacing: 6

                        Text {
                            text: fnRow.entryHex
                            font.family: Theme.fontMono
                            font.pixelSize: 10
                            color: theme.syntaxAddr
                        }

                        Item { Layout.fillWidth: true }

                        Text {
                            text: fnRow.sizeText + " · " + fnRow.blocksText
                            font.family: Theme.fontMono
                            font.pixelSize: 10
                            color: theme.textMuted
                        }
                    }
                }

                MouseArea {
                    id: fnMa
                    anchors.fill: parent
                    hoverEnabled: true
                    acceptedButtons: Qt.LeftButton | Qt.RightButton
                    cursorShape: Qt.PointingHandCursor
                    onClicked: function(mouse) {
                        controller.selectFunction(fnRow.entryHex)
                        if (mouse.button === Qt.RightButton) {
                            fnMenu.popup()
                        }
                    }
                }

                Menu {
                    id: fnMenu
                    MenuItem {
                        text: "Rename Function (N)"
                        onTriggered: pane.requestRenameFunction(fnRow.entryHex, fnRow.displayName)
                    }
                    MenuItem {
                        text: "Reject Function Claim..."
                        onTriggered: pane.requestRejectFunction(fnRow.entryHex, fnRow.displayName)
                    }
                }
            }
        }
    }
}
