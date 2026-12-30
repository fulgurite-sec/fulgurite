// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import com.fulgurite.gui

Rectangle {
    id: pane
    required property ThemeBridge theme
    required property SymbolsListModel model

    signal jumpToVa(string vaHex)

    color: theme.bgSurface

    function categoryColor(cat) {
        if (cat === "import") return theme.confMedium
        if (cat === "export") return theme.confCertain
        if (cat === "func") return theme.syntaxSym
        return theme.textSecondary
    }

    ColumnLayout {
        anchors.fill: parent
        spacing: 0

        // Filter & Category Controls Header
        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: 34
            color: theme.bgElevated

            RowLayout {
                anchors.fill: parent
                anchors.leftMargin: 10
                anchors.rightMargin: 10
                spacing: 6

                TextField {
                    id: searchInput
                    Layout.preferredWidth: 200
                    Layout.fillWidth: true
                    Layout.maximumWidth: 300
                    height: 24
                    placeholderText: "Filter symbols, DLL/lib, or VA..."
                    placeholderTextColor: theme.textMuted
                    color: theme.textPrimary
                    font.family: Theme.fontMono
                    font.pixelSize: 11
                    selectByMouse: true
                    topPadding: 3
                    bottomPadding: 3
                    leftPadding: 8
                    rightPadding: 8
                    background: Rectangle {
                        color: theme.bgSurface
                        border.color: searchInput.activeFocus ? theme.accent : theme.borderSubtle
                        border.width: 1
                        radius: Theme.radiusSm
                    }
                    onTextChanged: pane.model.applyFilter(text)
                }

                // Category filter pills
                Rectangle {
                    height: 22
                    implicitWidth: catRow.implicitWidth + 4
                    radius: 3
                    color: theme.bgSurface
                    border.color: theme.borderSubtle
                    border.width: 1

                    RowLayout {
                        id: catRow
                        anchors.centerIn: parent
                        spacing: 2

                        Repeater {
                            model: [
                                { id: "all", label: "All" },
                                { id: "imports", label: "Imports" },
                                { id: "exports", label: "Exports" },
                                { id: "functions", label: "Funcs" },
                                { id: "static", label: "Static" },
                                { id: "dynamic", label: "Dynamic" }
                            ]
                            delegate: Rectangle {
                                required property var modelData
                                height: 18
                                implicitWidth: catLbl.implicitWidth + 10
                                radius: 2
                                color: pane.model.categoryFilter === modelData.id ? theme.bgSelection : "transparent"
                                Text {
                                    id: catLbl
                                    anchors.centerIn: parent
                                    text: modelData.label
                                    font.family: Theme.fontUi
                                    font.pixelSize: 10
                                    font.weight: pane.model.categoryFilter === modelData.id ? Font.DemiBold : Font.Normal
                                    color: pane.model.categoryFilter === modelData.id ? theme.textPrimary : theme.textSecondary
                                }
                                MouseArea {
                                    anchors.fill: parent
                                    cursorShape: Qt.PointingHandCursor
                                    onClicked: pane.model.applyCategory(modelData.id)
                                }
                            }
                        }
                    }
                }

                // Sort selector
                Rectangle {
                    height: 22
                    implicitWidth: sortRow.implicitWidth + 4
                    radius: 3
                    color: theme.bgSurface
                    border.color: theme.borderSubtle
                    border.width: 1

                    RowLayout {
                        id: sortRow
                        anchors.centerIn: parent
                        spacing: 2

                        Repeater {
                            model: [
                                { id: "va", label: "VA" },
                                { id: "name", label: "Name" },
                                { id: "size", label: "Size" }
                            ]
                            delegate: Rectangle {
                                required property var modelData
                                height: 18
                                implicitWidth: sLbl.implicitWidth + 10
                                radius: 2
                                color: pane.model.sortMode === modelData.id ? theme.bgSelection : "transparent"
                                Text {
                                    id: sLbl
                                    anchors.centerIn: parent
                                    text: modelData.label
                                    font.family: Theme.fontUi
                                    font.pixelSize: 10
                                    font.weight: pane.model.sortMode === modelData.id ? Font.DemiBold : Font.Normal
                                    color: pane.model.sortMode === modelData.id ? theme.textPrimary : theme.textSecondary
                                }
                                MouseArea {
                                    anchors.fill: parent
                                    cursorShape: Qt.PointingHandCursor
                                    onClicked: pane.model.applySort(modelData.id)
                                }
                            }
                        }
                    }
                }

                Text {
                    text: pane.model.filteredCount + " / " + pane.model.totalCount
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

        // Column header bar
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
                    Layout.preferredWidth: 102
                    text: "ADDRESS"
                    font.family: Theme.fontMono
                    font.pixelSize: 10
                    font.weight: Font.DemiBold
                    color: theme.textMuted
                }
                Text {
                    Layout.preferredWidth: 70
                    text: "TABLE"
                    font.family: Theme.fontMono
                    font.pixelSize: 10
                    font.weight: Font.DemiBold
                    color: theme.textMuted
                }
                Text {
                    Layout.preferredWidth: 56
                    text: "KIND"
                    font.family: Theme.fontMono
                    font.pixelSize: 10
                    font.weight: Font.DemiBold
                    color: theme.textMuted
                }
                Text {
                    Layout.preferredWidth: 64
                    text: "SIZE"
                    font.family: Theme.fontMono
                    font.pixelSize: 10
                    font.weight: Font.DemiBold
                    color: theme.textMuted
                }
                Text {
                    Layout.fillWidth: true
                    text: "SYMBOL"
                    font.family: Theme.fontMono
                    font.pixelSize: 10
                    font.weight: Font.DemiBold
                    color: theme.textMuted
                }
                Text {
                    Layout.preferredWidth: 160
                    text: "LIBRARY / DETAIL"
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

        // Virtualized symbols list
        ListView {
            id: listView
            Layout.fillWidth: true
            Layout.fillHeight: true
            clip: true
            model: pane.model
            boundsBehavior: Flickable.StopAtBounds
            ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }

            delegate: Rectangle {
                id: rowItem
                required property int index
                required property string name
                required property string vaHex
                required property string sizeText
                required property string tableLabel
                required property string category
                required property string kindLabel
                required property string bindingLabel
                required property string detail
                required property bool canJump

                width: listView.width
                height: 24
                color: rowMa.containsMouse
                       ? theme.bgHover
                       : (index % 2 === 1 ? theme.bgCanvas : "transparent")

                MouseArea {
                    id: rowMa
                    anchors.fill: parent
                    hoverEnabled: true
                    cursorShape: rowItem.canJump ? Qt.PointingHandCursor : Qt.ArrowCursor
                    onDoubleClicked: {
                        if (rowItem.canJump) {
                            pane.jumpToVa(rowItem.vaHex)
                        }
                    }
                }

                RowLayout {
                    anchors.fill: parent
                    anchors.leftMargin: 10
                    anchors.rightMargin: 10
                    spacing: 8

                    Text {
                        Layout.preferredWidth: 102
                        text: rowItem.canJump ? rowItem.vaHex : "external"
                        font.family: Theme.fontMono
                        font.pixelSize: 11
                        color: rowItem.canJump ? theme.syntaxAddr : theme.textMuted
                        elide: Text.ElideRight
                    }
                    Text {
                        Layout.preferredWidth: 70
                        text: rowItem.tableLabel
                        font.family: Theme.fontMono
                        font.pixelSize: 10
                        color: theme.textSecondary
                    }
                    Text {
                        Layout.preferredWidth: 56
                        text: rowItem.kindLabel
                        font.family: Theme.fontMono
                        font.pixelSize: 10
                        color: pane.categoryColor(rowItem.category)
                    }
                    Text {
                        Layout.preferredWidth: 64
                        text: rowItem.sizeText
                        font.family: Theme.fontMono
                        font.pixelSize: 10
                        color: theme.textMuted
                    }
                    Text {
                        Layout.fillWidth: true
                        text: rowItem.name
                        font.family: Theme.fontMono
                        font.pixelSize: 11
                        font.weight: rowItem.category === "export" ? Font.DemiBold : Font.Normal
                        color: theme.textPrimary
                        elide: Text.ElideRight
                    }
                    Text {
                        Layout.preferredWidth: 160
                        text: rowItem.detail
                        font.family: Theme.fontMono
                        font.pixelSize: 10
                        color: theme.textSecondary
                        elide: Text.ElideRight
                    }
                }
            }

            Text {
                anchors.centerIn: parent
                visible: listView.count === 0
                text: "No symbols match the current filter."
                font.family: Theme.fontUi
                font.pixelSize: 12
                color: theme.textMuted
            }
        }
    }
}
