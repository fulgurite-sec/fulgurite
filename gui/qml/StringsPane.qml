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
    required property StringsListModel model

    signal jumpToString(string vaHex, string fileOffsetQuery)
    signal jumpToXref(string xrefVaHex)

    color: theme.bgSurface

    ColumnLayout {
        anchors.fill: parent
        spacing: 0

        // Filter & Scan Controls Header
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
                    Layout.preferredWidth: 210
                    Layout.fillWidth: true
                    Layout.maximumWidth: 320
                    height: 24
                    placeholderText: "Filter strings, VA, or section..."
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

                // Encoding pills
                Rectangle {
                    height: 22
                    implicitWidth: encRow.implicitWidth + 4
                    radius: 3
                    color: theme.bgSurface
                    border.color: theme.borderSubtle
                    border.width: 1

                    RowLayout {
                        id: encRow
                        anchors.centerIn: parent
                        spacing: 2

                        Repeater {
                            model: [
                                { id: "all", label: "All" },
                                { id: "ascii", label: "ASCII" },
                                { id: "utf16le", label: "UTF-16LE" },
                                { id: "utf16be", label: "UTF-16BE" }
                            ]
                            delegate: Rectangle {
                                required property var modelData
                                height: 18
                                implicitWidth: encLbl.implicitWidth + 10
                                radius: 2
                                color: pane.model.encodingFilter === modelData.id ? theme.bgSelection : "transparent"
                                Text {
                                    id: encLbl
                                    anchors.centerIn: parent
                                    text: modelData.label
                                    font.family: Theme.fontUi
                                    font.pixelSize: 10
                                    font.weight: pane.model.encodingFilter === modelData.id ? Font.DemiBold : Font.Normal
                                    color: pane.model.encodingFilter === modelData.id ? theme.textPrimary : theme.textSecondary
                                }
                                MouseArea {
                                    anchors.fill: parent
                                    cursorShape: Qt.PointingHandCursor
                                    onClicked: pane.model.applyEncoding(modelData.id)
                                }
                            }
                        }
                    }
                }

                // Minimum length selector
                Rectangle {
                    height: 22
                    implicitWidth: lenRow.implicitWidth + 4
                    radius: 3
                    color: theme.bgSurface
                    border.color: theme.borderSubtle
                    border.width: 1

                    RowLayout {
                        id: lenRow
                        anchors.centerIn: parent
                        spacing: 2

                        Text {
                            text: "Min"
                            font.family: Theme.fontUi
                            font.pixelSize: 10
                            color: theme.textMuted
                            leftPadding: 4
                            rightPadding: 2
                        }

                        Repeater {
                            model: [4, 6, 8]
                            delegate: Rectangle {
                                required property int modelData
                                height: 18
                                implicitWidth: 20
                                radius: 2
                                color: pane.controller.stringsMinLen === modelData ? theme.bgSelection : "transparent"
                                Text {
                                    anchors.centerIn: parent
                                    text: String(modelData)
                                    font.family: Theme.fontMono
                                    font.pixelSize: 10
                                    font.weight: pane.controller.stringsMinLen === modelData ? Font.DemiBold : Font.Normal
                                    color: pane.controller.stringsMinLen === modelData ? theme.textPrimary : theme.textSecondary
                                }
                                MouseArea {
                                    anchors.fill: parent
                                    cursorShape: Qt.PointingHandCursor
                                    onClicked: pane.controller.rescanStrings(modelData, pane.controller.stringsIncludeExec)
                                }
                            }
                        }
                    }
                }

                // Include executable segments toggle
                Rectangle {
                    height: 22
                    implicitWidth: execLbl.implicitWidth + 12
                    radius: 3
                    color: pane.controller.stringsIncludeExec ? theme.bgSelection : theme.bgSurface
                    border.color: pane.controller.stringsIncludeExec ? theme.accent : theme.borderSubtle
                    border.width: 1
                    Text {
                        id: execLbl
                        anchors.centerIn: parent
                        text: "+Exec"
                        font.family: Theme.fontUi
                        font.pixelSize: 10
                        font.weight: pane.controller.stringsIncludeExec ? Font.DemiBold : Font.Normal
                        color: pane.controller.stringsIncludeExec ? theme.textPrimary : theme.textSecondary
                    }
                    MouseArea {
                        anchors.fill: parent
                        cursorShape: Qt.PointingHandCursor
                        onClicked: pane.controller.rescanStrings(pane.controller.stringsMinLen, !pane.controller.stringsIncludeExec)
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
                                { id: "xrefs", label: "Xrefs" },
                                { id: "len", label: "Len" }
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
                    text: pane.controller.stringsBusy
                          ? "Scanning..."
                          : (pane.model.filteredCount + " / " + pane.model.totalCount)
                    font.family: Theme.fontMono
                    font.pixelSize: 10
                    color: pane.controller.stringsBusy ? theme.accent : theme.textMuted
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
                    Layout.preferredWidth: 64
                    text: "ENC"
                    font.family: Theme.fontMono
                    font.pixelSize: 10
                    font.weight: Font.DemiBold
                    color: theme.textMuted
                }
                Text {
                    Layout.preferredWidth: 46
                    text: "LEN"
                    font.family: Theme.fontMono
                    font.pixelSize: 10
                    font.weight: Font.DemiBold
                    color: theme.textMuted
                }
                Text {
                    Layout.preferredWidth: 82
                    text: "SECTION"
                    font.family: Theme.fontMono
                    font.pixelSize: 10
                    font.weight: Font.DemiBold
                    color: theme.textMuted
                }
                Text {
                    Layout.preferredWidth: 62
                    text: "XREFS"
                    font.family: Theme.fontMono
                    font.pixelSize: 10
                    font.weight: Font.DemiBold
                    color: theme.textMuted
                }
                Text {
                    Layout.fillWidth: true
                    text: "STRING"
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

        // Virtualized strings table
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
                required property string vaHex
                required property string fileOffsetHex
                required property string fileOffsetQuery
                required property string lenText
                required property string encodingLabel
                required property string section
                required property string text
                required property int xrefCount
                required property string firstXrefHex

                width: listView.width
                height: 24
                color: rowMa.containsMouse
                       ? theme.bgHover
                       : (index % 2 === 1 ? theme.bgCanvas : "transparent")

                MouseArea {
                    id: rowMa
                    anchors.fill: parent
                    hoverEnabled: true
                    cursorShape: Qt.PointingHandCursor
                    onDoubleClicked: pane.jumpToString(rowItem.vaHex, rowItem.fileOffsetQuery)
                }

                RowLayout {
                    anchors.fill: parent
                    anchors.leftMargin: 10
                    anchors.rightMargin: 10
                    spacing: 8

                    Text {
                        Layout.preferredWidth: 102
                        text: rowItem.vaHex
                        font.family: Theme.fontMono
                        font.pixelSize: 11
                        color: theme.syntaxAddr
                        elide: Text.ElideRight
                    }
                    Text {
                        Layout.preferredWidth: 64
                        text: rowItem.encodingLabel
                        font.family: Theme.fontMono
                        font.pixelSize: 10
                        color: theme.textSecondary
                    }
                    Text {
                        Layout.preferredWidth: 46
                        text: rowItem.lenText
                        font.family: Theme.fontMono
                        font.pixelSize: 10
                        color: theme.textMuted
                    }
                    Text {
                        Layout.preferredWidth: 82
                        text: rowItem.section
                        font.family: Theme.fontMono
                        font.pixelSize: 10
                        color: theme.textSecondary
                        elide: Text.ElideRight
                    }

                    // Clickable Xref count pill
                    Item {
                        Layout.preferredWidth: 62
                        Layout.fillHeight: true

                        Rectangle {
                            anchors.verticalCenter: parent.verticalCenter
                            height: 17
                            implicitWidth: xrTxt.implicitWidth + 10
                            radius: 3
                            color: rowItem.xrefCount > 0 ? theme.bgSelection : "transparent"
                            border.color: rowItem.xrefCount > 0 ? theme.accent : "transparent"
                            border.width: 1

                            Text {
                                id: xrTxt
                                anchors.centerIn: parent
                                text: rowItem.xrefCount > 0 ? (rowItem.xrefCount + " ->") : "0"
                                font.family: Theme.fontMono
                                font.pixelSize: 10
                                font.weight: rowItem.xrefCount > 0 ? Font.DemiBold : Font.Normal
                                color: rowItem.xrefCount > 0 ? theme.accent : theme.textMuted
                            }

                            MouseArea {
                                anchors.fill: parent
                                enabled: rowItem.xrefCount > 0 && rowItem.firstXrefHex.length > 0
                                cursorShape: enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
                                onClicked: pane.jumpToXref(rowItem.firstXrefHex)
                            }
                        }
                    }

                    Text {
                        Layout.fillWidth: true
                        text: rowItem.text
                        font.family: Theme.fontMono
                        font.pixelSize: 11
                        color: theme.syntaxImm
                        elide: Text.ElideRight
                    }
                }
            }

            Text {
                anchors.centerIn: parent
                visible: listView.count === 0
                text: pane.controller.stringsBusy
                      ? "Scanning mapped segments for ASCII & UTF-16 strings..."
                      : "No strings match the current filter."
                font.family: Theme.fontUi
                font.pixelSize: 12
                color: theme.textMuted
            }
        }
    }
}
