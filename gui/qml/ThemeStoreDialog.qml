// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import com.fulgurite.gui

Popup {
    id: dialog
    required property ThemeBridge theme
    required property ThemeListModel installedModel
    required property StoreSearchModel storeModel

    signal requestImportFile()

    property int activeTab: 0
    property string kindFilter: "all"

    anchors.centerIn: Overlay.overlay
    width: 780
    height: 560
    padding: 0
    modal: true
    focus: true
    closePolicy: Popup.CloseOnEscape | Popup.CloseOnPressOutside

    background: Rectangle {
        color: theme.bgElevated
        border.color: theme.borderStrong
        border.width: 1
        radius: Theme.radiusLg
    }

    ColumnLayout {
        anchors.fill: parent
        spacing: 0

        // Header
        RowLayout {
            Layout.fillWidth: true
            Layout.margins: 14
            spacing: 10

            ColumnLayout {
                spacing: 2
                Text {
                    text: "Themes & VS Code Theme Store"
                    font.family: Theme.fontUi
                    font.pixelSize: 15
                    font.weight: Font.DemiBold
                    color: theme.textPrimary
                }
                Text {
                    text: "Active: " + theme.activeThemeName + " (" + theme.themeCount + " installed)"
                    font.family: Theme.fontUi
                    font.pixelSize: 11
                    color: theme.textSecondary
                }
            }

            Item { Layout.fillWidth: true }

            Button {
                text: "Import .vsix / .json..."
                onClicked: dialog.requestImportFile()
                background: Rectangle {
                    color: parent.hovered ? theme.bgHover : theme.bgSurface
                    border.color: theme.borderStrong
                    border.width: 1
                    radius: Theme.radiusSm
                }
                contentItem: Text {
                    text: parent.text
                    color: theme.textPrimary
                    font.family: Theme.fontUi
                    font.pixelSize: 11
                    leftPadding: 10
                    rightPadding: 10
                    topPadding: 5
                    bottomPadding: 5
                }
            }

            Button {
                text: "Close"
                onClicked: dialog.close()
                background: Rectangle {
                    color: parent.hovered ? theme.bgHover : "transparent"
                    radius: Theme.radiusSm
                }
                contentItem: Text {
                    text: parent.text
                    color: theme.textSecondary
                    font.family: Theme.fontUi
                    font.pixelSize: 11
                    leftPadding: 8
                    rightPadding: 8
                }
            }
        }

        // Tabs bar
        RowLayout {
            Layout.fillWidth: true
            Layout.leftMargin: 14
            Layout.rightMargin: 14
            spacing: 8

            Repeater {
                model: [
                    { idx: 0, label: "Installed (" + theme.themeCount + ")" },
                    { idx: 1, label: "VS Code Store (Open VSX)" }
                ]
                delegate: Rectangle {
                    required property var modelData
                    height: 28
                    implicitWidth: tabText.implicitWidth + 20
                    radius: Theme.radiusSm
                    color: dialog.activeTab === modelData.idx ? theme.bgSelection : theme.bgSurface
                    border.color: dialog.activeTab === modelData.idx ? theme.accent : theme.borderSubtle
                    border.width: 1
                    Text {
                        id: tabText
                        anchors.centerIn: parent
                        text: modelData.label
                        font.family: Theme.fontUi
                        font.pixelSize: 11
                        font.weight: dialog.activeTab === modelData.idx ? Font.DemiBold : Font.Normal
                        color: dialog.activeTab === modelData.idx ? theme.textPrimary : theme.textSecondary
                    }
                    MouseArea {
                        anchors.fill: parent
                        cursorShape: Qt.PointingHandCursor
                        onClicked: dialog.activeTab = modelData.idx
                    }
                }
            }

            Item { Layout.fillWidth: true }

            Text {
                visible: theme.statusMessage.length > 0
                text: theme.statusMessage
                font.family: Theme.fontUi
                font.pixelSize: 11
                color: theme.textSecondary
                elide: Text.ElideRight
            }
        }

        Rectangle {
            Layout.fillWidth: true
            Layout.topMargin: 10
            Layout.preferredHeight: 1
            color: theme.borderSubtle
        }

        // TAB 0: Installed themes
        ColumnLayout {
            visible: dialog.activeTab === 0
            Layout.fillWidth: true
            Layout.fillHeight: true
            Layout.margins: 12
            spacing: 10

            RowLayout {
                Layout.fillWidth: true
                spacing: 8

                TextField {
                    id: localFilter
                    Layout.fillWidth: true
                    implicitHeight: 30
                    placeholderText: "Filter installed themes..."
                    placeholderTextColor: theme.textMuted
                    color: theme.textPrimary
                    font.family: Theme.fontUi
                    font.pixelSize: 12
                    selectByMouse: true
                    onTextChanged: dialog.installedModel.setFilter(text, dialog.kindFilter)
                    background: Rectangle {
                        color: theme.bgSurface
                        border.color: parent.activeFocus ? theme.accent : theme.borderSubtle
                        border.width: 1
                        radius: Theme.radiusSm
                    }
                }

                Repeater {
                    model: [
                        { id: "all", label: "All" },
                        { id: "dark", label: "Dark" },
                        { id: "light", label: "Light" }
                    ]
                    delegate: Rectangle {
                        required property var modelData
                        height: 30
                        implicitWidth: kLbl.implicitWidth + 16
                        radius: Theme.radiusSm
                        color: dialog.kindFilter === modelData.id ? theme.bgSelection : theme.bgSurface
                        border.color: dialog.kindFilter === modelData.id ? theme.accent : theme.borderSubtle
                        border.width: 1
                        Text {
                            id: kLbl
                            anchors.centerIn: parent
                            text: modelData.label
                            font.family: Theme.fontUi
                            font.pixelSize: 11
                            color: dialog.kindFilter === modelData.id ? theme.textPrimary : theme.textSecondary
                        }
                        MouseArea {
                            anchors.fill: parent
                            cursorShape: Qt.PointingHandCursor
                            onClicked: {
                                dialog.kindFilter = modelData.id
                                dialog.installedModel.setFilter(localFilter.text, dialog.kindFilter)
                            }
                        }
                    }
                }
            }

            GridView {
                id: themeGrid
                Layout.fillWidth: true
                Layout.fillHeight: true
                clip: true
                cellWidth: Math.floor(width / 2)
                cellHeight: 84
                model: dialog.installedModel
                boundsBehavior: Flickable.StopAtBounds
                ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }

                delegate: Item {
                    id: cardWrap
                    required property string themeId
                    required property string name
                    required property string author
                    required property string kind
                    required property string sourceLabel
                    required property bool isBuiltin
                    required property bool isActive
                    required property string swatchBg
                    required property string swatchSurface
                    required property string swatchAccent
                    required property string swatchFlow
                    required property string swatchSym
                    required property string swatchImm

                    width: themeGrid.cellWidth
                    height: themeGrid.cellHeight

                    Rectangle {
                        anchors.fill: parent
                        anchors.margins: 4
                        radius: Theme.radiusMd
                        color: cardWrap.isActive ? theme.bgSelection : (cardMa.containsMouse ? theme.bgHover : theme.bgSurface)
                        border.color: cardWrap.isActive ? theme.accent : theme.borderSubtle
                        border.width: cardWrap.isActive ? 2 : 1

                        ColumnLayout {
                            anchors.fill: parent
                            anchors.margins: 10
                            spacing: 6

                            RowLayout {
                                Layout.fillWidth: true
                                spacing: 6

                                Text {
                                    Layout.fillWidth: true
                                    text: cardWrap.name
                                    font.family: Theme.fontUi
                                    font.pixelSize: 12
                                    font.weight: Font.DemiBold
                                    color: theme.textPrimary
                                    elide: Text.ElideRight
                                }

                                Text {
                                    text: cardWrap.sourceLabel
                                    font.family: Theme.fontMono
                                    font.pixelSize: 9
                                    color: theme.textMuted
                                }

                                Button {
                                    visible: !cardWrap.isBuiltin
                                    text: "Remove"
                                    implicitHeight: 18
                                    onClicked: theme.removeTheme(cardWrap.themeId)
                                    background: Rectangle {
                                        color: parent.hovered ? theme.confLow : "transparent"
                                        radius: 3
                                    }
                                    contentItem: Text {
                                        text: parent.text
                                        color: theme.textSecondary
                                        font.family: Theme.fontUi
                                        font.pixelSize: 9
                                        leftPadding: 4
                                        rightPadding: 4
                                    }
                                }
                            }

                            RowLayout {
                                Layout.fillWidth: true
                                spacing: 6

                                Text {
                                    Layout.fillWidth: true
                                    text: cardWrap.author + " · " + cardWrap.kind
                                    font.family: Theme.fontUi
                                    font.pixelSize: 10
                                    color: theme.textSecondary
                                    elide: Text.ElideRight
                                }

                                // 6-swatch live palette preview
                                Row {
                                    spacing: 3
                                    Repeater {
                                        model: [
                                            cardWrap.swatchBg,
                                            cardWrap.swatchSurface,
                                            cardWrap.swatchAccent,
                                            cardWrap.swatchFlow,
                                            cardWrap.swatchSym,
                                            cardWrap.swatchImm
                                        ]
                                        delegate: Rectangle {
                                            required property string modelData
                                            width: 12
                                            height: 12
                                            radius: 3
                                            color: modelData
                                            border.color: theme.borderStrong
                                            border.width: 1
                                        }
                                    }
                                }
                            }
                        }

                        MouseArea {
                            id: cardMa
                            anchors.fill: parent
                            hoverEnabled: true
                            cursorShape: Qt.PointingHandCursor
                            onClicked: theme.selectTheme(cardWrap.themeId)
                        }
                    }
                }
            }
        }

        // TAB 1: Open VSX Store (explicit opt-in search only)
        ColumnLayout {
            visible: dialog.activeTab === 1
            Layout.fillWidth: true
            Layout.fillHeight: true
            Layout.margins: 12
            spacing: 10

            RowLayout {
                Layout.fillWidth: true
                spacing: 8

                TextField {
                    id: storeQuery
                    Layout.fillWidth: true
                    implicitHeight: 32
                    placeholderText: "Search Open VSX themes (e.g. catppuccin, dracula, tokyo night)..."
                    placeholderTextColor: theme.textMuted
                    color: theme.textPrimary
                    font.family: Theme.fontUi
                    font.pixelSize: 12
                    selectByMouse: true
                    Keys.onReturnPressed: theme.searchStore(text)
                    background: Rectangle {
                        color: theme.bgSurface
                        border.color: parent.activeFocus ? theme.accent : theme.borderSubtle
                        border.width: 1
                        radius: Theme.radiusSm
                    }
                }

                Button {
                    text: theme.storeBusy ? "Working..." : "Search"
                    enabled: !theme.storeBusy
                    implicitHeight: 32
                    onClicked: theme.searchStore(storeQuery.text)
                    background: Rectangle {
                        color: theme.accent
                        radius: Theme.radiusSm
                    }
                    contentItem: Text {
                        text: parent.text
                        color: theme.accentFg
                        font.family: Theme.fontUi
                        font.pixelSize: 12
                        font.weight: Font.DemiBold
                        leftPadding: 14
                        rightPadding: 14
                        horizontalAlignment: Text.AlignHCenter
                        verticalAlignment: Text.AlignVCenter
                    }
                }
            }

            Text {
                text: "No network requests are made until you click Search. Every installed theme is checked with WCAG 2.1 contrast repair."
                font.family: Theme.fontUi
                font.pixelSize: 11
                color: theme.textMuted
            }

            ListView {
                id: storeList
                Layout.fillWidth: true
                Layout.fillHeight: true
                clip: true
                spacing: 6
                model: dialog.storeModel
                boundsBehavior: Flickable.StopAtBounds
                ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }

                delegate: Rectangle {
                    id: storeRow
                    required property int index
                    required property string namespace
                    required property string displayName
                    required property string version
                    required property string description
                    required property string downloadsText

                    width: storeList.width
                    height: 64
                    radius: Theme.radiusMd
                    color: theme.bgSurface
                    border.color: theme.borderSubtle
                    border.width: 1

                    RowLayout {
                        anchors.fill: parent
                        anchors.margins: 10
                        spacing: 10

                        ColumnLayout {
                            Layout.fillWidth: true
                            spacing: 2
                            RowLayout {
                                spacing: 8
                                Text {
                                    text: storeRow.displayName
                                    font.family: Theme.fontUi
                                    font.pixelSize: 12
                                    font.weight: Font.DemiBold
                                    color: theme.textPrimary
                                }
                                Text {
                                    text: storeRow.namespace + " · v" + storeRow.version + " · " + storeRow.downloadsText
                                    font.family: Theme.fontMono
                                    font.pixelSize: 10
                                    color: theme.textMuted
                                }
                            }
                            Text {
                                Layout.fillWidth: true
                                text: storeRow.description
                                font.family: Theme.fontUi
                                font.pixelSize: 11
                                color: theme.textSecondary
                                elide: Text.ElideRight
                            }
                        }

                        Button {
                            text: "Install & Apply"
                            enabled: !theme.storeBusy
                            implicitHeight: 28
                            onClicked: theme.installStoreEntry(storeRow.index)
                            background: Rectangle {
                                color: parent.hovered ? Qt.lighter(theme.accent, 1.08) : theme.accent
                                radius: Theme.radiusSm
                            }
                            contentItem: Text {
                                text: parent.text
                                color: theme.accentFg
                                font.family: Theme.fontUi
                                font.pixelSize: 11
                                font.weight: Font.DemiBold
                                leftPadding: 10
                                rightPadding: 10
                                horizontalAlignment: Text.AlignHCenter
                                verticalAlignment: Text.AlignVCenter
                            }
                        }
                    }
                }
            }
        }
    }
}
