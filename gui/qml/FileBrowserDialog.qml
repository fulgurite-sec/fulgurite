// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import com.fulgurite.gui

Popup {
    id: dlg
    required property ThemeBridge theme
    required property AppController controller
    required property FileBrowserModel fileModel

    property string pickerMode: "binary"
    property var placesList: []
    property var recentList: []

    signal fileChosen(string path, string mode)
    signal useSystemPicker(string mode)

    anchors.centerIn: Overlay.overlay
    width: Math.min(900, Overlay.overlay ? Overlay.overlay.width - 64 : 900)
    height: Math.min(600, Overlay.overlay ? Overlay.overlay.height - 64 : 600)
    padding: 0
    modal: true
    focus: true
    closePolicy: Popup.CloseOnEscape | Popup.CloseOnPressOutside

    function parseJsonArray(raw) {
        try {
            var arr = JSON.parse(raw)
            return Array.isArray(arr) ? arr : []
        } catch (e) {
            return []
        }
    }

    function openWithMode(mode, startDir) {
        dlg.pickerMode = mode
        dlg.placesList = dlg.parseJsonArray(dlg.fileModel.placesJson)
        dlg.recentList = dlg.parseJsonArray(dlg.controller.recentFilesJson)
        dlg.fileModel.applyMode(mode)
        filterInput.text = ""
        dlg.fileModel.applyNameFilter("")
        dlg.fileModel.openDirectory(startDir || "")
        pathInput.text = dlg.fileModel.currentDir
        dlg.open()
        pathInput.forceActiveFocus()
        pathInput.selectAll()
    }

    function openForBinary(startDir) {
        dlg.openWithMode("binary", startDir)
    }

    function openForTheme(startDir) {
        dlg.openWithMode("theme", startDir)
    }

    function submitPath() {
        var resolved = dlg.fileModel.resolveInput(pathInput.text)
        if (resolved.length > 0) {
            dlg.close()
            dlg.fileChosen(resolved, dlg.pickerMode)
        } else if (dlg.fileModel.errorText.length === 0) {
            // Navigated into a directory; sync path bar and reset filter.
            pathInput.text = dlg.fileModel.currentDir
            filterInput.text = ""
            dlg.fileModel.applyNameFilter("")
        }
    }

    Connections {
        target: dlg.fileModel
        function onCurrentDirChanged() {
            if (dlg.fileModel.selectedPath.length === 0) {
                pathInput.text = dlg.fileModel.currentDir
            }
        }
        function onSelectedPathChanged() {
            if (dlg.fileModel.selectedPath.length > 0) {
                pathInput.text = dlg.fileModel.selectedPath
            }
        }
    }

    background: Rectangle {
        color: dlg.theme.bgElevated
        border.color: dlg.theme.borderStrong
        border.width: 1
        radius: Theme.radiusLg
    }

    ColumnLayout {
        anchors.fill: parent
        spacing: 0

        // Header bar
        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: 42
            color: dlg.theme.bgSurface
            radius: Theme.radiusLg

            RowLayout {
                anchors.fill: parent
                anchors.leftMargin: 14
                anchors.rightMargin: 10
                spacing: 10

                Image {
                    width: 20
                    height: 20
                    source: "qrc:/qt/qml/com/fulgurite/gui/assets/logo-512.png"
                    sourceSize.width: 40
                    sourceSize.height: 40
                    fillMode: Image.PreserveAspectFit
                    smooth: true
                    mipmap: true
                }

                Text {
                    text: dlg.pickerMode === "theme"
                          ? "Import VS Code Theme (.vsix / .json)"
                          : "Open ELF or PE Binary"
                    font.family: Theme.fontUi
                    font.pixelSize: 13
                    font.weight: Font.DemiBold
                    color: dlg.theme.textPrimary
                }

                Text {
                    text: dlg.fileModel.filteredCount + " of " + dlg.fileModel.totalCount + " items"
                    font.family: Theme.fontMono
                    font.pixelSize: 10
                    color: dlg.theme.textMuted
                }

                Item { Layout.fillWidth: true }

                Rectangle {
                    width: 26
                    height: 24
                    radius: 4
                    color: closeDlgMa.containsMouse ? dlg.theme.bgHover : "transparent"
                    Text {
                        anchors.centerIn: parent
                        text: "×"
                        font.family: Theme.fontUi
                        font.pixelSize: 16
                        color: dlg.theme.textSecondary
                    }
                    MouseArea {
                        id: closeDlgMa
                        anchors.fill: parent
                        hoverEnabled: true
                        cursorShape: Qt.PointingHandCursor
                        onClicked: dlg.close()
                    }
                }
            }

            Rectangle {
                anchors.bottom: parent.bottom
                anchors.left: parent.left
                anchors.right: parent.right
                height: 1
                color: dlg.theme.borderSubtle
            }
        }

        // Editable path bar + filename filter + hidden toggle
        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: 42
            color: dlg.theme.bgElevated

            RowLayout {
                anchors.fill: parent
                anchors.leftMargin: 12
                anchors.rightMargin: 12
                spacing: 8

                // Up to parent directory
                Rectangle {
                    width: 28
                    height: 28
                    radius: Theme.radiusSm
                    color: upMa.containsMouse ? dlg.theme.bgHover : dlg.theme.bgSurface
                    border.color: dlg.theme.borderSubtle
                    border.width: 1
                    Text {
                        anchors.centerIn: parent
                        text: "↑"
                        font.family: Theme.fontMono
                        font.pixelSize: 13
                        color: dlg.theme.textPrimary
                    }
                    MouseArea {
                        id: upMa
                        anchors.fill: parent
                        hoverEnabled: true
                        cursorShape: Qt.PointingHandCursor
                        onClicked: dlg.fileModel.goUp()
                    }
                }

                // Editable, pasteable path input
                TextField {
                    id: pathInput
                    Layout.fillWidth: true
                    implicitHeight: 28
                    placeholderText: "Paste or type a file or folder path (e.g. /usr/bin/ls, ~/Downloads/sample.exe)..."
                    placeholderTextColor: dlg.theme.textMuted
                    color: dlg.theme.textPrimary
                    font.family: Theme.fontMono
                    font.pixelSize: 12
                    leftPadding: 10
                    rightPadding: 10
                    topPadding: 4
                    bottomPadding: 4
                    selectByMouse: true
                    background: Rectangle {
                        color: dlg.theme.bgCanvas
                        border.color: parent.activeFocus ? dlg.theme.accent : dlg.theme.borderStrong
                        border.width: 1
                        radius: Theme.radiusSm
                    }
                    Keys.onReturnPressed: dlg.submitPath()
                    Keys.onEnterPressed: dlg.submitPath()
                }

                // Live filename filter
                TextField {
                    id: filterInput
                    Layout.preferredWidth: 185
                    implicitHeight: 28
                    placeholderText: "Filter files..."
                    placeholderTextColor: dlg.theme.textMuted
                    color: dlg.theme.textPrimary
                    font.family: Theme.fontMono
                    font.pixelSize: 11
                    leftPadding: 8
                    rightPadding: 8
                    topPadding: 4
                    bottomPadding: 4
                    selectByMouse: true
                    background: Rectangle {
                        color: dlg.theme.bgCanvas
                        border.color: parent.activeFocus ? dlg.theme.accent : dlg.theme.borderSubtle
                        border.width: 1
                        radius: Theme.radiusSm
                    }
                    onTextChanged: dlg.fileModel.applyNameFilter(text)
                }

                // Show hidden (.dotfiles) toggle
                Rectangle {
                    height: 28
                    implicitWidth: hidLbl.implicitWidth + 14
                    radius: Theme.radiusSm
                    color: dlg.fileModel.showHidden
                           ? dlg.theme.bgSelection
                           : (hidMa.containsMouse ? dlg.theme.bgHover : dlg.theme.bgSurface)
                    border.color: dlg.fileModel.showHidden ? dlg.theme.accent : dlg.theme.borderSubtle
                    border.width: 1
                    Text {
                        id: hidLbl
                        anchors.centerIn: parent
                        text: "Hidden"
                        font.family: Theme.fontUi
                        font.pixelSize: 11
                        color: dlg.fileModel.showHidden ? dlg.theme.textPrimary : dlg.theme.textSecondary
                    }
                    MouseArea {
                        id: hidMa
                        anchors.fill: parent
                        hoverEnabled: true
                        cursorShape: Qt.PointingHandCursor
                        onClicked: dlg.fileModel.toggleHidden()
                    }
                }
            }

            Rectangle {
                anchors.bottom: parent.bottom
                anchors.left: parent.left
                anchors.right: parent.right
                height: 1
                color: dlg.theme.borderSubtle
            }
        }

        // Inline error bar
        Rectangle {
            visible: dlg.fileModel.errorText.length > 0
            Layout.fillWidth: true
            Layout.preferredHeight: 28
            color: Qt.rgba(0.55, 0.14, 0.16, 0.24)

            Text {
                anchors.verticalCenter: parent.verticalCenter
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.leftMargin: 14
                anchors.rightMargin: 14
                text: dlg.fileModel.errorText
                font.family: Theme.fontUi
                font.pixelSize: 11
                color: dlg.theme.confLow
                elide: Text.ElideRight
            }

            Rectangle {
                anchors.bottom: parent.bottom
                anchors.left: parent.left
                anchors.right: parent.right
                height: 1
                color: dlg.theme.confLow
            }
        }

        // Main body: Places/Recent sidebar + virtualized directory listing
        RowLayout {
            Layout.fillWidth: true
            Layout.fillHeight: true
            spacing: 0

            // Left sidebar: Places + Recent Binaries
            Rectangle {
                Layout.preferredWidth: 196
                Layout.fillHeight: true
                color: dlg.theme.bgSurface

                Flickable {
                    anchors.fill: parent
                    contentHeight: sidebarCol.implicitHeight + 16
                    clip: true
                    boundsBehavior: Flickable.StopAtBounds

                    ColumnLayout {
                        id: sidebarCol
                        width: parent.width
                        spacing: 2

                        Text {
                            Layout.topMargin: 10
                            Layout.leftMargin: 12
                            Layout.bottomMargin: 4
                            text: "PLACES"
                            font.family: Theme.fontMono
                            font.pixelSize: 9
                            font.weight: Font.Bold
                            color: dlg.theme.textMuted
                        }

                        Repeater {
                            model: dlg.placesList
                            delegate: Rectangle {
                                id: placeRow
                                required property var modelData
                                Layout.fillWidth: true
                                Layout.leftMargin: 6
                                Layout.rightMargin: 6
                                height: 28
                                radius: Theme.radiusSm
                                color: dlg.fileModel.currentDir === placeRow.modelData.path
                                       ? dlg.theme.bgSelection
                                       : (placeMa.containsMouse ? dlg.theme.bgHover : "transparent")

                                Text {
                                    anchors.verticalCenter: parent.verticalCenter
                                    anchors.left: parent.left
                                    anchors.right: parent.right
                                    anchors.leftMargin: 10
                                    anchors.rightMargin: 8
                                    text: placeRow.modelData.label
                                    font.family: Theme.fontUi
                                    font.pixelSize: 12
                                    color: dlg.fileModel.currentDir === placeRow.modelData.path
                                           ? dlg.theme.textPrimary
                                           : dlg.theme.textSecondary
                                    elide: Text.ElideRight
                                }

                                MouseArea {
                                    id: placeMa
                                    anchors.fill: parent
                                    hoverEnabled: true
                                    cursorShape: Qt.PointingHandCursor
                                    onClicked: {
                                        filterInput.text = ""
                                        dlg.fileModel.applyNameFilter("")
                                        dlg.fileModel.openDirectory(placeRow.modelData.path)
                                    }
                                }
                            }
                        }

                        Text {
                            visible: dlg.pickerMode === "binary" && dlg.recentList.length > 0
                            Layout.topMargin: 14
                            Layout.leftMargin: 12
                            Layout.bottomMargin: 4
                            text: "RECENT"
                            font.family: Theme.fontMono
                            font.pixelSize: 9
                            font.weight: Font.Bold
                            color: dlg.theme.textMuted
                        }

                        Repeater {
                            model: dlg.pickerMode === "binary" ? dlg.recentList : []
                            delegate: Rectangle {
                                id: recSideRow
                                required property var modelData
                                Layout.fillWidth: true
                                Layout.leftMargin: 6
                                Layout.rightMargin: 6
                                height: 28
                                radius: Theme.radiusSm
                                color: recSideMa.containsMouse ? dlg.theme.bgHover : "transparent"

                                Text {
                                    anchors.verticalCenter: parent.verticalCenter
                                    anchors.left: parent.left
                                    anchors.right: parent.right
                                    anchors.leftMargin: 10
                                    anchors.rightMargin: 8
                                    text: recSideRow.modelData.name
                                    font.family: Theme.fontMono
                                    font.pixelSize: 11
                                    color: dlg.theme.textPrimary
                                    elide: Text.ElideRight
                                }

                                MouseArea {
                                    id: recSideMa
                                    anchors.fill: parent
                                    hoverEnabled: true
                                    cursorShape: Qt.PointingHandCursor
                                    onClicked: {
                                        dlg.close()
                                        dlg.fileChosen(recSideRow.modelData.path, dlg.pickerMode)
                                    }
                                }
                            }
                        }
                    }
                }

                Rectangle {
                    anchors.top: parent.top
                    anchors.bottom: parent.bottom
                    anchors.right: parent.right
                    width: 1
                    color: dlg.theme.borderSubtle
                }
            }

            // Right virtualized directory list
            ColumnLayout {
                Layout.fillWidth: true
                Layout.fillHeight: true
                spacing: 0

                // Column header
                Rectangle {
                    Layout.fillWidth: true
                    Layout.preferredHeight: 24
                    color: dlg.theme.bgCanvas

                    RowLayout {
                        anchors.fill: parent
                        anchors.leftMargin: 12
                        anchors.rightMargin: 12
                        spacing: 10

                        Text {
                            Layout.preferredWidth: 44
                            text: "TYPE"
                            font.family: Theme.fontMono
                            font.pixelSize: 9
                            font.weight: Font.Bold
                            color: dlg.theme.textMuted
                        }
                        Text {
                            Layout.fillWidth: true
                            text: "NAME"
                            font.family: Theme.fontMono
                            font.pixelSize: 9
                            font.weight: Font.Bold
                            color: dlg.theme.textMuted
                        }
                        Text {
                            Layout.preferredWidth: 74
                            horizontalAlignment: Text.AlignRight
                            text: "SIZE"
                            font.family: Theme.fontMono
                            font.pixelSize: 9
                            font.weight: Font.Bold
                            color: dlg.theme.textMuted
                        }
                    }

                    Rectangle {
                        anchors.bottom: parent.bottom
                        anchors.left: parent.left
                        anchors.right: parent.right
                        height: 1
                        color: dlg.theme.borderSubtle
                    }
                }

                ListView {
                    id: fileList
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    clip: true
                    model: dlg.fileModel
                    boundsBehavior: Flickable.StopAtBounds
                    ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }

                    delegate: Rectangle {
                        id: entryRow
                        required property string name
                        required property string fullPath
                        required property bool isDir
                        required property bool isSymlink
                        required property string sizeText
                        required property string kindBadge
                        required property bool isSelected

                        width: fileList.width
                        height: 28
                        color: entryRow.isSelected
                               ? dlg.theme.bgSelection
                               : (entryMa.containsMouse ? dlg.theme.bgHover : "transparent")

                        RowLayout {
                            anchors.fill: parent
                            anchors.leftMargin: 12
                            anchors.rightMargin: 12
                            spacing: 10

                            Rectangle {
                                Layout.preferredWidth: 44
                                height: 18
                                radius: 3
                                color: entryRow.isDir ? dlg.theme.bgSelection : dlg.theme.bgSurface
                                border.color: entryRow.isDir ? dlg.theme.accent : dlg.theme.borderSubtle
                                border.width: 1

                                Text {
                                    anchors.centerIn: parent
                                    text: entryRow.kindBadge
                                    font.family: Theme.fontMono
                                    font.pixelSize: 9
                                    font.weight: Font.DemiBold
                                    color: entryRow.isDir ? dlg.theme.accent : dlg.theme.textMuted
                                }
                            }

                            Text {
                                Layout.fillWidth: true
                                text: entryRow.name
                                font.family: Theme.fontMono
                                font.pixelSize: 12
                                font.weight: entryRow.isDir ? Font.DemiBold : Font.Normal
                                color: entryRow.isDir ? dlg.theme.textPrimary : dlg.theme.textSecondary
                                elide: Text.ElideMiddle
                            }

                            Text {
                                Layout.preferredWidth: 74
                                horizontalAlignment: Text.AlignRight
                                text: entryRow.sizeText
                                font.family: Theme.fontMono
                                font.pixelSize: 10
                                color: dlg.theme.textMuted
                            }
                        }

                        MouseArea {
                            id: entryMa
                            anchors.fill: parent
                            hoverEnabled: true
                            cursorShape: Qt.PointingHandCursor
                            onClicked: {
                                dlg.fileModel.selectEntry(entryRow.fullPath)
                            }
                            onDoubleClicked: {
                                if (entryRow.isDir) {
                                    filterInput.text = ""
                                    dlg.fileModel.applyNameFilter("")
                                    dlg.fileModel.openDirectory(entryRow.fullPath)
                                } else {
                                    dlg.close()
                                    dlg.fileChosen(entryRow.fullPath, dlg.pickerMode)
                                }
                            }
                        }
                    }
                }
            }
        }

        // Footer bar
        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: 46
            color: dlg.theme.bgSurface
            radius: Theme.radiusLg

            Rectangle {
                anchors.top: parent.top
                anchors.left: parent.left
                anchors.right: parent.right
                height: 1
                color: dlg.theme.borderSubtle
            }

            RowLayout {
                anchors.fill: parent
                anchors.leftMargin: 12
                anchors.rightMargin: 12
                spacing: 8

                Button {
                    text: "System Picker…"
                    onClicked: {
                        dlg.close()
                        dlg.useSystemPicker(dlg.pickerMode)
                    }
                    background: Rectangle {
                        color: parent.hovered ? dlg.theme.bgHover : dlg.theme.bgElevated
                        border.color: dlg.theme.borderSubtle
                        border.width: 1
                        radius: Theme.radiusSm
                    }
                    contentItem: Text {
                        text: parent.text
                        color: dlg.theme.textSecondary
                        font.family: Theme.fontUi
                        font.pixelSize: 11
                        leftPadding: 10
                        rightPadding: 10
                        topPadding: 5
                        bottomPadding: 5
                    }
                }

                Item { Layout.fillWidth: true }

                Button {
                    text: "Cancel"
                    onClicked: dlg.close()
                    background: Rectangle {
                        color: parent.hovered ? dlg.theme.bgHover : dlg.theme.bgElevated
                        border.color: dlg.theme.borderStrong
                        border.width: 1
                        radius: Theme.radiusSm
                    }
                    contentItem: Text {
                        text: parent.text
                        color: dlg.theme.textPrimary
                        font.family: Theme.fontUi
                        font.pixelSize: 12
                        leftPadding: 14
                        rightPadding: 14
                        topPadding: 6
                        bottomPadding: 6
                    }
                }

                Button {
                    text: "Open"
                    onClicked: dlg.submitPath()
                    background: Rectangle {
                        color: parent.hovered ? Qt.lighter(dlg.theme.accent, 1.08) : dlg.theme.accent
                        radius: Theme.radiusSm
                    }
                    contentItem: Text {
                        text: parent.text
                        color: dlg.theme.accentFg
                        font.family: Theme.fontUi
                        font.pixelSize: 12
                        font.weight: Font.DemiBold
                        leftPadding: 18
                        rightPadding: 18
                        topPadding: 6
                        bottomPadding: 6
                    }
                }
            }
        }
    }
}
