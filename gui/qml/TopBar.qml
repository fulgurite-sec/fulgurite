// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import com.fulgurite.gui

Rectangle {
    id: bar
    required property ThemeBridge theme
    required property AppController controller
    property string activeView: "workbench"

    signal viewSelected(string viewId)
    signal openBinaryClicked()
    signal commandPaletteClicked()
    signal themeStoreClicked()
    signal diagnosticsClicked()
    signal settingsClicked()

    color: theme.bgElevated

    function mitColor(level) {
        if (level === "good") return theme.confCertain
        if (level === "warn") return theme.confMedium
        if (level === "bad") return theme.confLow
        return theme.textMuted
    }

    RowLayout {
        anchors.fill: parent
        anchors.leftMargin: 8
        anchors.rightMargin: 8
        spacing: 6

        // Brand + Open
        RowLayout {
            spacing: 7
            Image {
                width: 24
                height: 24
                source: "qrc:/qt/qml/com/fulgurite/gui/assets/logo-512.png"
                sourceSize.width: 48
                sourceSize.height: 48
                fillMode: Image.PreserveAspectFit
                smooth: true
                mipmap: true
            }
            Text {
                text: "Fulgurite"
                font.family: Theme.fontUi
                font.pixelSize: 13
                font.weight: Font.DemiBold
                color: theme.textPrimary
            }
        }

        // Binary name + arch + checksec badges
        RowLayout {
            visible: controller.hasBinary
            spacing: 6

            Rectangle {
                width: 1
                height: 16
                color: theme.borderSubtle
            }

            Text {
                Layout.maximumWidth: 165
                text: controller.binaryName
                font.family: Theme.fontMono
                font.pixelSize: 12
                font.weight: Font.DemiBold
                color: theme.textPrimary
                elide: Text.ElideMiddle
            }

            Text {
                text: controller.archChip
                font.family: Theme.fontMono
                font.pixelSize: 11
                color: theme.textSecondary
            }

            Repeater {
                model: [
                    { label: "PIE", level: controller.pieLevel },
                    { label: "NX", level: controller.nxLevel },
                    { label: controller.relroLabel, level: controller.relroLevel },
                    { label: "CANARY", level: controller.canaryLevel }
                ]
                delegate: Rectangle {
                    required property var modelData
                    height: 18
                    implicitWidth: badgeTxt.implicitWidth + 10
                    radius: 3
                    color: theme.bgSurface
                    border.color: bar.mitColor(modelData.level)
                    border.width: 1
                    Text {
                        id: badgeTxt
                        anchors.centerIn: parent
                        text: modelData.label
                        font.family: Theme.fontMono
                        font.pixelSize: 9
                        font.weight: Font.DemiBold
                        color: bar.mitColor(modelData.level)
                    }
                }
            }
        }

        Item { Layout.fillWidth: true }

        // Back / Forward
        RowLayout {
            spacing: 2
            Button {
                text: "<"
                enabled: controller.canGoBack
                implicitWidth: 26
                implicitHeight: 24
                onClicked: controller.goBack()
                background: Rectangle {
                    color: parent.hovered && parent.enabled ? theme.bgHover : "transparent"
                    radius: Theme.radiusSm
                }
                contentItem: Text {
                    text: parent.text
                    color: parent.enabled ? theme.textPrimary : theme.textMuted
                    font.family: Theme.fontMono
                    font.pixelSize: 12
                    horizontalAlignment: Text.AlignHCenter
                    verticalAlignment: Text.AlignVCenter
                }
            }
            Button {
                text: ">"
                enabled: controller.canGoForward
                implicitWidth: 26
                implicitHeight: 24
                onClicked: controller.goForward()
                background: Rectangle {
                    color: parent.hovered && parent.enabled ? theme.bgHover : "transparent"
                    radius: Theme.radiusSm
                }
                contentItem: Text {
                    text: parent.text
                    color: parent.enabled ? theme.textPrimary : theme.textMuted
                    font.family: Theme.fontMono
                    font.pixelSize: 12
                    horizontalAlignment: Text.AlignHCenter
                    verticalAlignment: Text.AlignVCenter
                }
            }
        }

        // View tabs (Workbench & CFG Graph active; Overview reserved for Step 6)
        Rectangle {
            height: 26
            implicitWidth: tabRow.implicitWidth + 6
            radius: Theme.radiusSm
            color: theme.bgSurface
            border.color: theme.borderSubtle
            border.width: 1

            RowLayout {
                id: tabRow
                anchors.centerIn: parent
                spacing: 2

                Rectangle {
                    height: 20
                    implicitWidth: wbTxt.implicitWidth + 14
                    radius: 3
                    color: bar.activeView === "workbench"
                           ? theme.bgSelection
                           : (wbMa.containsMouse ? theme.bgHover : "transparent")
                    border.color: bar.activeView === "workbench" ? theme.accent : "transparent"
                    border.width: 1
                    Text {
                        id: wbTxt
                        anchors.centerIn: parent
                        text: "Workbench"
                        font.family: Theme.fontUi
                        font.pixelSize: 11
                        font.weight: bar.activeView === "workbench" ? Font.DemiBold : Font.Normal
                        color: bar.activeView === "workbench" ? theme.textPrimary : theme.textSecondary
                    }
                    MouseArea {
                        id: wbMa
                        anchors.fill: parent
                        hoverEnabled: true
                        cursorShape: Qt.PointingHandCursor
                        onClicked: bar.viewSelected("workbench")
                    }
                }
                Rectangle {
                    height: 20
                    implicitWidth: cfgTxt.implicitWidth + 14
                    radius: 3
                    color: bar.activeView === "graph"
                           ? theme.bgSelection
                           : (cfgMa.containsMouse ? theme.bgHover : "transparent")
                    border.color: bar.activeView === "graph" ? theme.accent : "transparent"
                    border.width: 1
                    Text {
                        id: cfgTxt
                        anchors.centerIn: parent
                        text: "CFG Graph"
                        font.family: Theme.fontUi
                        font.pixelSize: 11
                        font.weight: bar.activeView === "graph" ? Font.DemiBold : Font.Normal
                        color: bar.activeView === "graph" ? theme.textPrimary : theme.textSecondary
                    }
                    MouseArea {
                        id: cfgMa
                        anchors.fill: parent
                        hoverEnabled: true
                        cursorShape: Qt.PointingHandCursor
                        onClicked: bar.viewSelected("graph")
                    }
                }
                Rectangle {
                    height: 20
                    implicitWidth: ovRow.implicitWidth + 14
                    radius: 3
                    color: bar.activeView === "overview"
                           ? theme.bgSelection
                           : (ovMa.containsMouse ? theme.bgHover : "transparent")
                    border.color: bar.activeView === "overview" ? theme.accent : "transparent"
                    border.width: 1
                    RowLayout {
                        id: ovRow
                        anchors.centerIn: parent
                        spacing: 4
                        Text {
                            text: "Overview"
                            font.family: Theme.fontUi
                            font.pixelSize: 11
                            font.weight: bar.activeView === "overview" ? Font.DemiBold : Font.Normal
                            color: bar.activeView === "overview" ? theme.textPrimary : theme.textSecondary
                        }
                        Rectangle {
                            visible: bar.controller.hasBinary && (bar.controller.ovRwxCount > 0 || bar.controller.ovAnomalyCount > 0)
                            width: 6
                            height: 6
                            radius: 3
                            color: bar.controller.ovRwxCount > 0 ? theme.confLow : theme.confMedium
                        }
                    }
                    MouseArea {
                        id: ovMa
                        anchors.fill: parent
                        hoverEnabled: true
                        cursorShape: Qt.PointingHandCursor
                        onClicked: bar.viewSelected("overview")
                    }
                }
            }
        }

        // Command Palette trigger pill
        Rectangle {
            height: 26
            Layout.preferredWidth: 185
            Layout.minimumWidth: 120
            Layout.maximumWidth: 210
            radius: Theme.radiusSm
            color: paletteMa.containsMouse ? theme.bgHover : theme.bgSurface
            border.color: paletteMa.containsMouse ? theme.borderStrong : theme.borderSubtle
            border.width: 1

            RowLayout {
                anchors.fill: parent
                anchors.leftMargin: 10
                anchors.rightMargin: 8
                Text {
                    Layout.fillWidth: true
                    text: "Go to address, symbol, or command..."
                    font.family: Theme.fontUi
                    font.pixelSize: 11
                    color: theme.textMuted
                    elide: Text.ElideRight
                }
                Rectangle {
                    height: 16
                    implicitWidth: kTxt.implicitWidth + 8
                    radius: 3
                    color: theme.bgElevated
                    border.color: theme.borderSubtle
                    Text {
                        id: kTxt
                        anchors.centerIn: parent
                        text: bar.controller.keyPalette
                        font.family: Theme.fontMono
                        font.pixelSize: 9
                        color: theme.textSecondary
                    }
                }
            }

            MouseArea {
                id: paletteMa
                anchors.fill: parent
                hoverEnabled: true
                cursorShape: Qt.PointingHandCursor
                onClicked: bar.commandPaletteClicked()
            }
        }

        Item { Layout.fillWidth: true }

        // Intel | AT&T syntax toggle
        Rectangle {
            height: 26
            implicitWidth: syntaxRow.implicitWidth + 4
            radius: Theme.radiusSm
            color: theme.bgSurface
            border.color: theme.borderSubtle
            border.width: 1

            RowLayout {
                id: syntaxRow
                anchors.centerIn: parent
                spacing: 2

                Rectangle {
                    height: 20
                    implicitWidth: 42
                    radius: 3
                    color: controller.syntaxMode === "intel" ? theme.bgSelection : "transparent"
                    Text {
                        anchors.centerIn: parent
                        text: "Intel"
                        font.family: Theme.fontUi
                        font.pixelSize: 11
                        font.weight: controller.syntaxMode === "intel" ? Font.DemiBold : Font.Normal
                        color: controller.syntaxMode === "intel" ? theme.textPrimary : theme.textSecondary
                    }
                    MouseArea {
                        anchors.fill: parent
                        cursorShape: Qt.PointingHandCursor
                        onClicked: controller.setSyntax("intel")
                    }
                }
                Rectangle {
                    height: 20
                    implicitWidth: 42
                    radius: 3
                    color: controller.syntaxMode === "att" ? theme.bgSelection : "transparent"
                    Text {
                        anchors.centerIn: parent
                        text: "AT&T"
                        font.family: Theme.fontUi
                        font.pixelSize: 11
                        font.weight: controller.syntaxMode === "att" ? Font.DemiBold : Font.Normal
                        color: controller.syntaxMode === "att" ? theme.textPrimary : theme.textSecondary
                    }
                    MouseArea {
                        anchors.fill: parent
                        cursorShape: Qt.PointingHandCursor
                        onClicked: controller.setSyntax("att")
                    }
                }
            }
        }

        // Undo / Redo + Save edits pill
        RowLayout {
            visible: controller.hasBinary
            spacing: 4

            Button {
                text: "Undo"
                enabled: controller.canUndo
                implicitHeight: 26
                ToolTip.visible: hovered
                ToolTip.text: "Undo last edit (Ctrl+Z)"
                onClicked: controller.undoEdit()
                background: Rectangle {
                    color: parent.hovered && parent.enabled ? theme.bgHover : theme.bgSurface
                    border.color: theme.borderSubtle
                    border.width: 1
                    radius: Theme.radiusSm
                }
                contentItem: Text {
                    text: parent.text
                    color: parent.enabled ? theme.textPrimary : theme.textMuted
                    font.family: Theme.fontUi
                    font.pixelSize: 11
                    leftPadding: 7
                    rightPadding: 7
                    horizontalAlignment: Text.AlignHCenter
                    verticalAlignment: Text.AlignVCenter
                }
            }

            Button {
                text: "Redo"
                enabled: controller.canRedo
                implicitHeight: 26
                ToolTip.visible: hovered
                ToolTip.text: "Redo edit (Ctrl+Shift+Z)"
                onClicked: controller.redoEdit()
                background: Rectangle {
                    color: parent.hovered && parent.enabled ? theme.bgHover : theme.bgSurface
                    border.color: theme.borderSubtle
                    border.width: 1
                    radius: Theme.radiusSm
                }
                contentItem: Text {
                    text: parent.text
                    color: parent.enabled ? theme.textPrimary : theme.textMuted
                    font.family: Theme.fontUi
                    font.pixelSize: 11
                    leftPadding: 7
                    rightPadding: 7
                    horizontalAlignment: Text.AlignHCenter
                    verticalAlignment: Text.AlignVCenter
                }
            }

            Button {
                text: controller.unsavedEdits > 0
                      ? ("• " + controller.unsavedEdits + " edit" + (controller.unsavedEdits === 1 ? "" : "s") + " · Save")
                      : "Save"
                implicitHeight: 26
                ToolTip.visible: hovered
                ToolTip.text: "Save SQLite cache & JSONL user layer (Ctrl+S)"
                onClicked: controller.saveProject()
                background: Rectangle {
                    color: parent.hovered
                           ? theme.bgHover
                           : (controller.unsavedEdits > 0 ? theme.bgSelection : theme.bgSurface)
                    border.color: controller.unsavedEdits > 0 ? theme.accent : theme.borderSubtle
                    border.width: 1
                    radius: Theme.radiusSm
                }
                contentItem: Text {
                    text: parent.text
                    color: controller.unsavedEdits > 0 ? theme.accent : theme.textSecondary
                    font.family: Theme.fontUi
                    font.pixelSize: 11
                    font.weight: controller.unsavedEdits > 0 ? Font.DemiBold : Font.Normal
                    leftPadding: 8
                    rightPadding: 8
                    horizontalAlignment: Text.AlignHCenter
                    verticalAlignment: Text.AlignVCenter
                }
            }
        }

        // Open binary button
        Button {
            text: "Open"
            implicitHeight: 26
            onClicked: bar.openBinaryClicked()
            background: Rectangle {
                color: parent.hovered ? theme.bgHover : theme.bgSurface
                border.color: theme.borderSubtle
                border.width: 1
                radius: Theme.radiusSm
            }
            contentItem: Text {
                text: parent.text
                color: theme.textPrimary
                font.family: Theme.fontUi
                font.pixelSize: 11
                leftPadding: 6
                rightPadding: 6
                horizontalAlignment: Text.AlignHCenter
                verticalAlignment: Text.AlignVCenter
            }
        }

        // Theme Store button
        Button {
            text: theme.activeThemeName
            implicitHeight: 26
            Layout.maximumWidth: 130
            onClicked: bar.themeStoreClicked()
            background: Rectangle {
                color: parent.hovered ? theme.bgHover : theme.bgSurface
                border.color: theme.borderSubtle
                border.width: 1
                radius: Theme.radiusSm
            }
            contentItem: Text {
                text: parent.text
                color: theme.textSecondary
                font.family: Theme.fontUi
                font.pixelSize: 11
                elide: Text.ElideRight
                leftPadding: 6
                rightPadding: 6
                horizontalAlignment: Text.AlignHCenter
                verticalAlignment: Text.AlignVCenter
            }
        }

        // Diagnostics status button
        Button {
            text: controller.diagnosticsOptIn ? "Stats: On" : "Stats"
            implicitHeight: 26
            onClicked: bar.diagnosticsClicked()
            background: Rectangle {
                color: parent.hovered ? theme.bgHover : theme.bgSurface
                border.color: controller.diagnosticsOptIn ? theme.confCertain : theme.borderSubtle
                border.width: 1
                radius: Theme.radiusSm
            }
            contentItem: Text {
                text: parent.text
                color: controller.diagnosticsOptIn ? theme.confCertain : theme.textSecondary
                font.family: Theme.fontUi
                font.pixelSize: 11
                leftPadding: 6
                rightPadding: 6
                horizontalAlignment: Text.AlignHCenter
                verticalAlignment: Text.AlignVCenter
            }
        }

        // Settings & Keybind Presets button
        Button {
            text: "Settings"
            implicitHeight: 26
            ToolTip.visible: hovered
            ToolTip.text: "Settings & Keybind Presets (Ctrl+,)"
            onClicked: bar.settingsClicked()
            background: Rectangle {
                color: parent.hovered ? theme.bgHover : theme.bgSurface
                border.color: theme.borderSubtle
                border.width: 1
                radius: Theme.radiusSm
            }
            contentItem: Text {
                text: parent.text
                color: theme.textSecondary
                font.family: Theme.fontUi
                font.pixelSize: 11
                leftPadding: 6
                rightPadding: 6
                horizontalAlignment: Text.AlignHCenter
                verticalAlignment: Text.AlignVCenter
            }
        }
    }
}
