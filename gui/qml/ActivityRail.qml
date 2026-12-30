// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import com.fulgurite.gui

Rectangle {
    id: rail
    required property ThemeBridge theme
    required property bool functionsVisible

    signal toggleFunctions()
    signal openPalette()
    signal openThemes()
    signal openDiagnostics()

    color: theme.bgElevated

    ColumnLayout {
        anchors.fill: parent
        anchors.topMargin: 8
        anchors.bottomMargin: 8
        spacing: 6

        Button {
            Layout.alignment: Qt.AlignHCenter
            implicitWidth: 32
            implicitHeight: 32
            text: "fn"
            ToolTip.visible: hovered
            ToolTip.text: "Toggle Functions Sidebar"
            onClicked: rail.toggleFunctions()
            background: Rectangle {
                color: rail.functionsVisible ? theme.bgSelection : (parent.hovered ? theme.bgHover : "transparent")
                border.color: rail.functionsVisible ? theme.accent : "transparent"
                border.width: 1
                radius: Theme.radiusSm
            }
            contentItem: Text {
                text: parent.text
                color: rail.functionsVisible ? theme.textPrimary : theme.textSecondary
                font.family: Theme.fontMono
                font.pixelSize: 11
                font.weight: Font.DemiBold
                horizontalAlignment: Text.AlignHCenter
                verticalAlignment: Text.AlignVCenter
            }
        }

        Button {
            Layout.alignment: Qt.AlignHCenter
            implicitWidth: 32
            implicitHeight: 32
            text: ">_"
            ToolTip.visible: hovered
            ToolTip.text: "Command Palette (Ctrl+K)"
            onClicked: rail.openPalette()
            background: Rectangle {
                color: parent.hovered ? theme.bgHover : "transparent"
                radius: Theme.radiusSm
            }
            contentItem: Text {
                text: parent.text
                color: theme.textSecondary
                font.family: Theme.fontMono
                font.pixelSize: 11
                horizontalAlignment: Text.AlignHCenter
                verticalAlignment: Text.AlignVCenter
            }
        }

        Item { Layout.fillHeight: true }

        Button {
            Layout.alignment: Qt.AlignHCenter
            implicitWidth: 32
            implicitHeight: 32
            text: "Th"
            ToolTip.visible: hovered
            ToolTip.text: "Themes & VS Code Store (Ctrl+,)"
            onClicked: rail.openThemes()
            background: Rectangle {
                color: parent.hovered ? theme.bgHover : "transparent"
                radius: Theme.radiusSm
            }
            contentItem: Text {
                text: parent.text
                color: theme.textSecondary
                font.family: Theme.fontMono
                font.pixelSize: 11
                horizontalAlignment: Text.AlignHCenter
                verticalAlignment: Text.AlignVCenter
            }
        }

        Button {
            Layout.alignment: Qt.AlignHCenter
            implicitWidth: 32
            implicitHeight: 32
            text: "Dg"
            ToolTip.visible: hovered
            ToolTip.text: "Anonymous Confidence Diagnostics"
            onClicked: rail.openDiagnostics()
            background: Rectangle {
                color: parent.hovered ? theme.bgHover : "transparent"
                radius: Theme.radiusSm
            }
            contentItem: Text {
                text: parent.text
                color: theme.textSecondary
                font.family: Theme.fontMono
                font.pixelSize: 11
                horizontalAlignment: Text.AlignHCenter
                verticalAlignment: Text.AlignVCenter
            }
        }
    }
}
