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
    required property bool bottomVisible
    required property bool inspectorVisible

    signal toggleFunctions()
    signal toggleBottom()
    signal toggleInspector()
    signal openPalette()
    signal openThemes()
    signal openDiagnostics()
    signal openSettings()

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
            text: "0x"
            ToolTip.visible: hovered
            ToolTip.text: "Toggle Hex & Xrefs Panel"
            onClicked: rail.toggleBottom()
            background: Rectangle {
                color: rail.bottomVisible ? theme.bgSelection : (parent.hovered ? theme.bgHover : "transparent")
                border.color: rail.bottomVisible ? theme.accent : "transparent"
                border.width: 1
                radius: Theme.radiusSm
            }
            contentItem: Text {
                text: parent.text
                color: rail.bottomVisible ? theme.textPrimary : theme.textSecondary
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
            text: "Fc"
            ToolTip.visible: hovered
            ToolTip.text: "Toggle Facts & Evidence Inspector"
            onClicked: rail.toggleInspector()
            background: Rectangle {
                color: rail.inspectorVisible ? theme.bgSelection : (parent.hovered ? theme.bgHover : "transparent")
                border.color: rail.inspectorVisible ? theme.accent : "transparent"
                border.width: 1
                radius: Theme.radiusSm
            }
            contentItem: Text {
                text: parent.text
                color: rail.inspectorVisible ? theme.textPrimary : theme.textSecondary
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
            ToolTip.text: "Themes & VS Code Store"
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
            text: "Cfg"
            ToolTip.visible: hovered
            ToolTip.text: "Settings & Keybind Presets (Ctrl+,)"
            onClicked: rail.openSettings()
            background: Rectangle {
                color: parent.hovered ? theme.bgHover : "transparent"
                radius: Theme.radiusSm
            }
            contentItem: Text {
                text: parent.text
                color: theme.textSecondary
                font.family: Theme.fontMono
                font.pixelSize: 10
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
