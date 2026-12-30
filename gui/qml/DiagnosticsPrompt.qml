// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import com.fulgurite.gui

Popup {
    id: prompt
    required property ThemeBridge theme
    required property AppController controller

    property bool showPreview: false

    visible: controller.showDiagnosticsPrompt
    anchors.centerIn: Overlay.overlay
    width: 560
    padding: 18
    modal: true
    focus: true
    closePolicy: Popup.CloseOnEscape

    background: Rectangle {
        color: theme.bgElevated
        border.color: theme.borderStrong
        border.width: 1
        radius: Theme.radiusLg
    }

    ColumnLayout {
        anchors.fill: parent
        spacing: 12

        RowLayout {
            Layout.fillWidth: true
            spacing: 8

            Image {
                width: 26
                height: 26
                source: "qrc:/qt/qml/com/fulgurite/gui/assets/logo-512.png"
                sourceSize.width: 52
                sourceSize.height: 52
                fillMode: Image.PreserveAspectFit
                smooth: true
                mipmap: true
            }

            Text {
                text: controller.hasBinary
                      ? ("Share Anonymous Stats for " + controller.binaryName + "?")
                      : "Help Calibrate Fulgurite's Confidence System?"
                font.family: Theme.fontUi
                font.pixelSize: 14
                font.weight: Font.DemiBold
                color: theme.textPrimary
                elide: Text.ElideRight
                Layout.fillWidth: true
            }
        }

        Text {
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            text: "Fulgurite can optionally send anonymous, aggregate confidence-calibration histograms for this project. Your Yes choice is remembered for this project only — other projects will ask separately unless you click Don't Ask Again."
            font.family: Theme.fontUi
            font.pixelSize: 12
            color: theme.textSecondary
        }

        Rectangle {
            Layout.fillWidth: true
            implicitHeight: guaranteesCol.implicitHeight + 16
            radius: Theme.radiusMd
            color: theme.bgSurface
            border.color: theme.borderSubtle
            border.width: 1

            ColumnLayout {
                id: guaranteesCol
                anchors.fill: parent
                anchors.margins: 8
                spacing: 4

                Text {
                    text: "Strictly excluded (never collected or serialized):"
                    font.family: Theme.fontUi
                    font.pixelSize: 11
                    font.weight: Font.DemiBold
                    color: theme.confCertain
                }
                Text {
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    text: "Zero user, machine, OS, hardware, resource, usage-time, IP/location, file-path, symbol-name, or binary-byte data. Reports include only the binary's SHA-256 (for deduplication), format/arch, confidence & pass histograms, and aggregate Reject/Rename counts."
                    font.family: Theme.fontUi
                    font.pixelSize: 11
                    color: theme.textSecondary
                }
                Text {
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    text: "Endpoint: " + controller.diagnosticsEndpointLabel
                    font.family: Theme.fontMono
                    font.pixelSize: 10
                    color: theme.textMuted
                }
            }
        }

        // Toggle exact JSON payload preview
        Button {
            text: prompt.showPreview ? "Hide Exact Payload" : "Preview Exact Payload"
            onClicked: prompt.showPreview = !prompt.showPreview
            background: Rectangle {
                color: parent.hovered ? theme.bgHover : theme.bgSurface
                border.color: theme.borderSubtle
                border.width: 1
                radius: Theme.radiusSm
            }
            contentItem: Text {
                text: parent.text
                color: theme.accent
                font.family: Theme.fontUi
                font.pixelSize: 11
                font.weight: Font.Medium
                leftPadding: 10
                rightPadding: 10
                topPadding: 5
                bottomPadding: 5
            }
        }

        Rectangle {
            visible: prompt.showPreview
            Layout.fillWidth: true
            Layout.preferredHeight: 190
            radius: Theme.radiusSm
            color: theme.bgCanvas
            border.color: theme.borderSubtle
            border.width: 1

            ScrollView {
                anchors.fill: parent
                anchors.margins: 8
                clip: true

                TextArea {
                    readOnly: true
                    selectByMouse: true
                    text: controller.diagnosticsPreviewJson
                    font.family: Theme.fontMono
                    font.pixelSize: 11
                    color: theme.textPrimary
                    background: null
                }
            }
        }

        // Action buttons
        RowLayout {
            Layout.fillWidth: true
            Layout.topMargin: 4
            spacing: 8

            Button {
                text: "Don't Ask Again"
                onClicked: controller.suppressDiagnosticsPrompt()
                background: Rectangle {
                    color: parent.hovered ? theme.bgHover : "transparent"
                    border.color: theme.borderSubtle
                    border.width: 1
                    radius: Theme.radiusSm
                }
                contentItem: Text {
                    text: parent.text
                    color: theme.textMuted
                    font.family: Theme.fontUi
                    font.pixelSize: 11
                    leftPadding: 10
                    rightPadding: 10
                    topPadding: 6
                    bottomPadding: 6
                }
            }

            Item { Layout.fillWidth: true }

            Button {
                text: "Not Now"
                onClicked: controller.dismissDiagnosticsForNow()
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
                    leftPadding: 12
                    rightPadding: 12
                    topPadding: 6
                    bottomPadding: 6
                }
            }

            Button {
                text: "Yes, Share Anonymous Stats"
                onClicked: controller.acceptDiagnostics()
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
                    leftPadding: 12
                    rightPadding: 12
                    topPadding: 6
                    bottomPadding: 6
                }
            }
        }
    }
}
