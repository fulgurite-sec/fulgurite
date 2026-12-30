// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import com.fulgurite.gui

Item {
    id: view
    required property ThemeBridge theme
    required property AppController controller
    required property StackFrameListModel model
    property bool compact: false

    implicitHeight: compact ? Math.min(260, contentCol.implicitHeight + 8) : 220

    ColumnLayout {
        id: contentCol
        anchors.fill: parent
        anchors.margins: view.compact ? 0 : 10
        spacing: 6

        // Summary line
        RowLayout {
            Layout.fillWidth: true
            spacing: 6

            Text {
                Layout.fillWidth: true
                text: controller.stackSummaryText
                font.family: Theme.fontMono
                font.pixelSize: 10
                color: theme.textSecondary
                elide: Text.ElideRight
            }

            Rectangle {
                height: 17
                implicitWidth: cfaTxt.implicitWidth + 10
                radius: 3
                color: theme.bgSurface
                border.color: controller.stackCfaStatus === "CFA mismatch"
                              ? theme.confLow
                              : (controller.stackCfaStatus === "CFA verified" ? theme.confCertain : theme.borderSubtle)
                border.width: 1
                Text {
                    id: cfaTxt
                    anchors.centerIn: parent
                    text: controller.stackCfaStatus
                    font.family: Theme.fontMono
                    font.pixelSize: 9
                    color: controller.stackCfaStatus === "CFA mismatch"
                           ? theme.confLow
                           : (controller.stackCfaStatus === "CFA verified" ? theme.confCertain : theme.textMuted)
                }
            }

            Text {
                visible: model.promotedCount > 0
                text: model.promotedCount + " promoted"
                font.family: Theme.fontMono
                font.pixelSize: 10
                color: theme.accent
            }
        }

        // Empty state
        Text {
            visible: model.rowTotal === 0
            text: "No stack slots discovered in this function"
            font.family: Theme.fontUi
            font.pixelSize: 11
            color: theme.textMuted
            Layout.topMargin: 4
        }

        // Slots list
        ListView {
            id: slotList
            Layout.fillWidth: true
            Layout.fillHeight: !view.compact
            Layout.preferredHeight: view.compact ? Math.min(210, model.rowTotal * 32) : -1
            visible: model.rowTotal > 0
            clip: true
            spacing: 4
            model: view.model
            boundsBehavior: Flickable.StopAtBounds
            ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }

            delegate: Rectangle {
                id: slotCard
                required property string label
                required property string offsetHex
                required property string sizeText
                required property string role
                required property string promotedTo
                required property bool isPromoted
                required property bool escaped
                required property bool overlapping
                required property string accessSummary
                required property string firstVaHex

                width: slotList.width
                height: 28
                radius: Theme.radiusSm
                color: slotMa.containsMouse
                       ? theme.bgHover
                       : (isPromoted ? theme.bgSelection : theme.bgCanvas)
                border.color: (escaped || overlapping)
                              ? theme.confMedium
                              : (isPromoted ? theme.accent : theme.borderSubtle)
                border.width: 1

                RowLayout {
                    anchors.fill: parent
                    anchors.leftMargin: 8
                    anchors.rightMargin: 8
                    spacing: 6

                    Text {
                        Layout.fillWidth: true
                        text: slotCard.label
                        font.family: Theme.fontMono
                        font.pixelSize: 11
                        font.weight: slotCard.isPromoted ? Font.DemiBold : Font.Normal
                        color: slotCard.isPromoted ? theme.textPrimary : theme.syntaxReg
                        elide: Text.ElideRight
                    }

                    Text {
                        visible: !view.compact
                        text: slotCard.accessSummary
                        font.family: Theme.fontMono
                        font.pixelSize: 10
                        color: theme.textMuted
                    }

                    Text {
                        visible: slotCard.escaped
                        text: "ESC"
                        font.family: Theme.fontMono
                        font.pixelSize: 9
                        font.weight: Font.Bold
                        color: theme.confMedium
                    }

                    Text {
                        visible: slotCard.overlapping
                        text: "OVL"
                        font.family: Theme.fontMono
                        font.pixelSize: 9
                        font.weight: Font.Bold
                        color: theme.confLow
                    }

                    Text {
                        text: slotCard.offsetHex + " (" + slotCard.sizeText + ")"
                        font.family: Theme.fontMono
                        font.pixelSize: 10
                        color: theme.textSecondary
                    }
                }

                ToolTip.visible: slotMa.containsMouse
                ToolTip.delay: 350
                ToolTip.text: "Role: " + slotCard.role
                              + " · " + slotCard.accessSummary
                              + (slotCard.firstVaHex.length > 0 ? (" · click to jump to " + slotCard.firstVaHex) : "")

                MouseArea {
                    id: slotMa
                    anchors.fill: parent
                    hoverEnabled: true
                    cursorShape: slotCard.firstVaHex.length > 0 ? Qt.PointingHandCursor : Qt.ArrowCursor
                    onClicked: {
                        if (slotCard.firstVaHex.length > 0) {
                            controller.syncCursor(slotCard.firstVaHex)
                        }
                    }
                }
            }
        }
    }
}
