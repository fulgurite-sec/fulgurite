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
    required property FactsListModel factsModel
    required property StackFrameListModel stackModel

    signal requestRename()
    signal requestComment()
    signal requestReject()

    property bool showAllSlots: false

    color: theme.bgSurface

    function tierColor(tier) {
        if (tier === "certain") return theme.confCertain
        if (tier === "strong") return theme.confHigh
        if (tier === "weak") return theme.confMedium
        if (tier === "user") return theme.accent
        return theme.confLow
    }

    ColumnLayout {
        anchors.fill: parent
        spacing: 0

        // Pane Header
        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: Theme.paneHeaderHeight
            color: theme.bgElevated

            RowLayout {
                anchors.fill: parent
                anchors.leftMargin: 10
                anchors.rightMargin: 10
                spacing: 8

                Text {
                    text: "Facts & Evidence"
                    font.family: Theme.fontUi
                    font.pixelSize: 12
                    font.weight: Font.DemiBold
                    color: theme.textPrimary
                    Layout.fillWidth: true
                }

                Text {
                    text: "FactStore"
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

        // Scrollable inspector body
        Flickable {
            id: flick
            Layout.fillWidth: true
            Layout.fillHeight: true
            clip: true
            contentWidth: width
            contentHeight: bodyCol.implicitHeight + 20
            boundsBehavior: Flickable.StopAtBounds
            ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }

            ColumnLayout {
                id: bodyCol
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.top: parent.top
                anchors.margins: 10
                spacing: 12

                // ================= WINNING FACT =================
                Rectangle {
                    Layout.fillWidth: true
                    implicitHeight: winCol.implicitHeight + 20
                    radius: Theme.radiusMd
                    color: theme.bgElevated
                    border.color: theme.borderSubtle
                    border.width: 1

                    ColumnLayout {
                        id: winCol
                        anchors.fill: parent
                        anchors.margins: 10
                        spacing: 7

                        RowLayout {
                            Layout.fillWidth: true
                            spacing: 6

                            Text {
                                text: "WINNING FACT"
                                font.family: Theme.fontUi
                                font.pixelSize: 10
                                font.weight: Font.DemiBold
                                color: theme.textMuted
                                Layout.fillWidth: true
                            }

                            Rectangle {
                                height: 18
                                implicitWidth: confBadgeTxt.implicitWidth + 10
                                radius: 3
                                color: theme.bgSurface
                                border.color: pane.tierColor(controller.winningConfTier)
                                border.width: 1
                                Text {
                                    id: confBadgeTxt
                                    anchors.centerIn: parent
                                    text: controller.winningConfText
                                    font.family: Theme.fontMono
                                    font.pixelSize: 9
                                    font.weight: Font.DemiBold
                                    color: pane.tierColor(controller.winningConfTier)
                                }
                            }
                        }

                        Text {
                            Layout.fillWidth: true
                            text: controller.winningClaim.length > 0 ? controller.winningClaim : "No fact selected"
                            font.family: Theme.fontMono
                            font.pixelSize: 11
                            font.weight: Font.DemiBold
                            color: theme.textPrimary
                            wrapMode: Text.WrapAnywhere
                        }

                        Text {
                            Layout.fillWidth: true
                            text: "Producer: " + controller.winningPass + " · Status: " + controller.winningStatus
                            font.family: Theme.fontUi
                            font.pixelSize: 10
                            color: theme.textSecondary
                            elide: Text.ElideRight
                        }

                        Rectangle {
                            Layout.fillWidth: true
                            Layout.preferredHeight: 1
                            color: theme.borderSubtle
                        }

                        Text {
                            Layout.fillWidth: true
                            text: controller.winningEvidence
                            font.family: Theme.fontUi
                            font.pixelSize: 11
                            color: theme.textSecondary
                            wrapMode: Text.WordWrap
                            lineHeight: 1.3
                        }

                        // Action buttons: Rename | Comment | Reject
                        RowLayout {
                            Layout.fillWidth: true
                            Layout.topMargin: 4
                            spacing: 6

                            Button {
                                Layout.fillWidth: true
                                implicitHeight: 26
                                text: "Rename"
                                enabled: controller.hasBinary && controller.cursorVaHex.length > 0
                                ToolTip.visible: hovered
                                ToolTip.text: "Rename symbol at cursor (N)"
                                onClicked: pane.requestRename()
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
                                    font.weight: Font.Medium
                                    horizontalAlignment: Text.AlignHCenter
                                    verticalAlignment: Text.AlignVCenter
                                }
                            }

                            Button {
                                Layout.fillWidth: true
                                implicitHeight: 26
                                text: "Comment"
                                enabled: controller.hasBinary && controller.cursorVaHex.length > 0
                                ToolTip.visible: hovered
                                ToolTip.text: "Edit inline comment at cursor (;)"
                                onClicked: pane.requestComment()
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
                                    font.weight: Font.Medium
                                    horizontalAlignment: Text.AlignHCenter
                                    verticalAlignment: Text.AlignVCenter
                                }
                            }

                            Button {
                                Layout.fillWidth: true
                                implicitHeight: 26
                                text: "Reject"
                                enabled: controller.hasBinary && controller.canRejectCurrent
                                ToolTip.visible: hovered
                                ToolTip.text: controller.canRejectCurrent
                                              ? "Stickily reject IsFunction and re-project CFG"
                                              : "Reject is available on recovered function entries"
                                onClicked: pane.requestReject()
                                background: Rectangle {
                                    color: parent.hovered && parent.enabled ? theme.bgHover : theme.bgSurface
                                    border.color: parent.enabled ? theme.confLow : theme.borderSubtle
                                    border.width: 1
                                    radius: Theme.radiusSm
                                }
                                contentItem: Text {
                                    text: parent.text
                                    color: parent.enabled ? theme.confLow : theme.textMuted
                                    font.family: Theme.fontUi
                                    font.pixelSize: 11
                                    font.weight: Font.DemiBold
                                    horizontalAlignment: Text.AlignHCenter
                                    verticalAlignment: Text.AlignVCenter
                                }
                            }
                        }
                    }
                }

                // ================= ALL FACT SLOTS (COLLAPSIBLE) =================
                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: 6
                    visible: factsModel.rowTotal > 1

                    RowLayout {
                        Layout.fillWidth: true
                        spacing: 6

                        Text {
                            text: (pane.showAllSlots ? "▾ " : "▸ ") + "ALL FACT SLOTS (" + factsModel.rowTotal + ")"
                            font.family: Theme.fontUi
                            font.pixelSize: 10
                            font.weight: Font.DemiBold
                            color: theme.textMuted
                            Layout.fillWidth: true

                            MouseArea {
                                anchors.fill: parent
                                cursorShape: Qt.PointingHandCursor
                                onClicked: pane.showAllSlots = !pane.showAllSlots
                            }
                        }
                    }

                    Repeater {
                        model: pane.showAllSlots ? pane.factsModel : null
                        delegate: Rectangle {
                            id: slotItem
                            required property string slotKind
                            required property string verdict
                            required property string pass
                            required property string confidenceText
                            required property string confidenceTier
                            required property int competingCount

                            Layout.fillWidth: true
                            implicitHeight: 40
                            radius: Theme.radiusSm
                            color: theme.bgCanvas
                            border.color: theme.borderSubtle
                            border.width: 1

                            ColumnLayout {
                                anchors.fill: parent
                                anchors.leftMargin: 8
                                anchors.rightMargin: 8
                                anchors.topMargin: 4
                                anchors.bottomMargin: 4
                                spacing: 2

                                RowLayout {
                                    Layout.fillWidth: true
                                    Text {
                                        text: slotItem.slotKind
                                        font.family: Theme.fontMono
                                        font.pixelSize: 10
                                        font.weight: Font.DemiBold
                                        color: theme.textPrimary
                                        Layout.fillWidth: true
                                    }
                                    Text {
                                        text: slotItem.confidenceText
                                        font.family: Theme.fontMono
                                        font.pixelSize: 9
                                        color: pane.tierColor(slotItem.confidenceTier)
                                    }
                                }
                                Text {
                                    text: slotItem.verdict + " · " + slotItem.pass + " (" + slotItem.competingCount + " claim" + (slotItem.competingCount === 1 ? "" : "s") + ")"
                                    font.family: Theme.fontUi
                                    font.pixelSize: 9
                                    color: theme.textMuted
                                    elide: Text.ElideRight
                                    Layout.fillWidth: true
                                }
                            }
                        }
                    }
                }

                // ================= INSTRUCTION PROVENANCE =================
                Rectangle {
                    Layout.fillWidth: true
                    implicitHeight: provCol.implicitHeight + 20
                    radius: Theme.radiusMd
                    color: theme.bgElevated
                    border.color: theme.borderSubtle
                    border.width: 1

                    ColumnLayout {
                        id: provCol
                        anchors.fill: parent
                        anchors.margins: 10
                        spacing: 5

                        RowLayout {
                            Layout.fillWidth: true
                            Text {
                                text: "INSTRUCTION PROVENANCE"
                                font.family: Theme.fontUi
                                font.pixelSize: 10
                                font.weight: Font.DemiBold
                                color: theme.textMuted
                                Layout.fillWidth: true
                            }
                            Text {
                                text: controller.provVaHex
                                font.family: Theme.fontMono
                                font.pixelSize: 10
                                font.weight: Font.DemiBold
                                color: theme.accent
                            }
                        }

                        Repeater {
                            model: [
                                { k: "Section", v: controller.provSection },
                                { k: "File Offset", v: controller.provFileOffset },
                                { k: "Basic Block", v: controller.provBlock },
                                { k: "SP Delta", v: controller.provSpDelta },
                                { k: "MIR Ops", v: controller.provMirOps },
                                { k: "Reads", v: controller.provReads },
                                { k: "Writes", v: controller.provWrites }
                            ]
                            delegate: RowLayout {
                                required property var modelData
                                Layout.fillWidth: true
                                spacing: 8
                                Text {
                                    Layout.preferredWidth: 74
                                    text: modelData.k
                                    font.family: Theme.fontUi
                                    font.pixelSize: 10
                                    color: theme.textMuted
                                }
                                Text {
                                    Layout.fillWidth: true
                                    text: modelData.v
                                    font.family: Theme.fontMono
                                    font.pixelSize: 10
                                    color: theme.textPrimary
                                    elide: Text.ElideRight
                                }
                            }
                        }
                    }
                }

                // ================= STACK FRAME LAYOUT =================
                Rectangle {
                    Layout.fillWidth: true
                    implicitHeight: sfCol.implicitHeight + 20
                    radius: Theme.radiusMd
                    color: theme.bgElevated
                    border.color: theme.borderSubtle
                    border.width: 1

                    ColumnLayout {
                        id: sfCol
                        anchors.fill: parent
                        anchors.margins: 10
                        spacing: 6

                        Text {
                            text: "STACK FRAME LAYOUT"
                            font.family: Theme.fontUi
                            font.pixelSize: 10
                            font.weight: Font.DemiBold
                            color: theme.textMuted
                        }

                        StackFrameView {
                            Layout.fillWidth: true
                            theme: pane.theme
                            controller: pane.controller
                            model: pane.stackModel
                            compact: true
                        }
                    }
                }
            }
        }
    }
}
