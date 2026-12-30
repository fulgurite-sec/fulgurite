// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

import QtQuick
import QtQuick.Layouts
import com.fulgurite.gui

Rectangle {
    id: card

    required property ThemeBridge theme
    required property int blockIndex
    required property string label
    required property string startHex
    required property real blockX
    required property real blockY
    required property real blockWidth
    required property real blockHeight
    required property bool isEntry
    required property bool noReturnCall
    required property bool badDecode
    required property bool unresolvedIndirect
    required property int hiddenPreds
    required property int hiddenSuccs
    required property int lineCount
    required property string bodyHtml
    required property bool isSelected
    required property int selectedLineIndex

    signal lineClicked(int blockIndex, int lineIndex)
    signal lineDoubleClicked(int blockIndex, int lineIndex)
    signal recenterRequested(string vaHex)

    readonly property int headerH: 28
    readonly property int padX: 10
    readonly property int padY: 6
    readonly property int lineH: 18

    x: blockX
    y: blockY
    width: blockWidth
    height: blockHeight
    radius: Theme.radiusMd
    color: theme.graphBlockBg
    border.color: isSelected
                  ? theme.accent
                  : (badDecode || noReturnCall
                     ? theme.confLow
                     : (unresolvedIndirect ? theme.graphEdgeIndirect : theme.borderStrong))
    border.width: isSelected ? 2 : 1
    z: isSelected ? 10 : 1

    // Optional hidden-predecessor pill in Neighborhood mode
    Rectangle {
        visible: card.hiddenPreds > 0
        anchors.horizontalCenter: parent.horizontalCenter
        anchors.bottom: parent.top
        anchors.bottomMargin: 4
        height: 18
        implicitWidth: predTxt.implicitWidth + 12
        radius: 9
        color: predMa.containsMouse ? theme.bgHover : theme.bgElevated
        border.color: theme.accent
        border.width: 1

        Text {
            id: predTxt
            anchors.centerIn: parent
            text: "+" + card.hiddenPreds + " pred" + (card.hiddenPreds === 1 ? "" : "s")
            font.family: Theme.fontMono
            font.pixelSize: 9
            font.weight: Font.DemiBold
            color: theme.accent
        }

        MouseArea {
            id: predMa
            anchors.fill: parent
            hoverEnabled: true
            cursorShape: Qt.PointingHandCursor
            onClicked: card.recenterRequested(card.startHex)
        }
    }

    // Header bar
    Rectangle {
        id: headerBar
        anchors.top: parent.top
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.margins: card.border.width
        height: card.headerH - card.border.width
        radius: Math.max(0, Theme.radiusMd - 1)
        color: theme.graphBlockHeader

        // Square off bottom corners of header bar
        Rectangle {
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.bottom: parent.bottom
            height: 6
            color: theme.graphBlockHeader
        }

        Rectangle {
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.bottom: parent.bottom
            height: 1
            color: card.isSelected ? theme.accent : theme.borderSubtle
            opacity: card.isSelected ? 0.55 : 1.0
        }

        RowLayout {
            anchors.fill: parent
            anchors.leftMargin: 10
            anchors.rightMargin: 10
            spacing: 6

            Text {
                text: card.label
                font.family: Theme.fontMono
                font.pixelSize: 11
                font.weight: Font.DemiBold
                color: card.isSelected ? theme.accent : theme.textPrimary
            }

            Rectangle {
                visible: card.isEntry
                height: 16
                implicitWidth: entryLbl.implicitWidth + 8
                radius: 3
                color: theme.bgSelection
                border.color: theme.accent
                border.width: 1
                Text {
                    id: entryLbl
                    anchors.centerIn: parent
                    text: "ENTRY"
                    font.family: Theme.fontMono
                    font.pixelSize: 8
                    font.weight: Font.Bold
                    color: theme.accent
                }
            }

            Rectangle {
                visible: card.noReturnCall
                height: 16
                implicitWidth: noretLbl.implicitWidth + 8
                radius: 3
                color: theme.bgSurface
                border.color: theme.confLow
                border.width: 1
                Text {
                    id: noretLbl
                    anchors.centerIn: parent
                    text: "NORET"
                    font.family: Theme.fontMono
                    font.pixelSize: 8
                    font.weight: Font.Bold
                    color: theme.confLow
                }
            }

            Rectangle {
                visible: card.badDecode
                height: 16
                implicitWidth: errLbl.implicitWidth + 8
                radius: 3
                color: theme.bgSurface
                border.color: theme.confLow
                border.width: 1
                Text {
                    id: errLbl
                    anchors.centerIn: parent
                    text: "ERR"
                    font.family: Theme.fontMono
                    font.pixelSize: 8
                    font.weight: Font.Bold
                    color: theme.confLow
                }
            }

            Rectangle {
                visible: card.unresolvedIndirect
                height: 16
                implicitWidth: indLbl.implicitWidth + 8
                radius: 3
                color: theme.bgSurface
                border.color: theme.graphEdgeIndirect
                border.width: 1
                Text {
                    id: indLbl
                    anchors.centerIn: parent
                    text: "IND"
                    font.family: Theme.fontMono
                    font.pixelSize: 8
                    font.weight: Font.Bold
                    color: theme.graphEdgeIndirect
                }
            }

            Item { Layout.fillWidth: true }

            Text {
                text: card.startHex
                font.family: Theme.fontMono
                font.pixelSize: 10
                color: theme.syntaxAddr
            }
        }

        MouseArea {
            anchors.fill: parent
            cursorShape: Qt.PointingHandCursor
            onClicked: card.lineClicked(card.blockIndex, 0)
        }
    }

    // Body area: single Text.StyledText item + lightweight selection highlight bar
    Item {
        id: bodyArea
        anchors.top: headerBar.bottom
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        anchors.margins: card.border.width
        clip: true

        Rectangle {
            visible: card.isSelected && card.selectedLineIndex >= 0 && card.selectedLineIndex < card.lineCount
            x: 2
            y: card.padY + card.selectedLineIndex * card.lineH
            width: parent.width - 4
            height: card.lineH
            radius: 2
            color: theme.bgSelection
        }

        Text {
            anchors.fill: parent
            anchors.leftMargin: card.padX
            anchors.rightMargin: card.padX
            anchors.topMargin: card.padY
            anchors.bottomMargin: card.padY
            text: card.bodyHtml
            textFormat: Text.StyledText
            font.family: Theme.fontMono
            font.pixelSize: 11
            lineHeightMode: Text.FixedHeight
            lineHeight: card.lineH
            color: theme.textPrimary
            elide: Text.ElideRight
            clip: true
        }

        MouseArea {
            anchors.fill: parent
            cursorShape: Qt.PointingHandCursor
            onClicked: function(mouse) {
                var idx = card.lineCount > 0
                          ? Math.max(0, Math.min(card.lineCount - 1, Math.floor((mouse.y - card.padY) / card.lineH)))
                          : 0
                card.lineClicked(card.blockIndex, idx)
            }
            onDoubleClicked: function(mouse) {
                var idx = card.lineCount > 0
                          ? Math.max(0, Math.min(card.lineCount - 1, Math.floor((mouse.y - card.padY) / card.lineH)))
                          : 0
                card.lineDoubleClicked(card.blockIndex, idx)
            }
        }
    }

    // Optional hidden-successor pill in Neighborhood mode
    Rectangle {
        visible: card.hiddenSuccs > 0
        anchors.horizontalCenter: parent.horizontalCenter
        anchors.top: parent.bottom
        anchors.topMargin: 4
        height: 18
        implicitWidth: succTxt.implicitWidth + 12
        radius: 9
        color: succMa.containsMouse ? theme.bgHover : theme.bgElevated
        border.color: theme.accent
        border.width: 1

        Text {
            id: succTxt
            anchors.centerIn: parent
            text: "+" + card.hiddenSuccs + " succ" + (card.hiddenSuccs === 1 ? "" : "s")
            font.family: Theme.fontMono
            font.pixelSize: 9
            font.weight: Font.DemiBold
            color: theme.accent
        }

        MouseArea {
            id: succMa
            anchors.fill: parent
            hoverEnabled: true
            cursorShape: Qt.PointingHandCursor
            onClicked: card.recenterRequested(card.startHex)
        }
    }
}
