// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import com.fulgurite.gui

Item {
    id: dialogs
    required property ThemeBridge theme
    required property AppController controller

    readonly property bool anyOpen: renamePopup.visible || commentPopup.visible || rejectPopup.visible

    property string targetVaHex: ""
    property string targetLabel: ""

    function openRename(vaHex, initialName) {
        if (!vaHex || vaHex.length === 0) return
        targetVaHex = vaHex
        renameInput.text = initialName || ""
        renamePopup.open()
        renameInput.forceActiveFocus()
        renameInput.selectAll()
    }

    function openComment(vaHex, initialComment) {
        if (!vaHex || vaHex.length === 0) return
        targetVaHex = vaHex
        commentInput.text = initialComment || ""
        commentPopup.open()
        commentInput.forceActiveFocus()
        commentInput.selectAll()
    }

    function openReject(entryHex, fnName) {
        if (!entryHex || entryHex.length === 0) return
        targetVaHex = entryHex
        targetLabel = fnName || entryHex
        rejectPopup.open()
    }

    // ================= RENAME DIALOG (N) =================
    Popup {
        id: renamePopup
        parent: Overlay.overlay
        anchors.centerIn: parent
        width: 420
        padding: 16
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
            spacing: 10

            RowLayout {
                Layout.fillWidth: true
                Text {
                    text: "Rename Symbol"
                    font.family: Theme.fontUi
                    font.pixelSize: 13
                    font.weight: Font.DemiBold
                    color: theme.textPrimary
                    Layout.fillWidth: true
                }
                Text {
                    text: dialogs.targetVaHex
                    font.family: Theme.fontMono
                    font.pixelSize: 11
                    color: theme.accent
                }
            }

            TextField {
                id: renameInput
                Layout.fillWidth: true
                placeholderText: "New symbol name..."
                placeholderTextColor: theme.textMuted
                color: theme.textPrimary
                font.family: Theme.fontMono
                font.pixelSize: 12
                selectByMouse: true
                background: Rectangle {
                    color: theme.bgSurface
                    border.color: parent.activeFocus ? theme.accent : theme.borderSubtle
                    border.width: 1
                    radius: Theme.radiusSm
                }
                Keys.onReturnPressed: {
                    if (renameInput.text.trim().length > 0) {
                        controller.renameAt(dialogs.targetVaHex, renameInput.text)
                        renamePopup.close()
                    }
                }
            }

            RowLayout {
                Layout.fillWidth: true
                Item { Layout.fillWidth: true }
                Button {
                    text: "Cancel"
                    onClicked: renamePopup.close()
                    background: Rectangle {
                        color: parent.hovered ? theme.bgHover : "transparent"
                        radius: Theme.radiusSm
                    }
                    contentItem: Text {
                        text: parent.text
                        color: theme.textSecondary
                        font.family: Theme.fontUi
                        font.pixelSize: 12
                    }
                }
                Button {
                    text: "Rename"
                    enabled: renameInput.text.trim().length > 0
                    onClicked: {
                        controller.renameAt(dialogs.targetVaHex, renameInput.text)
                        renamePopup.close()
                    }
                    background: Rectangle {
                        color: parent.enabled ? theme.accent : theme.bgSurface
                        radius: Theme.radiusSm
                    }
                    contentItem: Text {
                        text: parent.text
                        color: parent.enabled ? theme.accentFg : theme.textMuted
                        font.family: Theme.fontUi
                        font.pixelSize: 12
                        font.weight: Font.DemiBold
                    }
                }
            }
        }
    }

    // ================= COMMENT DIALOG (;) =================
    Popup {
        id: commentPopup
        parent: Overlay.overlay
        anchors.centerIn: parent
        width: 460
        padding: 16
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
            spacing: 10

            RowLayout {
                Layout.fillWidth: true
                Text {
                    text: "Edit Inline Comment"
                    font.family: Theme.fontUi
                    font.pixelSize: 13
                    font.weight: Font.DemiBold
                    color: theme.textPrimary
                    Layout.fillWidth: true
                }
                Text {
                    text: dialogs.targetVaHex
                    font.family: Theme.fontMono
                    font.pixelSize: 11
                    color: theme.accent
                }
            }

            Text {
                text: "Leave empty and save to clear an existing comment."
                font.family: Theme.fontUi
                font.pixelSize: 11
                color: theme.textMuted
            }

            TextField {
                id: commentInput
                Layout.fillWidth: true
                placeholderText: "Analyst note..."
                placeholderTextColor: theme.textMuted
                color: theme.textPrimary
                font.family: Theme.fontMono
                font.pixelSize: 12
                selectByMouse: true
                background: Rectangle {
                    color: theme.bgSurface
                    border.color: parent.activeFocus ? theme.accent : theme.borderSubtle
                    border.width: 1
                    radius: Theme.radiusSm
                }
                Keys.onReturnPressed: {
                    controller.setCommentAt(dialogs.targetVaHex, commentInput.text)
                    commentPopup.close()
                }
            }

            RowLayout {
                Layout.fillWidth: true
                Item { Layout.fillWidth: true }
                Button {
                    text: "Cancel"
                    onClicked: commentPopup.close()
                    background: Rectangle {
                        color: parent.hovered ? theme.bgHover : "transparent"
                        radius: Theme.radiusSm
                    }
                    contentItem: Text {
                        text: parent.text
                        color: theme.textSecondary
                        font.family: Theme.fontUi
                        font.pixelSize: 12
                    }
                }
                Button {
                    text: "Save Comment"
                    onClicked: {
                        controller.setCommentAt(dialogs.targetVaHex, commentInput.text)
                        commentPopup.close()
                    }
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
                    }
                }
            }
        }
    }

    // ================= REJECT FUNCTION CONFIRMATION =================
    Popup {
        id: rejectPopup
        parent: Overlay.overlay
        anchors.centerIn: parent
        width: 440
        padding: 16
        modal: true
        focus: true
        closePolicy: Popup.CloseOnEscape | Popup.CloseOnPressOutside

        background: Rectangle {
            color: theme.bgElevated
            border.color: theme.confLow
            border.width: 1
            radius: Theme.radiusLg
        }

        ColumnLayout {
            anchors.fill: parent
            spacing: 10

            Text {
                text: "Reject Function Claim?"
                font.family: Theme.fontUi
                font.pixelSize: 14
                font.weight: Font.DemiBold
                color: theme.confLow
            }

            Text {
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                text: "This records a sticky Status::Rejected fact on IsFunction(" + dialogs.targetVaHex + ") [" + dialogs.targetLabel + "] and re-projects the CFG immediately. You can revert it anytime with Ctrl+Z."
                font.family: Theme.fontUi
                font.pixelSize: 12
                color: theme.textSecondary
                lineHeight: 1.35
            }

            RowLayout {
                Layout.fillWidth: true
                Layout.topMargin: 4
                Item { Layout.fillWidth: true }
                Button {
                    text: "Cancel"
                    onClicked: rejectPopup.close()
                    background: Rectangle {
                        color: parent.hovered ? theme.bgHover : "transparent"
                        radius: Theme.radiusSm
                    }
                    contentItem: Text {
                        text: parent.text
                        color: theme.textSecondary
                        font.family: Theme.fontUi
                        font.pixelSize: 12
                    }
                }
                Button {
                    text: "Reject Function"
                    onClicked: {
                        controller.rejectFunctionAt(dialogs.targetVaHex)
                        rejectPopup.close()
                    }
                    background: Rectangle {
                        color: theme.confLow
                        radius: Theme.radiusSm
                    }
                    contentItem: Text {
                        text: parent.text
                        color: theme.accentFg
                        font.family: Theme.fontUi
                        font.pixelSize: 12
                        font.weight: Font.DemiBold
                    }
                }
            }
        }
    }
}
