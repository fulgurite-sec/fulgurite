// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

import QtQuick
import QtQuick.Controls
import QtQuick.Dialogs
import QtQuick.Layouts
import com.fulgurite.gui

ApplicationWindow {
    id: root
    visible: true
    width: 1440
    height: 900
    minimumWidth: 960
    minimumHeight: 600
    title: app.hasBinary ? ("Fulgurite — " + app.binaryName) : "Fulgurite"
    color: themeBridge.bgCanvas

    property bool showFunctionsPane: true
    property bool showBytesColumn: true
    property bool gotoDialogOpen: false

    ThemeBridge {
        id: themeBridge
        onPaletteChanged: {
            disasmModel.rehighlight()
            irModel.rehighlight()
            themeModel.syncFromHub()
        }
        onThemesChanged: {
            themeModel.syncFromHub()
        }
        onStoreResultsChanged: {
            storeModel.syncFromHub()
        }
    }

    AppController {
        id: app
        onFunctionsUpdated: {
            functionModel.syncFromHub()
        }
        onDisasmUpdated: {
            disasmModel.syncFromHub()
        }
        onIrUpdated: {
            irModel.syncFromHub()
        }
        onCursorSynced: function(vaHex) {
            functionModel.setSelectedVa(app.selectedFunctionHex)
            var dIdx = disasmModel.setCursorVa(vaHex)
            if (dIdx >= 0) {
                disasmPane.scrollToRow(dIdx)
            }
            var iIdx = irModel.setLinkedVa(vaHex)
            if (iIdx >= 0) {
                irPane.scrollToRow(iIdx)
            }
        }
        onSmokeTestFinished: {
            Qt.quit()
        }
    }

    FunctionListModel { id: functionModel }
    DisasmListModel { id: disasmModel }
    IrListModel { id: irModel }
    ThemeListModel { id: themeModel }
    StoreSearchModel { id: storeModel }
    CommandListModel { id: commandModel }

    // Global keyboard shortcuts
    Shortcut {
        sequence: "Ctrl+O"
        onActivated: openBinaryDialog.open()
    }
    Shortcut {
        sequence: "Ctrl+K"
        onActivated: {
            commandModel.rebuild("")
            commandPalette.openPalette()
        }
    }
    Shortcut {
        sequence: "G"
        enabled: !commandPalette.visible && !themeStoreDialog.visible && !diagnosticsPrompt.visible && !gotoPopup.visible && app.hasBinary
        onActivated: openGotoDialog()
    }
    Shortcut {
        sequence: "Alt+Left"
        onActivated: app.goBack()
    }
    Shortcut {
        sequence: "Alt+Right"
        onActivated: app.goForward()
    }
    Shortcut {
        sequence: "Ctrl+,"
        onActivated: themeStoreDialog.open()
    }

    function openGotoDialog() {
        gotoInput.text = ""
        gotoPopup.open()
        gotoInput.forceActiveFocus()
    }

    function executeCommandAction(actionId, actionArg) {
        if (actionId === "open_binary") {
            openBinaryDialog.open()
        } else if (actionId === "open_goto") {
            openGotoDialog()
        } else if (actionId === "open_themes") {
            themeStoreDialog.open()
        } else if (actionId === "import_theme") {
            importThemeDialog.open()
        } else if (actionId === "open_diagnostics") {
            app.reopenDiagnosticsPrompt()
        } else if (actionId === "set_syntax") {
            app.setSyntax(actionArg)
        } else if (actionId === "set_ir_tier") {
            app.setIrTierMode(actionArg)
        } else if (actionId === "toggle_ssa") {
            app.toggleIrSsa()
        } else if (actionId === "toggle_fold") {
            app.setIrFoldMode(!app.irFold)
        } else if (actionId === "toggle_origins") {
            app.toggleIrOrigins()
        } else if (actionId === "nav_back") {
            app.goBack()
        } else if (actionId === "nav_forward") {
            app.goForward()
        } else if (actionId === "select_function") {
            app.selectFunction(actionArg)
        } else if (actionId === "select_theme") {
            themeBridge.selectTheme(actionArg)
        }
    }

    FileDialog {
        id: openBinaryDialog
        title: "Open ELF or PE Binary"
        onAccepted: app.openBinary(selectedFile.toString())
    }

    FileDialog {
        id: importThemeDialog
        title: "Import VS Code Theme (.vsix or .json)"
        nameFilters: ["VS Code Themes (*.vsix *.json *.jsonc)", "All files (*)"]
        onAccepted: themeBridge.importLocalFile(selectedFile.toString())
    }

    ColumnLayout {
        anchors.fill: parent
        spacing: 0

        TopBar {
            Layout.fillWidth: true
            Layout.preferredHeight: Theme.topBarHeight
            theme: themeBridge
            controller: app
            onOpenBinaryClicked: openBinaryDialog.open()
            onCommandPaletteClicked: {
                commandModel.rebuild("")
                commandPalette.openPalette()
            }
            onThemeStoreClicked: themeStoreDialog.open()
            onDiagnosticsClicked: app.reopenDiagnosticsPrompt()
        }

        // Hairline separator
        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: 1
            color: themeBridge.borderSubtle
        }

        RowLayout {
            Layout.fillWidth: true
            Layout.fillHeight: true
            spacing: 0

            ActivityRail {
                Layout.fillHeight: true
                Layout.preferredWidth: 44
                theme: themeBridge
                functionsVisible: root.showFunctionsPane
                onToggleFunctions: root.showFunctionsPane = !root.showFunctionsPane
                onOpenPalette: {
                    commandModel.rebuild("")
                    commandPalette.openPalette()
                }
                onOpenThemes: themeStoreDialog.open()
                onOpenDiagnostics: app.reopenDiagnosticsPrompt()
            }

            Rectangle {
                Layout.fillHeight: true
                Layout.preferredWidth: 1
                color: themeBridge.borderSubtle
            }

            Item {
                Layout.fillWidth: true
                Layout.fillHeight: true

                // Welcome empty state before any binary is opened
                Rectangle {
                    anchors.fill: parent
                    color: themeBridge.bgCanvas
                    visible: !app.hasBinary

                    ColumnLayout {
                        anchors.centerIn: parent
                        spacing: 14
                        width: 440

                        Rectangle {
                            Layout.alignment: Qt.AlignHCenter
                            width: 52
                            height: 52
                            radius: Theme.radiusLg
                            color: themeBridge.bgElevated
                            border.color: themeBridge.borderStrong
                            border.width: 1

                            Text {
                                anchors.centerIn: parent
                                text: "F"
                                font.family: Theme.fontUi
                                font.pixelSize: 24
                                font.weight: Font.Bold
                                color: themeBridge.accent
                            }
                        }

                        Text {
                            Layout.alignment: Qt.AlignHCenter
                            text: "Fulgurite Workbench"
                            font.family: Theme.fontUi
                            font.pixelSize: 20
                            font.weight: Font.DemiBold
                            color: themeBridge.textPrimary
                        }

                        Text {
                            Layout.fillWidth: true
                            horizontalAlignment: Text.AlignHCenter
                            wrapMode: Text.WordWrap
                            text: "Open an ELF or PE binary to inspect recovered functions, synchronized disassembly, and SSA LIR/MIR with full provenance."
                            font.family: Theme.fontUi
                            font.pixelSize: 13
                            color: themeBridge.textSecondary
                        }

                        RowLayout {
                            Layout.alignment: Qt.AlignHCenter
                            Layout.topMargin: 6
                            spacing: 10

                            Button {
                                text: "Open Binary (Ctrl+O)"
                                onClicked: openBinaryDialog.open()
                                background: Rectangle {
                                    color: parent.hovered ? Qt.lighter(themeBridge.accent, 1.08) : themeBridge.accent
                                    radius: Theme.radiusMd
                                }
                                contentItem: Text {
                                    text: parent.text
                                    color: themeBridge.accentFg
                                    font.family: Theme.fontUi
                                    font.pixelSize: 12
                                    font.weight: Font.DemiBold
                                    horizontalAlignment: Text.AlignHCenter
                                    verticalAlignment: Text.AlignVCenter
                                    leftPadding: 14
                                    rightPadding: 14
                                    topPadding: 8
                                    bottomPadding: 8
                                }
                            }

                            Button {
                                text: "Themes (" + themeBridge.themeCount + ")"
                                onClicked: themeStoreDialog.open()
                                background: Rectangle {
                                    color: parent.hovered ? themeBridge.bgHover : themeBridge.bgElevated
                                    border.color: themeBridge.borderStrong
                                    border.width: 1
                                    radius: Theme.radiusMd
                                }
                                contentItem: Text {
                                    text: parent.text
                                    color: themeBridge.textPrimary
                                    font.family: Theme.fontUi
                                    font.pixelSize: 12
                                    horizontalAlignment: Text.AlignHCenter
                                    verticalAlignment: Text.AlignVCenter
                                    leftPadding: 14
                                    rightPadding: 14
                                    topPadding: 8
                                    bottomPadding: 8
                                }
                            }
                        }
                    }
                }

                // Main 3-pane workbench SplitView
                SplitView {
                    anchors.fill: parent
                    orientation: Qt.Horizontal
                    visible: app.hasBinary

                    handle: Rectangle {
                        implicitWidth: 1
                        color: SplitHandle.hovered ? themeBridge.accent : themeBridge.borderSubtle
                    }

                    FunctionsPane {
                        id: functionsPane
                        visible: root.showFunctionsPane
                        SplitView.preferredWidth: 256
                        SplitView.minimumWidth: 190
                        SplitView.maximumWidth: 420
                        theme: themeBridge
                        controller: app
                        model: functionModel
                    }

                    DisasmPane {
                        id: disasmPane
                        SplitView.fillWidth: true
                        SplitView.minimumWidth: 340
                        theme: themeBridge
                        controller: app
                        model: disasmModel
                        showBytes: root.showBytesColumn
                        onToggleBytes: root.showBytesColumn = !root.showBytesColumn
                        onOpenGoto: root.openGotoDialog()
                    }

                    IrPane {
                        id: irPane
                        SplitView.preferredWidth: 480
                        SplitView.minimumWidth: 300
                        theme: themeBridge
                        controller: app
                        model: irModel
                    }
                }
            }
        }

        // Bottom Status Bar
        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: Theme.statusBarHeight
            color: themeBridge.bgElevated

            Rectangle {
                anchors.top: parent.top
                anchors.left: parent.left
                anchors.right: parent.right
                height: 1
                color: themeBridge.borderSubtle
            }

            RowLayout {
                anchors.fill: parent
                anchors.leftMargin: 10
                anchors.rightMargin: 10
                spacing: 12

                RowLayout {
                    spacing: 6
                    Rectangle {
                        width: 7
                        height: 7
                        radius: 4
                        color: app.isAnalyzing ? themeBridge.accent : (app.hasBinary ? themeBridge.confCertain : themeBridge.textMuted)
                    }
                    Text {
                        text: app.statusText
                        font.family: Theme.fontUi
                        font.pixelSize: Theme.fontSizeSm
                        color: themeBridge.textSecondary
                        elide: Text.ElideRight
                    }
                }

                Item { Layout.fillWidth: true }

                Text {
                    visible: app.cursorVaHex.length > 0
                    text: "Cursor: " + app.cursorVaHex
                    font.family: Theme.fontMono
                    font.pixelSize: Theme.fontSizeSm
                    color: themeBridge.textSecondary
                }

                Text {
                    text: themeBridge.activeThemeName
                    font.family: Theme.fontUi
                    font.pixelSize: Theme.fontSizeSm
                    color: themeBridge.textMuted
                }

                Text {
                    text: "Diagnostics: " + (app.diagnosticsOptIn ? "On" : "Off")
                    font.family: Theme.fontUi
                    font.pixelSize: Theme.fontSizeSm
                    color: app.diagnosticsOptIn ? themeBridge.confCertain : themeBridge.textMuted
                }
            }
        }
    }

    // Go-To Address / Symbol Popup (G)
    Popup {
        id: gotoPopup
        anchors.centerIn: Overlay.overlay
        width: 420
        padding: 14
        modal: true
        focus: true
        closePolicy: Popup.CloseOnEscape | Popup.CloseOnPressOutside

        background: Rectangle {
            color: themeBridge.bgElevated
            border.color: themeBridge.borderStrong
            border.width: 1
            radius: Theme.radiusLg
        }

        ColumnLayout {
            anchors.fill: parent
            spacing: 10

            Text {
                text: "Go to Address or Symbol"
                font.family: Theme.fontUi
                font.pixelSize: 13
                font.weight: Font.DemiBold
                color: themeBridge.textPrimary
            }

            TextField {
                id: gotoInput
                Layout.fillWidth: true
                placeholderText: "0x402140, main, sub_401000, or entry"
                placeholderTextColor: themeBridge.textMuted
                color: themeBridge.textPrimary
                font.family: Theme.fontMono
                font.pixelSize: 12
                selectByMouse: true
                background: Rectangle {
                    color: themeBridge.bgSurface
                    border.color: parent.activeFocus ? themeBridge.accent : themeBridge.borderSubtle
                    border.width: 1
                    radius: Theme.radiusSm
                }
                Keys.onReturnPressed: {
                    app.goToQuery(gotoInput.text)
                    gotoPopup.close()
                }
            }

            RowLayout {
                Layout.fillWidth: true
                Item { Layout.fillWidth: true }
                Button {
                    text: "Cancel"
                    onClicked: gotoPopup.close()
                    background: Rectangle {
                        color: parent.hovered ? themeBridge.bgHover : "transparent"
                        radius: Theme.radiusSm
                    }
                    contentItem: Text {
                        text: parent.text
                        color: themeBridge.textSecondary
                        font.family: Theme.fontUi
                        font.pixelSize: 12
                    }
                }
                Button {
                    text: "Jump"
                    onClicked: {
                        app.goToQuery(gotoInput.text)
                        gotoPopup.close()
                    }
                    background: Rectangle {
                        color: themeBridge.accent
                        radius: Theme.radiusSm
                    }
                    contentItem: Text {
                        text: parent.text
                        color: themeBridge.accentFg
                        font.family: Theme.fontUi
                        font.pixelSize: 12
                        font.weight: Font.DemiBold
                    }
                }
            }
        }
    }

    CommandPalette {
        id: commandPalette
        theme: themeBridge
        model: commandModel
        onExecuteAction: function(actionId, actionArg) {
            root.executeCommandAction(actionId, actionArg)
        }
    }

    ThemeStoreDialog {
        id: themeStoreDialog
        theme: themeBridge
        installedModel: themeModel
        storeModel: storeModel
        onRequestImportFile: importThemeDialog.open()
    }

    DiagnosticsPrompt {
        id: diagnosticsPrompt
        theme: themeBridge
        controller: app
    }
}
