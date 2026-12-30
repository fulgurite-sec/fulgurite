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
    width: 1520
    height: 920
    minimumWidth: 1024
    minimumHeight: 640
    title: app.hasBinary ? ("Fulgurite — " + app.binaryName) : "Fulgurite"
    color: themeBridge.bgCanvas

    property bool showFunctionsPane: true
    property bool showBottomPanel: true
    property bool showFactsInspector: true
    property bool showBytesColumn: true
    property string bottomLeftTab: "hex"
    property string activeView: "workbench"

    readonly property bool textInputFocused: activeFocusItem !== null && (activeFocusItem instanceof TextInput)
    readonly property bool singleKeyShortcutsEnabled:
        app.hasBinary
        && !textInputFocused
        && !commandPalette.visible
        && !themeStoreDialog.visible
        && !settingsDialog.visible
        && !diagnosticsPrompt.visible
        && !gotoPopup.visible
        && !editDialogs.anyOpen

    ThemeBridge {
        id: themeBridge
        onPaletteChanged: {
            disasmModel.rehighlight()
            irModel.rehighlight()
            hexModel.rehighlight()
            graphNodeModel.rehighlight()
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
        onHexUpdated: {
            var hIdx = hexModel.syncFromHub()
            if (hIdx >= 0) {
                hexPane.scrollToRow(hIdx)
            }
        }
        onXrefsUpdated: {
            xrefsModel.syncFromHub()
        }
        onFactsUpdated: {
            factsModel.syncFromHub()
        }
        onStackUpdated: {
            stackModel.syncFromHub()
        }
        onConsoleUpdated: {
            consoleModel.syncFromHub()
        }
        onGraphUpdated: {
            graphNodeModel.syncFromHub()
            graphStubModel.syncFromHub()
        }
        onOverviewUpdated: {
            mitigationModel.syncFromHub()
            regionModel.syncFromHub()
            headerFieldModel.syncFromHub()
            anomalyModel.syncFromHub()
        }
        onSymbolsUpdated: {
            symbolsModel.syncFromHub()
        }
        onStringsUpdated: {
            stringsModel.syncFromHub()
        }
        onKeybindsUpdated: {
            commandModel.rebuild("")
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
            graphNodeModel.setCursorVa(vaHex)
        }
        onSmokeTestFinished: {
            if (app.hasBinary) {
                if (mitigationModel.rowTotal <= 0 || regionModel.segmentCount <= 0 || headerFieldModel.rowTotal <= 0) {
                    console.error("Smoke test failed: Overview models did not populate (mitigations="
                                  + mitigationModel.rowTotal + ", segments=" + regionModel.segmentCount
                                  + ", headers=" + headerFieldModel.rowTotal + ")")
                    Qt.exit(1)
                    return
                }
                app.applyKeybindPreset("ida")
                if (app.keyNavBack !== "Escape" || app.keyPalette !== "Ctrl+Shift+P") {
                    console.error("Smoke test failed: IDA keybind preset did not apply")
                    Qt.exit(1)
                    return
                }
                app.applyKeybindPreset("fulgurite")
            }
            if (graphNodeModel.rowTotal > 0) {
                if (cfgGraphView.renderedBlockCount !== graphNodeModel.rowTotal || cfgGraphView.firstCardWidth() <= 0) {
                    console.error("Smoke test failed: CFG BasicBlockCard delegates did not instantiate (expected "
                                  + graphNodeModel.rowTotal + ", rendered " + cfgGraphView.renderedBlockCount
                                  + ", firstCardWidth=" + cfgGraphView.firstCardWidth() + ")")
                    Qt.exit(1)
                    return
                }
            }
            Qt.quit()
        }
    }

    FunctionListModel { id: functionModel }
    DisasmListModel { id: disasmModel }
    IrListModel { id: irModel }
    HexListModel { id: hexModel }
    XrefsListModel { id: xrefsModel }
    FactsListModel { id: factsModel }
    StackFrameListModel { id: stackModel }
    ConsoleListModel { id: consoleModel }
    GraphNodeListModel { id: graphNodeModel }
    GraphStubListModel { id: graphStubModel }
    MitigationListModel { id: mitigationModel }
    RegionListModel { id: regionModel }
    HeaderFieldListModel { id: headerFieldModel }
    AnomalyListModel { id: anomalyModel }
    SymbolsListModel { id: symbolsModel }
    StringsListModel { id: stringsModel }
    ThemeListModel { id: themeModel }
    StoreSearchModel { id: storeModel }
    CommandListModel { id: commandModel }

    // Global keyboard shortcuts (driven dynamically by active keybind preset)
    Shortcut {
        sequence: "Ctrl+O"
        onActivated: openBinaryDialog.open()
    }
    Shortcut {
        sequence: app.keyPalette
        onActivated: {
            commandModel.rebuild("")
            commandPalette.openPalette()
        }
    }
    Shortcut {
        sequence: app.keyGoto
        enabled: root.singleKeyShortcutsEnabled
        onActivated: openGotoDialog()
    }
    Shortcut {
        sequence: app.keyToggleGraph
        enabled: root.singleKeyShortcutsEnabled
        onActivated: setActiveView(root.activeView === "graph" ? "workbench" : "graph")
    }
    Shortcut {
        sequence: "Ctrl+1"
        enabled: app.hasBinary
        onActivated: setActiveView("workbench")
    }
    Shortcut {
        sequence: "Ctrl+2"
        enabled: app.hasBinary
        onActivated: setActiveView("graph")
    }
    Shortcut {
        sequence: "Ctrl+3"
        enabled: app.hasBinary
        onActivated: setActiveView("overview")
    }
    Shortcut {
        sequence: app.keyRename
        enabled: root.singleKeyShortcutsEnabled && app.cursorVaHex.length > 0
        onActivated: openRenameAtCursor()
    }
    Shortcut {
        sequence: app.keyComment
        enabled: root.singleKeyShortcutsEnabled && app.cursorVaHex.length > 0
        onActivated: openCommentAtCursor()
    }
    Shortcut {
        sequence: app.keyXrefs
        enabled: app.keyXrefsSingleKey ? root.singleKeyShortcutsEnabled : app.hasBinary
        onActivated: {
            setActiveView("workbench")
            root.showBottomPanel = true
        }
    }
    Shortcut {
        sequence: "Ctrl+Z"
        enabled: app.hasBinary && app.canUndo && !root.textInputFocused
        onActivated: app.undoEdit()
    }
    Shortcut {
        sequence: "Ctrl+Shift+Z"
        enabled: app.hasBinary && app.canRedo && !root.textInputFocused
        onActivated: app.redoEdit()
    }
    Shortcut {
        sequence: "Ctrl+S"
        enabled: app.hasBinary
        onActivated: app.saveProject()
    }
    Shortcut {
        sequence: app.keyNavBack
        enabled: app.keyNavBackSingleKey ? root.singleKeyShortcutsEnabled : app.hasBinary
        onActivated: app.goBack()
    }
    Shortcut {
        sequence: app.keyNavForward
        enabled: app.hasBinary
        onActivated: app.goForward()
    }
    Shortcut {
        sequence: "Ctrl+,"
        onActivated: settingsDialog.openSettings()
    }

    function setActiveView(viewId) {
        var next = (viewId === "graph" || viewId === "overview") ? viewId : "workbench"
        if (root.activeView === next) return
        root.activeView = next
        app.activateGraphView(next === "graph")
    }

    function openGotoDialog() {
        gotoInput.text = ""
        gotoPopup.open()
        gotoInput.forceActiveFocus()
    }

    function openRenameAtCursor() {
        var target = app.cursorVaHex.length > 0 ? app.cursorVaHex : app.selectedFunctionHex
        if (target.length > 0) {
            editDialogs.openRename(target, app.provCurrentName)
        }
    }

    function openCommentAtCursor() {
        var target = app.cursorVaHex.length > 0 ? app.cursorVaHex : app.selectedFunctionHex
        if (target.length > 0) {
            editDialogs.openComment(target, app.provCurrentComment)
        }
    }

    function openRejectCurrentFunction() {
        if (app.canRejectCurrent && app.selectedFunctionHex.length > 0) {
            editDialogs.openReject(app.selectedFunctionHex, app.functionHeader)
        }
    }

    function executeCommandAction(actionId, actionArg) {
        if (actionId === "open_binary") {
            openBinaryDialog.open()
        } else if (actionId === "open_goto") {
            openGotoDialog()
        } else if (actionId === "open_themes") {
            themeStoreDialog.open()
        } else if (actionId === "open_settings") {
            settingsDialog.openSettings()
        } else if (actionId === "set_keybind_preset") {
            app.applyKeybindPreset(actionArg)
        } else if (actionId === "set_view") {
            setActiveView(actionArg)
        } else if (actionId === "open_strings") {
            setActiveView("overview")
            overviewTab.subTab = "strings"
        } else if (actionId === "open_symbols") {
            setActiveView("overview")
            overviewTab.subTab = "symbols"
        } else if (actionId === "import_theme") {
            importThemeDialog.open()
        } else if (actionId === "open_diagnostics") {
            app.reopenDiagnosticsPrompt()
        } else if (actionId === "set_syntax") {
            app.setSyntax(actionArg)
        } else if (actionId === "toggle_graph_view") {
            setActiveView(root.activeView === "graph" ? "workbench" : "graph")
        } else if (actionId === "set_graph_content") {
            setActiveView("graph")
            app.setGraphContent(actionArg)
        } else if (actionId === "set_graph_mode") {
            setActiveView("graph")
            app.setGraphMode(actionArg)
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
        } else if (actionId === "open_rename") {
            openRenameAtCursor()
        } else if (actionId === "open_comment") {
            openCommentAtCursor()
        } else if (actionId === "open_reject") {
            openRejectCurrentFunction()
        } else if (actionId === "undo_edit") {
            app.undoEdit()
        } else if (actionId === "redo_edit") {
            app.redoEdit()
        } else if (actionId === "save_project") {
            app.saveProject()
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
            activeView: root.activeView
            onViewSelected: function(viewId) { root.setActiveView(viewId) }
            onOpenBinaryClicked: openBinaryDialog.open()
            onCommandPaletteClicked: {
                commandModel.rebuild("")
                commandPalette.openPalette()
            }
            onThemeStoreClicked: themeStoreDialog.open()
            onDiagnosticsClicked: app.reopenDiagnosticsPrompt()
            onSettingsClicked: settingsDialog.openSettings()
        }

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
                bottomVisible: root.showBottomPanel
                inspectorVisible: root.showFactsInspector
                onToggleFunctions: root.showFunctionsPane = !root.showFunctionsPane
                onToggleBottom: root.showBottomPanel = !root.showBottomPanel
                onToggleInspector: root.showFactsInspector = !root.showFactsInspector
                onOpenPalette: {
                    commandModel.rebuild("")
                    commandPalette.openPalette()
                }
                onOpenThemes: themeStoreDialog.open()
                onOpenDiagnostics: app.reopenDiagnosticsPrompt()
                onOpenSettings: settingsDialog.openSettings()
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
                            text: "Open an ELF or PE binary to inspect recovered functions, synchronized disassembly, SSA LIR/MIR, hex bytes, cross-references, and FactStore evidence."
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

                // Main 4-zone workbench SplitView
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
                        SplitView.preferredWidth: 244
                        SplitView.minimumWidth: 185
                        SplitView.maximumWidth: 380
                        theme: themeBridge
                        controller: app
                        model: functionModel
                        onRequestRenameFunction: function(entryHex, currentName) {
                            editDialogs.openRename(entryHex, currentName)
                        }
                        onRequestRejectFunction: function(entryHex, currentName) {
                            editDialogs.openReject(entryHex, currentName)
                        }
                    }

                    // Center area: either Workbench SplitView or Interactive GPU CFG Graph
                    Item {
                        SplitView.fillWidth: true
                        SplitView.minimumWidth: 520

                        SplitView {
                            anchors.fill: parent
                            visible: root.activeView === "workbench"
                            orientation: Qt.Vertical

                            handle: Rectangle {
                                implicitHeight: 1
                                color: SplitHandle.hovered ? themeBridge.accent : themeBridge.borderSubtle
                            }

                        SplitView {
                            SplitView.fillHeight: true
                            SplitView.minimumHeight: 240
                            orientation: Qt.Horizontal

                            handle: Rectangle {
                                implicitWidth: 1
                                color: SplitHandle.hovered ? themeBridge.accent : themeBridge.borderSubtle
                            }

                            DisasmPane {
                                id: disasmPane
                                SplitView.fillWidth: true
                                SplitView.minimumWidth: 300
                                theme: themeBridge
                                controller: app
                                model: disasmModel
                                showBytes: root.showBytesColumn
                                onToggleBytes: root.showBytesColumn = !root.showBytesColumn
                                onOpenGoto: root.openGotoDialog()
                                onFocusXrefs: root.showBottomPanel = true
                                onRequestRename: function(vaHex) {
                                    editDialogs.openRename(vaHex, app.provCurrentName)
                                }
                                onRequestComment: function(vaHex) {
                                    editDialogs.openComment(vaHex, app.provCurrentComment)
                                }
                            }

                            IrPane {
                                id: irPane
                                SplitView.preferredWidth: 440
                                SplitView.minimumWidth: 260
                                theme: themeBridge
                                controller: app
                                model: irModel
                            }
                        }

                        // Bottom SplitView: (Hex | Stack Frame | Console) + Xrefs
                        SplitView {
                            visible: root.showBottomPanel
                            SplitView.preferredHeight: 268
                            SplitView.minimumHeight: 150
                            orientation: Qt.Horizontal

                            handle: Rectangle {
                                implicitWidth: 1
                                color: SplitHandle.hovered ? themeBridge.accent : themeBridge.borderSubtle
                            }

                            // Bottom-Left tabbed panel
                            Rectangle {
                                SplitView.fillWidth: true
                                SplitView.minimumWidth: 380
                                color: themeBridge.bgSurface

                                ColumnLayout {
                                    anchors.fill: parent
                                    spacing: 0

                                    // Tab strip: Hex View | Stack Frame | Console
                                    Rectangle {
                                        Layout.fillWidth: true
                                        Layout.preferredHeight: Theme.paneHeaderHeight
                                        color: themeBridge.bgElevated

                                        RowLayout {
                                            anchors.fill: parent
                                            anchors.leftMargin: 10
                                            anchors.rightMargin: 10
                                            spacing: 4

                                            Repeater {
                                                model: [
                                                    { id: "hex", label: "Hex View" },
                                                    { id: "stack", label: "Stack Frame" },
                                                    { id: "strings", label: "Strings (" + stringsModel.totalCount + ")" },
                                                    { id: "symbols", label: "Symbols (" + symbolsModel.totalCount + ")" },
                                                    { id: "console", label: "Console" }
                                                ]
                                                delegate: Rectangle {
                                                    required property var modelData
                                                    height: 22
                                                    implicitWidth: tabLbl.implicitWidth + 14
                                                    radius: 3
                                                    color: root.bottomLeftTab === modelData.id ? themeBridge.bgSelection : "transparent"
                                                    border.color: root.bottomLeftTab === modelData.id ? themeBridge.accent : "transparent"
                                                    border.width: 1
                                                    Text {
                                                        id: tabLbl
                                                        anchors.centerIn: parent
                                                        text: modelData.label
                                                        font.family: Theme.fontUi
                                                        font.pixelSize: 11
                                                        font.weight: root.bottomLeftTab === modelData.id ? Font.DemiBold : Font.Normal
                                                        color: root.bottomLeftTab === modelData.id ? themeBridge.textPrimary : themeBridge.textSecondary
                                                    }
                                                    MouseArea {
                                                        anchors.fill: parent
                                                        cursorShape: Qt.PointingHandCursor
                                                        onClicked: root.bottomLeftTab = modelData.id
                                                    }
                                                }
                                            }

                                            Item { Layout.fillWidth: true }
                                        }

                                        Rectangle {
                                            anchors.bottom: parent.bottom
                                            anchors.left: parent.left
                                            anchors.right: parent.right
                                            height: 1
                                            color: themeBridge.borderSubtle
                                        }
                                    }

                                    HexPane {
                                        id: hexPane
                                        visible: root.bottomLeftTab === "hex"
                                        Layout.fillWidth: true
                                        Layout.fillHeight: true
                                        theme: themeBridge
                                        controller: app
                                        model: hexModel
                                    }

                                    StackFrameView {
                                        visible: root.bottomLeftTab === "stack"
                                        Layout.fillWidth: true
                                        Layout.fillHeight: true
                                        theme: themeBridge
                                        controller: app
                                        model: stackModel
                                        compact: false
                                    }

                                    StringsPane {
                                        visible: root.bottomLeftTab === "strings"
                                        Layout.fillWidth: true
                                        Layout.fillHeight: true
                                        theme: themeBridge
                                        controller: app
                                        model: stringsModel
                                        onJumpToString: function(vaHex, _offQuery) {
                                            root.bottomLeftTab = "hex"
                                            app.navigateVa(vaHex)
                                        }
                                        onJumpToXref: function(xrefVaHex) {
                                            app.navigateVa(xrefVaHex)
                                        }
                                    }

                                    SymbolsPane {
                                        visible: root.bottomLeftTab === "symbols"
                                        Layout.fillWidth: true
                                        Layout.fillHeight: true
                                        theme: themeBridge
                                        model: symbolsModel
                                        onJumpToVa: function(vaHex) {
                                            app.navigateVa(vaHex)
                                        }
                                    }

                                    // Lightweight read-only Console log
                                    ListView {
                                        id: consoleList
                                        visible: root.bottomLeftTab === "console"
                                        Layout.fillWidth: true
                                        Layout.fillHeight: true
                                        clip: true
                                        model: consoleModel
                                        boundsBehavior: Flickable.StopAtBounds
                                        ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }

                                        delegate: Rectangle {
                                            id: cRow
                                            required property string timestamp
                                            required property string level
                                            required property string message

                                            width: consoleList.width
                                            height: 22
                                            color: "transparent"

                                            RowLayout {
                                                anchors.fill: parent
                                                anchors.leftMargin: 10
                                                anchors.rightMargin: 10
                                                spacing: 8

                                                Text {
                                                    text: cRow.timestamp
                                                    font.family: Theme.fontMono
                                                    font.pixelSize: 10
                                                    color: themeBridge.textMuted
                                                }
                                                Text {
                                                    text: cRow.level.toUpperCase()
                                                    Layout.preferredWidth: 34
                                                    font.family: Theme.fontMono
                                                    font.pixelSize: 10
                                                    font.weight: Font.DemiBold
                                                    color: cRow.level === "ok"
                                                           ? themeBridge.confCertain
                                                           : (cRow.level === "err"
                                                              ? themeBridge.confLow
                                                              : (cRow.level === "warn" ? themeBridge.confMedium : themeBridge.accent))
                                                }
                                                Text {
                                                    Layout.fillWidth: true
                                                    text: cRow.message
                                                    font.family: Theme.fontMono
                                                    font.pixelSize: 11
                                                    color: themeBridge.textPrimary
                                                    elide: Text.ElideRight
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            XrefsPane {
                                id: xrefsPane
                                SplitView.preferredWidth: 420
                                SplitView.minimumWidth: 260
                                theme: themeBridge
                                controller: app
                                model: xrefsModel
                            }
                        }
                        }

                        CfgGraphView {
                            id: cfgGraphView
                            anchors.fill: parent
                            visible: root.activeView === "graph"
                            theme: themeBridge
                            controller: app
                            graphModel: graphNodeModel
                            stubModel: graphStubModel
                        }

                        OverviewTab {
                            id: overviewTab
                            anchors.fill: parent
                            visible: root.activeView === "overview"
                            theme: themeBridge
                            controller: app
                            mitigationModel: mitigationModel
                            regionModel: regionModel
                            headerFieldModel: headerFieldModel
                            anomalyModel: anomalyModel
                            symbolsModel: symbolsModel
                            stringsModel: stringsModel
                            onJumpToVa: function(vaHex) {
                                root.setActiveView("workbench")
                                app.navigateVa(vaHex)
                            }
                            onJumpToHexOffset: function(offQuery) {
                                root.setActiveView("workbench")
                                root.showBottomPanel = true
                                root.bottomLeftTab = "hex"
                                app.jumpToFileOffset(offQuery)
                            }
                            onJumpToStringHex: function(vaHex, _offQuery) {
                                root.setActiveView("workbench")
                                root.showBottomPanel = true
                                root.bottomLeftTab = "hex"
                                app.navigateVa(vaHex)
                            }
                        }
                    }

                    // Right-hand Facts & Evidence Inspector
                    FactsInspector {
                        id: factsInspector
                        visible: root.showFactsInspector
                        SplitView.preferredWidth: 308
                        SplitView.minimumWidth: 250
                        SplitView.maximumWidth: 440
                        theme: themeBridge
                        controller: app
                        factsModel: factsModel
                        stackModel: stackModel
                        onRequestRename: root.openRenameAtCursor()
                        onRequestComment: root.openCommentAtCursor()
                        onRequestReject: root.openRejectCurrentFunction()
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
                    visible: root.activeView === "graph" && graphNodeModel.layoutStatusText.length > 0
                    text: graphNodeModel.layoutStatusText
                    font.family: Theme.fontMono
                    font.pixelSize: Theme.fontSizeSm
                    color: themeBridge.accent
                }

                Text {
                    visible: app.cursorLocationLabel.length > 0
                    text: "Cursor: " + app.cursorLocationLabel
                    font.family: Theme.fontMono
                    font.pixelSize: Theme.fontSizeSm
                    color: themeBridge.textSecondary
                }

                Text {
                    visible: app.hasBinary
                    text: app.persistenceStatus
                    font.family: Theme.fontUi
                    font.pixelSize: Theme.fontSizeSm
                    color: app.unsavedEdits > 0 ? themeBridge.accent : themeBridge.textMuted
                }

                Text {
                    text: themeBridge.activeThemeName
                    font.family: Theme.fontUi
                    font.pixelSize: Theme.fontSizeSm
                    color: themeBridge.textMuted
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

    EditDialogs {
        id: editDialogs
        theme: themeBridge
        controller: app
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

    SettingsDialog {
        id: settingsDialog
        theme: themeBridge
        controller: app
        onOpenThemeStoreRequested: themeStoreDialog.open()
        onOpenDiagnosticsPreviewRequested: app.reopenDiagnosticsPrompt()
    }

    DiagnosticsPrompt {
        id: diagnosticsPrompt
        theme: themeBridge
        controller: app
    }
}
