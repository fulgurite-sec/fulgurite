// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import com.fulgurite.gui

Popup {
    id: dlg
    required property ThemeBridge theme
    required property AppController controller

    property string activeSection: "keybinds"
    property string draftSyntax: "intel"
    property string draftIrTier: "mir"
    property int draftMinLen: 4
    property string draftMonoFont: "JetBrains Mono"
    property var installedMonoFonts: []
    property string fontFilter: ""
    property bool draftDiagOptIn: false
    property bool draftDiagSuppressed: false
    property string draftDiagEndpoint: ""

    signal openThemeStoreRequested()
    signal openDiagnosticsPreviewRequested()

    anchors.centerIn: Overlay.overlay
    width: 680
    height: 600
    padding: 0
    modal: true
    focus: true
    closePolicy: Popup.CloseOnEscape | Popup.CloseOnPressOutside

    TextMetrics { id: monoProbeA; font.pixelSize: 16; text: "iiiiiiiiii" }
    TextMetrics { id: monoProbeB; font.pixelSize: 16; text: "WWWWWWWWWW" }
    TextMetrics { id: monoProbeC; font.pixelSize: 16; text: "0123456789" }

    function refreshMonospaceFonts() {
        var found = []
        var seen = {}
        var nativeJson = controller.listSystemMonoFonts()
        if (nativeJson && nativeJson.length > 0) {
            try {
                var parsed = JSON.parse(nativeJson)
                if (Array.isArray(parsed)) {
                    for (var n = 0; n < parsed.length; n++) {
                        var nf = parsed[n]
                        if (nf && !seen[nf]) {
                            seen[nf] = true
                            found.push(nf)
                        }
                    }
                }
            } catch (e) {
                found = []
                seen = {}
            }
        }
        if (found.length === 0) {
            var hints = [
                "mono", "code", "console", "consolas", "courier", "menlo", "monaco",
                "hack", "iosevka", "terminus", "inconsolata", "cascadia", "jetbrains",
                "fira", "nerd", "meslo", "victor", "fantasque", "hermit", "fixed",
                "profont", "agave", "anonymous", "andale", "lucida", "ocr", "pragmata",
                "recursive", "input"
            ]
            var all = Qt.fontFamilies()
            for (var i = 0; i < all.length; i++) {
                var fam = all[i]
                if (!fam || seen[fam]) continue
                var lower = fam.toLowerCase()
                var maybeMono = false
                for (var h = 0; h < hints.length; h++) {
                    if (lower.indexOf(hints[h]) !== -1) {
                        maybeMono = true
                        break
                    }
                }
                if (!maybeMono) continue
                monoProbeA.font.family = fam
                monoProbeB.font.family = fam
                monoProbeC.font.family = fam
                var wa = monoProbeA.advanceWidth
                var wb = monoProbeB.advanceWidth
                var wc = monoProbeC.advanceWidth
                if (wa > 10 && Math.abs(wa - wb) < 0.5 && Math.abs(wa - wc) < 0.5) {
                    seen[fam] = true
                    found.push(fam)
                }
            }
        }
        var current = controller.monoFontFamily
        if (current && current.length > 0 && !seen[current]) {
            seen[current] = true
            found.push(current)
        }
        if (!seen["JetBrains Mono"]) {
            found.push("JetBrains Mono")
        }
        found.sort(function(a, b) {
            return a.toLowerCase().localeCompare(b.toLowerCase())
        })
        dlg.installedMonoFonts = found
    }

    onActiveSectionChanged: {
        if (dlg.activeSection === "defaults" && dlg.installedMonoFonts.length === 0) {
            dlg.refreshMonospaceFonts()
        }
    }

    function filteredMonoFonts() {
        var q = dlg.fontFilter.trim().toLowerCase()
        if (q.length === 0) return dlg.installedMonoFonts
        var out = []
        for (var i = 0; i < dlg.installedMonoFonts.length; i++) {
            if (dlg.installedMonoFonts[i].toLowerCase().indexOf(q) !== -1) {
                out.push(dlg.installedMonoFonts[i])
            }
        }
        return out
    }

    function openSettings() {
        dlg.draftSyntax = controller.syntaxMode
        dlg.draftIrTier = controller.defaultIrTier
        dlg.draftMinLen = controller.defaultStringMinLen
        dlg.draftMonoFont = controller.monoFontFamily
        dlg.fontFilter = ""
        dlg.draftDiagOptIn = controller.diagnosticsOptIn
        dlg.draftDiagSuppressed = controller.diagnosticsSuppressed
        dlg.draftDiagEndpoint = controller.diagnosticsEndpointValue
        if (dlg.activeSection === "defaults" && dlg.installedMonoFonts.length === 0) {
            dlg.refreshMonospaceFonts()
        }
        dlg.open()
    }

    background: Rectangle {
        color: theme.bgElevated
        border.color: theme.borderStrong
        border.width: 1
        radius: Theme.radiusLg
    }

    ColumnLayout {
        anchors.fill: parent
        spacing: 0

        // Dialog Header
        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: 44
            color: theme.bgSurface
            radius: Theme.radiusLg

            RowLayout {
                anchors.fill: parent
                anchors.leftMargin: 16
                anchors.rightMargin: 12
                spacing: 8

                Text {
                    text: "Settings & Keybind Presets"
                    font.family: Theme.fontUi
                    font.pixelSize: 14
                    font.weight: Font.DemiBold
                    color: theme.textPrimary
                }

                Item { Layout.fillWidth: true }

                Repeater {
                    model: [
                        { id: "keybinds", label: "Keybindings" },
                        { id: "defaults", label: "Defaults & Theme" },
                        { id: "diagnostics", label: "Diagnostics & Privacy" }
                    ]
                    delegate: Rectangle {
                        required property var modelData
                        height: 24
                        implicitWidth: secLbl.implicitWidth + 16
                        radius: Theme.radiusSm
                        color: dlg.activeSection === modelData.id ? theme.bgSelection : "transparent"
                        border.color: dlg.activeSection === modelData.id ? theme.accent : "transparent"
                        border.width: 1

                        Text {
                            id: secLbl
                            anchors.centerIn: parent
                            text: modelData.label
                            font.family: Theme.fontUi
                            font.pixelSize: 11
                            font.weight: dlg.activeSection === modelData.id ? Font.DemiBold : Font.Normal
                            color: dlg.activeSection === modelData.id ? theme.textPrimary : theme.textSecondary
                        }

                        MouseArea {
                            anchors.fill: parent
                            cursorShape: Qt.PointingHandCursor
                            onClicked: dlg.activeSection = modelData.id
                        }
                    }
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

        // ==================== Section 1: Keybinding Presets ====================
        ColumnLayout {
            visible: dlg.activeSection === "keybinds"
            Layout.fillWidth: true
            Layout.fillHeight: true
            Layout.margins: 16
            spacing: 12

            Text {
                text: "Choose a keybinding preset (applied immediately and saved):"
                font.family: Theme.fontUi
                font.pixelSize: 12
                color: theme.textSecondary
            }

            GridLayout {
                Layout.fillWidth: true
                columns: 2
                columnSpacing: 10
                rowSpacing: 8

                Repeater {
                    model: [
                        { id: "fulgurite", title: "Fulgurite (Default)", desc: "Ctrl+K palette · G go-to · N rename · X xrefs · Alt+Left/Right" },
                        { id: "ida", title: "IDA-like", desc: "Ctrl+Shift+P palette · G go-to · N rename · X xrefs · Esc back" },
                        { id: "binja", title: "Binja-like", desc: "Ctrl+P palette · G go-to · N rename · X xrefs · Alt+Left/Right" },
                        { id: "ghidra", title: "Ghidra-like", desc: "Ctrl+K palette · G go-to · L rename · Ctrl+Shift+F xrefs" }
                    ]
                    delegate: Rectangle {
                        id: pCard
                        required property var modelData
                        readonly property bool selected: dlg.controller.keybindPreset === modelData.id

                        Layout.fillWidth: true
                        implicitHeight: 58
                        radius: Theme.radiusMd
                        color: pCard.selected
                               ? theme.bgSelection
                               : (pMa.containsMouse ? theme.bgHover : theme.bgSurface)
                        border.color: pCard.selected ? theme.accent : theme.borderSubtle
                        border.width: 1

                        ColumnLayout {
                            anchors.fill: parent
                            anchors.margins: 9
                            spacing: 2

                            Text {
                                text: pCard.modelData.title
                                font.family: Theme.fontUi
                                font.pixelSize: 12
                                font.weight: Font.DemiBold
                                color: pCard.selected ? theme.accent : theme.textPrimary
                            }
                            Text {
                                Layout.fillWidth: true
                                text: pCard.modelData.desc
                                font.family: Theme.fontMono
                                font.pixelSize: 10
                                color: theme.textSecondary
                                elide: Text.ElideRight
                            }
                        }

                        MouseArea {
                            id: pMa
                            anchors.fill: parent
                            hoverEnabled: true
                            cursorShape: Qt.PointingHandCursor
                            onClicked: dlg.controller.applyKeybindPreset(pCard.modelData.id)
                        }
                    }
                }
            }

            // Active Shortcut Cheat-Sheet
            Rectangle {
                Layout.fillWidth: true
                Layout.fillHeight: true
                radius: Theme.radiusMd
                color: theme.bgSurface
                border.color: theme.borderSubtle
                border.width: 1

                ListView {
                    anchors.fill: parent
                    anchors.margins: 8
                    clip: true
                    boundsBehavior: Flickable.StopAtBounds
                    ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }
                    model: [
                        { action: "Open Binary", seq: "Ctrl+O" },
                        { action: "Command Palette", seq: dlg.controller.keyPalette },
                        { action: "Go to Address / Symbol", seq: dlg.controller.keyGoto },
                        { action: "Toggle Workbench / CFG Graph", seq: dlg.controller.keyToggleGraph },
                        { action: "Switch View (Workbench / Graph / Overview)", seq: "Ctrl+1 / Ctrl+2 / Ctrl+3" },
                        { action: "Rename Symbol at Cursor", seq: dlg.controller.keyRename },
                        { action: "Edit Comment at Cursor", seq: dlg.controller.keyComment },
                        { action: "Focus Xrefs Panel", seq: dlg.controller.keyXrefs },
                        { action: "Navigate Back", seq: dlg.controller.keyNavBack },
                        { action: "Navigate Forward", seq: dlg.controller.keyNavForward },
                        { action: "Undo / Redo Edit", seq: "Ctrl+Z / Ctrl+Shift+Z" },
                        { action: "Save Project (SQLite + JSONL)", seq: "Ctrl+S" },
                        { action: "Open Settings", seq: "Ctrl+," }
                    ]
                    delegate: RowLayout {
                        required property var modelData
                        width: ListView.view.width - 8
                        height: 23

                        Text {
                            Layout.fillWidth: true
                            text: modelData.action
                            font.family: Theme.fontUi
                            font.pixelSize: 11
                            color: theme.textPrimary
                        }
                        Rectangle {
                            height: 18
                            implicitWidth: seqTxt.implicitWidth + 12
                            radius: 3
                            color: theme.bgElevated
                            border.color: theme.borderSubtle
                            border.width: 1
                            Text {
                                id: seqTxt
                                anchors.centerIn: parent
                                text: modelData.seq
                                font.family: Theme.fontMono
                                font.pixelSize: 10
                                color: theme.accent
                            }
                        }
                    }
                }
            }
        }

        // ==================== Section 2: Defaults & Theme ====================
        ColumnLayout {
            visible: dlg.activeSection === "defaults"
            Layout.fillWidth: true
            Layout.fillHeight: true
            Layout.margins: 16
            spacing: 14

            // Theme summary row
            Rectangle {
                Layout.fillWidth: true
                implicitHeight: 54
                radius: Theme.radiusMd
                color: theme.bgSurface
                border.color: theme.borderSubtle
                border.width: 1

                RowLayout {
                    anchors.fill: parent
                    anchors.margins: 12
                    spacing: 10

                    ColumnLayout {
                        Layout.fillWidth: true
                        spacing: 2
                        Text {
                            text: "Active Theme: " + dlg.theme.activeThemeName
                            font.family: Theme.fontUi
                            font.pixelSize: 12
                            font.weight: Font.DemiBold
                            color: theme.textPrimary
                        }
                        Text {
                            text: dlg.theme.themeCount + " installed themes · Open VSX & .vsix compatible"
                            font.family: Theme.fontUi
                            font.pixelSize: 11
                            color: theme.textSecondary
                        }
                    }

                    Button {
                        text: "Open Theme Store..."
                        implicitHeight: 28
                        onClicked: {
                            dlg.close()
                            dlg.openThemeStoreRequested()
                        }
                        background: Rectangle {
                            color: parent.hovered ? theme.bgHover : theme.bgElevated
                            border.color: theme.borderStrong
                            border.width: 1
                            radius: Theme.radiusSm
                        }
                        contentItem: Text {
                            text: parent.text
                            color: theme.textPrimary
                            font.family: Theme.fontUi
                            font.pixelSize: 11
                            leftPadding: 10
                            rightPadding: 10
                            verticalAlignment: Text.AlignVCenter
                        }
                    }
                }
            }

            // Default Disassembly Syntax
            RowLayout {
                Layout.fillWidth: true
                Text {
                    Layout.fillWidth: true
                    text: "Default Disassembly Syntax"
                    font.family: Theme.fontUi
                    font.pixelSize: 12
                    color: theme.textPrimary
                }
                Repeater {
                    model: [
                        { id: "intel", label: "Intel" },
                        { id: "att", label: "AT&T" }
                    ]
                    delegate: Button {
                        required property var modelData
                        text: modelData.label
                        implicitHeight: 26
                        onClicked: dlg.draftSyntax = modelData.id
                        background: Rectangle {
                            color: dlg.draftSyntax === modelData.id ? theme.bgSelection : theme.bgSurface
                            border.color: dlg.draftSyntax === modelData.id ? theme.accent : theme.borderSubtle
                            border.width: 1
                            radius: Theme.radiusSm
                        }
                        contentItem: Text {
                            text: parent.text
                            color: dlg.draftSyntax === modelData.id ? theme.textPrimary : theme.textSecondary
                            font.family: Theme.fontUi
                            font.pixelSize: 11
                            leftPadding: 12
                            rightPadding: 12
                            verticalAlignment: Text.AlignVCenter
                        }
                    }
                }
            }

            // Default IR Tier
            RowLayout {
                Layout.fillWidth: true
                Text {
                    Layout.fillWidth: true
                    text: "Default IR Inspector Tier"
                    font.family: Theme.fontUi
                    font.pixelSize: 12
                    color: theme.textPrimary
                }
                Repeater {
                    model: [
                        { id: "mir", label: "MIR (Optimized SSA)" },
                        { id: "lir", label: "LIR (Raw Lifted)" }
                    ]
                    delegate: Button {
                        required property var modelData
                        text: modelData.label
                        implicitHeight: 26
                        onClicked: dlg.draftIrTier = modelData.id
                        background: Rectangle {
                            color: dlg.draftIrTier === modelData.id ? theme.bgSelection : theme.bgSurface
                            border.color: dlg.draftIrTier === modelData.id ? theme.accent : theme.borderSubtle
                            border.width: 1
                            radius: Theme.radiusSm
                        }
                        contentItem: Text {
                            text: parent.text
                            color: dlg.draftIrTier === modelData.id ? theme.textPrimary : theme.textSecondary
                            font.family: Theme.fontUi
                            font.pixelSize: 11
                            leftPadding: 12
                            rightPadding: 12
                            verticalAlignment: Text.AlignVCenter
                        }
                    }
                }
            }

            // Default String Scan Minimum Length
            RowLayout {
                Layout.fillWidth: true
                Text {
                    Layout.fillWidth: true
                    text: "Default String Scan Minimum Length"
                    font.family: Theme.fontUi
                    font.pixelSize: 12
                    color: theme.textPrimary
                }
                Repeater {
                    model: [4, 6, 8]
                    delegate: Button {
                        required property int modelData
                        text: modelData + " chars"
                        implicitHeight: 26
                        onClicked: dlg.draftMinLen = modelData
                        background: Rectangle {
                            color: dlg.draftMinLen === modelData ? theme.bgSelection : theme.bgSurface
                            border.color: dlg.draftMinLen === modelData ? theme.accent : theme.borderSubtle
                            border.width: 1
                            radius: Theme.radiusSm
                        }
                        contentItem: Text {
                            text: parent.text
                            color: dlg.draftMinLen === modelData ? theme.textPrimary : theme.textSecondary
                            font.family: Theme.fontMono
                            font.pixelSize: 11
                            leftPadding: 10
                            rightPadding: 10
                            verticalAlignment: Text.AlignVCenter
                        }
                    }
                }
            }

            // Monospace Font Picker (all installed system monospace fonts)
            Rectangle {
                Layout.fillWidth: true
                Layout.fillHeight: true
                radius: Theme.radiusMd
                color: theme.bgSurface
                border.color: theme.borderSubtle
                border.width: 1

                ColumnLayout {
                    anchors.fill: parent
                    anchors.margins: 10
                    spacing: 8

                    RowLayout {
                        Layout.fillWidth: true
                        spacing: 8

                        Text {
                            text: "Monospace Code Font (" + dlg.installedMonoFonts.length + " installed)"
                            font.family: Theme.fontUi
                            font.pixelSize: 12
                            font.weight: Font.DemiBold
                            color: theme.textPrimary
                        }

                        Item { Layout.fillWidth: true }

                        Text {
                            text: dlg.draftMonoFont
                            font.family: dlg.draftMonoFont
                            font.pixelSize: 11
                            color: theme.accent
                            elide: Text.ElideRight
                        }

                        Button {
                            text: "Reset"
                            implicitHeight: 22
                            onClicked: dlg.draftMonoFont = "JetBrains Mono"
                            background: Rectangle {
                                color: parent.hovered ? theme.bgHover : theme.bgElevated
                                border.color: theme.borderSubtle
                                border.width: 1
                                radius: Theme.radiusSm
                            }
                            contentItem: Text {
                                text: parent.text
                                font.family: Theme.fontUi
                                font.pixelSize: 10
                                color: theme.textSecondary
                                leftPadding: 8
                                rightPadding: 8
                                verticalAlignment: Text.AlignVCenter
                            }
                        }

                        Button {
                            text: "Refresh"
                            implicitHeight: 22
                            onClicked: dlg.refreshMonospaceFonts()
                            background: Rectangle {
                                color: parent.hovered ? theme.bgHover : theme.bgElevated
                                border.color: theme.borderSubtle
                                border.width: 1
                                radius: Theme.radiusSm
                            }
                            contentItem: Text {
                                text: parent.text
                                font.family: Theme.fontUi
                                font.pixelSize: 10
                                color: theme.textSecondary
                                leftPadding: 8
                                rightPadding: 8
                                verticalAlignment: Text.AlignVCenter
                            }
                        }
                    }

                    TextField {
                        Layout.fillWidth: true
                        implicitHeight: 28
                        text: dlg.fontFilter
                        placeholderText: "Filter system monospace fonts..."
                        placeholderTextColor: theme.textMuted
                        color: theme.textPrimary
                        font.family: Theme.fontUi
                        font.pixelSize: 11
                        selectByMouse: true
                        onTextEdited: dlg.fontFilter = text
                        background: Rectangle {
                            color: theme.bgElevated
                            border.color: parent.activeFocus ? theme.accent : theme.borderSubtle
                            border.width: 1
                            radius: Theme.radiusSm
                        }
                    }

                    ListView {
                        id: monoFontList
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        clip: true
                        cacheBuffer: 60
                        boundsBehavior: Flickable.StopAtBounds
                        model: dlg.filteredMonoFonts()
                        ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }

                        delegate: Rectangle {
                            id: fontRow
                            required property string modelData
                            readonly property bool isCurrent: dlg.draftMonoFont === modelData
                            width: monoFontList.width - 8
                            height: 26
                            radius: 3
                            color: fontRow.isCurrent
                                   ? theme.bgSelection
                                   : (fontMa.containsMouse ? theme.bgHover : "transparent")
                            border.color: fontRow.isCurrent ? theme.accent : "transparent"
                            border.width: 1

                            RowLayout {
                                anchors.fill: parent
                                anchors.leftMargin: 8
                                anchors.rightMargin: 8
                                spacing: 8

                                Text {
                                    Layout.fillWidth: true
                                    text: fontRow.modelData
                                    font.family: fontRow.modelData
                                    font.pixelSize: 12
                                    color: fontRow.isCurrent ? theme.textPrimary : theme.textSecondary
                                    elide: Text.ElideRight
                                }

                                Text {
                                    visible: fontRow.isCurrent
                                    text: "Selected"
                                    font.family: Theme.fontUi
                                    font.pixelSize: 10
                                    font.weight: Font.DemiBold
                                    color: theme.accent
                                }
                            }

                            MouseArea {
                                id: fontMa
                                anchors.fill: parent
                                hoverEnabled: true
                                cursorShape: Qt.PointingHandCursor
                                onClicked: dlg.draftMonoFont = fontRow.modelData
                            }
                        }
                    }

                    // Live monospace preview strip
                    Rectangle {
                        Layout.fillWidth: true
                        implicitHeight: 30
                        radius: Theme.radiusSm
                        color: theme.bgCanvas
                        border.color: theme.borderSubtle
                        border.width: 1

                        Text {
                            anchors.verticalCenter: parent.verticalCenter
                            anchors.left: parent.left
                            anchors.right: parent.right
                            anchors.margins: 8
                            text: "0x401000  mov rdi, [rsp+0x18]  ; 0O1lI != === ->"
                            font.family: dlg.draftMonoFont
                            font.pixelSize: 12
                            color: theme.textPrimary
                            elide: Text.ElideRight
                        }
                    }
                }
            }
        }

        // ==================== Section 3: Diagnostics & Privacy ====================
        ColumnLayout {
            visible: dlg.activeSection === "diagnostics"
            Layout.fillWidth: true
            Layout.fillHeight: true
            Layout.margins: 16
            spacing: 12

            Text {
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                text: "Control anonymous confidence-calibration diagnostics at any time. Zero user, machine, OS, hardware, usage-time, IP/location, file-path, symbol-name, or binary-byte data is ever collected."
                font.family: Theme.fontUi
                font.pixelSize: 11
                color: theme.textSecondary
            }

            CheckBox {
                text: "Share anonymous confidence calibration stats (opt-in)"
                checked: dlg.draftDiagOptIn
                onToggled: dlg.draftDiagOptIn = checked
                contentItem: Text {
                    text: parent.text
                    font.family: Theme.fontUi
                    font.pixelSize: 12
                    color: theme.textPrimary
                    leftPadding: parent.indicator.width + 8
                    verticalAlignment: Text.AlignVCenter
                }
            }

            CheckBox {
                text: "Show diagnostics opt-in prompt at startup"
                checked: !dlg.draftDiagSuppressed
                onToggled: dlg.draftDiagSuppressed = !checked
                contentItem: Text {
                    text: parent.text
                    font.family: Theme.fontUi
                    font.pixelSize: 12
                    color: theme.textPrimary
                    leftPadding: parent.indicator.width + 8
                    verticalAlignment: Text.AlignVCenter
                }
            }

            ColumnLayout {
                Layout.fillWidth: true
                spacing: 4

                Text {
                    text: "Collector HTTPS Endpoint (leave empty for default: https://stats.navedkhan.dev/report)"
                    font.family: Theme.fontUi
                    font.pixelSize: 11
                    color: theme.textSecondary
                }

                TextField {
                    Layout.fillWidth: true
                    text: dlg.draftDiagEndpoint
                    placeholderText: "https://stats.navedkhan.dev/report"
                    placeholderTextColor: theme.textMuted
                    color: theme.textPrimary
                    font.family: Theme.fontMono
                    font.pixelSize: 11
                    selectByMouse: true
                    onTextEdited: dlg.draftDiagEndpoint = text
                    background: Rectangle {
                        color: theme.bgSurface
                        border.color: parent.activeFocus ? theme.accent : theme.borderSubtle
                        border.width: 1
                        radius: Theme.radiusSm
                    }
                }

                Text {
                    visible: dlg.controller.settingsError.length > 0
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    text: dlg.controller.settingsError
                    font.family: Theme.fontUi
                    font.pixelSize: 11
                    color: theme.confLow
                }
            }

            Button {
                text: "Preview Exact Diagnostic JSON Payload..."
                implicitHeight: 28
                onClicked: {
                    dlg.close()
                    dlg.openDiagnosticsPreviewRequested()
                }
                background: Rectangle {
                    color: parent.hovered ? theme.bgHover : theme.bgSurface
                    border.color: theme.borderStrong
                    border.width: 1
                    radius: Theme.radiusSm
                }
                contentItem: Text {
                    text: parent.text
                    color: theme.accent
                    font.family: Theme.fontUi
                    font.pixelSize: 11
                    leftPadding: 10
                    rightPadding: 10
                    verticalAlignment: Text.AlignVCenter
                }
            }

            Item { Layout.fillHeight: true }
        }

        // Footer Actions
        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: 46
            color: theme.bgSurface

            Rectangle {
                anchors.top: parent.top
                anchors.left: parent.left
                anchors.right: parent.right
                height: 1
                color: theme.borderSubtle
            }

            RowLayout {
                anchors.fill: parent
                anchors.leftMargin: 16
                anchors.rightMargin: 16
                spacing: 8

                Text {
                    text: "Saved to ~/.config/fulgurite/gui.json"
                    font.family: Theme.fontMono
                    font.pixelSize: 10
                    color: theme.textMuted
                }

                Item { Layout.fillWidth: true }

                Button {
                    text: "Close"
                    implicitHeight: 28
                    onClicked: dlg.close()
                    background: Rectangle {
                        color: parent.hovered ? theme.bgHover : "transparent"
                        border.color: theme.borderSubtle
                        border.width: 1
                        radius: Theme.radiusSm
                    }
                    contentItem: Text {
                        text: parent.text
                        color: theme.textSecondary
                        font.family: Theme.fontUi
                        font.pixelSize: 11
                        leftPadding: 12
                        rightPadding: 12
                        verticalAlignment: Text.AlignVCenter
                    }
                }

                Button {
                    text: "Save Settings"
                    implicitHeight: 28
                    onClicked: {
                        if (dlg.controller.applySettings(
                            dlg.draftSyntax,
                            dlg.draftIrTier,
                            dlg.draftMinLen,
                            dlg.draftDiagOptIn,
                            dlg.draftDiagSuppressed,
                            dlg.draftDiagEndpoint
                        )) {
                            dlg.controller.setMonoFont(dlg.draftMonoFont)
                            dlg.close()
                        }
                    }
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
                        leftPadding: 14
                        rightPadding: 14
                        verticalAlignment: Text.AlignVCenter
                    }
                }
            }
        }
    }
}
