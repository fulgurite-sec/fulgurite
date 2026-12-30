// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import com.fulgurite.gui

Rectangle {
    id: view
    required property ThemeBridge theme
    required property AppController controller
    required property MitigationListModel mitigationModel
    required property RegionListModel regionModel
    required property HeaderFieldListModel headerFieldModel
    required property AnomalyListModel anomalyModel
    required property SymbolsListModel symbolsModel
    required property StringsListModel stringsModel

    property string subTab: "summary"
    property bool shaCopied: false

    signal jumpToVa(string vaHex)
    signal jumpToHexOffset(string offQuery)
    signal jumpToStringHex(string vaHex, string offQuery)

    color: theme.bgCanvas

    function tierColor(tier) {
        if (tier === "good") return theme.confCertain
        if (tier === "warn") return theme.confMedium
        if (tier === "bad") return theme.confLow
        if (tier === "info") return theme.accent
        return theme.textMuted
    }

    // Hidden TextEdit used strictly to copy SHA-256 to system clipboard cleanly
    TextEdit {
        id: clipHelper
        visible: false
    }

    Timer {
        id: copyResetTimer
        interval: 1400
        repeat: false
        onTriggered: view.shaCopied = false
    }

    ColumnLayout {
        anchors.fill: parent
        spacing: 0

        // Overview Sub-Tab Bar
        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: 36
            color: theme.bgElevated

            RowLayout {
                anchors.fill: parent
                anchors.leftMargin: 12
                anchors.rightMargin: 12
                spacing: 6

                Repeater {
                    model: [
                        { id: "summary", label: "Summary & Checksec" },
                        { id: "regions", label: "Segments & Headers" },
                        { id: "symbols", label: "Symbols (" + view.symbolsModel.totalCount + ")" },
                        { id: "strings", label: "Strings (" + view.stringsModel.totalCount + ")" }
                    ]
                    delegate: Rectangle {
                        required property var modelData
                        height: 24
                        implicitWidth: stLbl.implicitWidth + 16
                        radius: Theme.radiusSm
                        color: view.subTab === modelData.id
                               ? theme.bgSelection
                               : (stMa.containsMouse ? theme.bgHover : "transparent")
                        border.color: view.subTab === modelData.id ? theme.accent : "transparent"
                        border.width: 1

                        Text {
                            id: stLbl
                            anchors.centerIn: parent
                            text: modelData.label
                            font.family: Theme.fontUi
                            font.pixelSize: 11
                            font.weight: view.subTab === modelData.id ? Font.DemiBold : Font.Normal
                            color: view.subTab === modelData.id ? theme.textPrimary : theme.textSecondary
                        }

                        MouseArea {
                            id: stMa
                            anchors.fill: parent
                            hoverEnabled: true
                            cursorShape: Qt.PointingHandCursor
                            onClicked: view.subTab = modelData.id
                        }
                    }
                }

                Item { Layout.fillWidth: true }

                Rectangle {
                    visible: view.controller.ovRwxCount > 0
                    height: 20
                    implicitWidth: rwxWarnTxt.implicitWidth + 12
                    radius: 3
                    color: theme.bgSurface
                    border.color: theme.confLow
                    border.width: 1
                    Text {
                        id: rwxWarnTxt
                        anchors.centerIn: parent
                        text: view.controller.ovRwxCount + " RWX"
                        font.family: Theme.fontMono
                        font.pixelSize: 10
                        font.weight: Font.Bold
                        color: theme.confLow
                    }
                }

                Rectangle {
                    visible: view.controller.ovAnomalyCount > 0
                    height: 20
                    implicitWidth: anomWarnTxt.implicitWidth + 12
                    radius: 3
                    color: theme.bgSurface
                    border.color: theme.confMedium
                    border.width: 1
                    Text {
                        id: anomWarnTxt
                        anchors.centerIn: parent
                        text: view.controller.ovAnomalyCount + " ANOMALIES"
                        font.family: Theme.fontMono
                        font.pixelSize: 10
                        font.weight: Font.Bold
                        color: theme.confMedium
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

        // ==================== Sub-tab 1: Summary & Checksec ====================
        ScrollView {
            visible: view.subTab === "summary"
            Layout.fillWidth: true
            Layout.fillHeight: true
            clip: true
            contentWidth: availableWidth

            ColumnLayout {
                width: parent.width
                spacing: 14

                Item { Layout.preferredHeight: 2 }

                // Binary Identity Card
                Rectangle {
                    Layout.fillWidth: true
                    Layout.leftMargin: 16
                    Layout.rightMargin: 16
                    implicitHeight: identCol.implicitHeight + 24
                    radius: Theme.radiusMd
                    color: theme.bgSurface
                    border.color: theme.borderSubtle
                    border.width: 1

                    ColumnLayout {
                        id: identCol
                        anchors.fill: parent
                        anchors.margins: 12
                        spacing: 10

                        RowLayout {
                            Layout.fillWidth: true
                            spacing: 8

                            Text {
                                text: view.controller.binaryName
                                font.family: Theme.fontMono
                                font.pixelSize: 15
                                font.weight: Font.DemiBold
                                color: theme.textPrimary
                            }

                            Rectangle {
                                height: 20
                                implicitWidth: fmtLbl.implicitWidth + 12
                                radius: 3
                                color: theme.bgElevated
                                border.color: theme.accent
                                border.width: 1
                                Text {
                                    id: fmtLbl
                                    anchors.centerIn: parent
                                    text: view.controller.ovFormat + " · " + view.controller.ovArch
                                    font.family: Theme.fontMono
                                    font.pixelSize: 10
                                    font.weight: Font.DemiBold
                                    color: theme.accent
                                }
                            }

                            Rectangle {
                                height: 20
                                implicitWidth: stripLbl.implicitWidth + 12
                                radius: 3
                                color: theme.bgElevated
                                border.color: view.controller.ovStripped ? theme.confMedium : theme.confCertain
                                border.width: 1
                                Text {
                                    id: stripLbl
                                    anchors.centerIn: parent
                                    text: view.controller.ovStripped ? "STRIPPED" : "SYMBOLS PRESENT"
                                    font.family: Theme.fontMono
                                    font.pixelSize: 10
                                    font.weight: Font.DemiBold
                                    color: view.controller.ovStripped ? theme.confMedium : theme.confCertain
                                }
                            }

                            Item { Layout.fillWidth: true }

                            Button {
                                visible: view.controller.ovEntryHex.length > 0
                                text: "Entry " + view.controller.ovEntryHex + " ->"
                                implicitHeight: 24
                                onClicked: view.jumpToVa(view.controller.ovEntryHex)
                                background: Rectangle {
                                    color: parent.hovered ? theme.bgHover : theme.bgElevated
                                    border.color: theme.accent
                                    border.width: 1
                                    radius: Theme.radiusSm
                                }
                                contentItem: Text {
                                    text: parent.text
                                    color: theme.accent
                                    font.family: Theme.fontMono
                                    font.pixelSize: 11
                                    font.weight: Font.DemiBold
                                    leftPadding: 8
                                    rightPadding: 8
                                    verticalAlignment: Text.AlignVCenter
                                }
                            }
                        }

                        // Key-value metadata grid
                        GridLayout {
                            Layout.fillWidth: true
                            columns: 4
                            columnSpacing: 16
                            rowSpacing: 6

                            Text { text: "Kind"; font.family: Theme.fontUi; font.pixelSize: 11; color: theme.textMuted }
                            Text { text: view.controller.ovKind; font.family: Theme.fontMono; font.pixelSize: 11; color: theme.textPrimary }
                            Text { text: "File Size"; font.family: Theme.fontUi; font.pixelSize: 11; color: theme.textMuted }
                            Text { text: view.controller.ovFileSize; font.family: Theme.fontMono; font.pixelSize: 11; color: theme.textPrimary }

                            Text { text: "Functions / Blocks"; font.family: Theme.fontUi; font.pixelSize: 11; color: theme.textMuted }
                            Text {
                                text: view.controller.ovFuncCountText + " functions · " + view.controller.ovBlockCountText + " blocks"
                                font.family: Theme.fontMono
                                font.pixelSize: 11
                                color: theme.textPrimary
                            }
                            Text { text: "Symbols"; font.family: Theme.fontUi; font.pixelSize: 11; color: theme.textMuted }
                            Text {
                                text: view.controller.ovSymbolCount + " total (" + view.controller.ovImportCount + " imports · " + view.controller.ovExportCount + " exports)"
                                font.family: Theme.fontMono
                                font.pixelSize: 11
                                color: theme.textPrimary
                            }
                        }

                        // SHA-256 + Copy
                        RowLayout {
                            Layout.fillWidth: true
                            spacing: 8

                            Text {
                                text: "SHA-256"
                                font.family: Theme.fontUi
                                font.pixelSize: 11
                                color: theme.textMuted
                            }
                            Text {
                                Layout.fillWidth: true
                                text: view.controller.ovSha256
                                font.family: Theme.fontMono
                                font.pixelSize: 11
                                color: theme.textSecondary
                                elide: Text.ElideMiddle
                            }
                            Button {
                                text: view.shaCopied ? "Copied" : "Copy"
                                implicitHeight: 22
                                onClicked: {
                                    clipHelper.text = view.controller.ovSha256
                                    clipHelper.selectAll()
                                    clipHelper.copy()
                                    view.shaCopied = true
                                    copyResetTimer.restart()
                                }
                                background: Rectangle {
                                    color: parent.hovered ? theme.bgHover : theme.bgElevated
                                    border.color: view.shaCopied ? theme.confCertain : theme.borderSubtle
                                    border.width: 1
                                    radius: Theme.radiusSm
                                }
                                contentItem: Text {
                                    text: parent.text
                                    color: view.shaCopied ? theme.confCertain : theme.textSecondary
                                    font.family: Theme.fontUi
                                    font.pixelSize: 10
                                    leftPadding: 8
                                    rightPadding: 8
                                    verticalAlignment: Text.AlignVCenter
                                }
                            }
                        }

                        // Build ID (when present)
                        RowLayout {
                            visible: view.controller.ovBuildId.length > 0
                            Layout.fillWidth: true
                            spacing: 8
                            Text {
                                text: "Build ID"
                                font.family: Theme.fontUi
                                font.pixelSize: 11
                                color: theme.textMuted
                            }
                            Text {
                                Layout.fillWidth: true
                                text: view.controller.ovBuildId
                                font.family: Theme.fontMono
                                font.pixelSize: 11
                                color: theme.textSecondary
                                elide: Text.ElideRight
                            }
                        }

                        // Imported Shared Libraries
                        RowLayout {
                            Layout.fillWidth: true
                            spacing: 8
                            Text {
                                text: "Libraries (" + view.controller.ovLibraryCount + ")"
                                font.family: Theme.fontUi
                                font.pixelSize: 11
                                color: theme.textMuted
                            }
                            Text {
                                Layout.fillWidth: true
                                wrapMode: Text.WordWrap
                                text: view.controller.ovLibraries
                                font.family: Theme.fontMono
                                font.pixelSize: 11
                                color: theme.syntaxSym
                            }
                        }
                    }
                }

                // Exploit Mitigations (Checksec) Section Header
                Text {
                    Layout.leftMargin: 16
                    text: "EXPLOIT MITIGATIONS (CHECKSEC & HEADER EVIDENCE)"
                    font.family: Theme.fontUi
                    font.pixelSize: 11
                    font.weight: Font.DemiBold
                    color: theme.textMuted
                }

                // Mitigations list
                ColumnLayout {
                    Layout.fillWidth: true
                    Layout.leftMargin: 16
                    Layout.rightMargin: 16
                    spacing: 8

                    Repeater {
                        model: view.mitigationModel
                        delegate: Rectangle {
                            id: mitCard
                            required property string name
                            required property string verdictLabel
                            required property string verdictTier
                            required property string summary
                            required property string whyItMatters
                            required property string evidenceText
                            required property string spanQuery
                            required property string spanLabel

                            Layout.fillWidth: true
                            implicitHeight: mitCol.implicitHeight + 18
                            radius: Theme.radiusMd
                            color: theme.bgSurface
                            border.color: theme.borderSubtle
                            border.width: 1

                            ColumnLayout {
                                id: mitCol
                                anchors.fill: parent
                                anchors.margins: 10
                                spacing: 5

                                RowLayout {
                                    Layout.fillWidth: true
                                    spacing: 8

                                    Text {
                                        text: mitCard.name
                                        font.family: Theme.fontMono
                                        font.pixelSize: 12
                                        font.weight: Font.Bold
                                        color: theme.textPrimary
                                    }

                                    Rectangle {
                                        height: 18
                                        implicitWidth: vLbl.implicitWidth + 10
                                        radius: 3
                                        color: theme.bgElevated
                                        border.color: view.tierColor(mitCard.verdictTier)
                                        border.width: 1
                                        Text {
                                            id: vLbl
                                            anchors.centerIn: parent
                                            text: mitCard.verdictLabel
                                            font.family: Theme.fontMono
                                            font.pixelSize: 9
                                            font.weight: Font.Bold
                                            color: view.tierColor(mitCard.verdictTier)
                                        }
                                    }

                                    Text {
                                        Layout.fillWidth: true
                                        text: mitCard.summary
                                        font.family: Theme.fontUi
                                        font.pixelSize: 11
                                        color: theme.textPrimary
                                        elide: Text.ElideRight
                                    }

                                    Button {
                                        visible: mitCard.spanQuery.length > 0
                                        text: "Inspect " + mitCard.spanLabel
                                        implicitHeight: 22
                                        onClicked: view.jumpToHexOffset(mitCard.spanQuery)
                                        background: Rectangle {
                                            color: parent.hovered ? theme.bgHover : theme.bgElevated
                                            border.color: theme.borderStrong
                                            border.width: 1
                                            radius: Theme.radiusSm
                                        }
                                        contentItem: Text {
                                            text: parent.text
                                            color: theme.accent
                                            font.family: Theme.fontMono
                                            font.pixelSize: 10
                                            leftPadding: 7
                                            rightPadding: 7
                                            verticalAlignment: Text.AlignVCenter
                                        }
                                    }
                                }

                                Text {
                                    Layout.fillWidth: true
                                    wrapMode: Text.WordWrap
                                    text: mitCard.evidenceText
                                    font.family: Theme.fontMono
                                    font.pixelSize: 10
                                    color: theme.textSecondary
                                }

                                Text {
                                    Layout.fillWidth: true
                                    wrapMode: Text.WordWrap
                                    text: mitCard.whyItMatters
                                    font.family: Theme.fontUi
                                    font.pixelSize: 10
                                    color: theme.textMuted
                                }
                            }
                        }
                    }
                }

                // Loader Anomalies Section
                Text {
                    Layout.leftMargin: 16
                    text: "LOADER ANOMALIES (" + view.anomalyModel.rowTotal + ")"
                    font.family: Theme.fontUi
                    font.pixelSize: 11
                    font.weight: Font.DemiBold
                    color: theme.textMuted
                }

                Rectangle {
                    visible: view.anomalyModel.rowTotal === 0
                    Layout.fillWidth: true
                    Layout.leftMargin: 16
                    Layout.rightMargin: 16
                    implicitHeight: 38
                    radius: Theme.radiusMd
                    color: theme.bgSurface
                    border.color: theme.borderSubtle
                    border.width: 1

                    Text {
                        anchors.verticalCenter: parent.verticalCenter
                        anchors.left: parent.left
                        anchors.leftMargin: 12
                        text: "No malformed or suspicious format anomalies detected."
                        font.family: Theme.fontUi
                        font.pixelSize: 11
                        color: theme.confCertain
                    }
                }

                ColumnLayout {
                    visible: view.anomalyModel.rowTotal > 0
                    Layout.fillWidth: true
                    Layout.leftMargin: 16
                    Layout.rightMargin: 16
                    spacing: 8

                    Repeater {
                        model: view.anomalyModel
                        delegate: Rectangle {
                            id: anCard
                            required property string severityLabel
                            required property string severityTier
                            required property string code
                            required property string message
                            required property string osBehaviour
                            required property string spanLabel
                            required property string spanQuery

                            Layout.fillWidth: true
                            implicitHeight: anCol.implicitHeight + 18
                            radius: Theme.radiusMd
                            color: theme.bgSurface
                            border.color: view.tierColor(anCard.severityTier)
                            border.width: 1

                            ColumnLayout {
                                id: anCol
                                anchors.fill: parent
                                anchors.margins: 10
                                spacing: 4

                                RowLayout {
                                    Layout.fillWidth: true
                                    spacing: 8

                                    Rectangle {
                                        height: 18
                                        implicitWidth: sevLbl.implicitWidth + 10
                                        radius: 3
                                        color: theme.bgElevated
                                        border.color: view.tierColor(anCard.severityTier)
                                        border.width: 1
                                        Text {
                                            id: sevLbl
                                            anchors.centerIn: parent
                                            text: anCard.severityLabel
                                            font.family: Theme.fontMono
                                            font.pixelSize: 9
                                            font.weight: Font.Bold
                                            color: view.tierColor(anCard.severityTier)
                                        }
                                    }

                                    Text {
                                        text: anCard.code
                                        font.family: Theme.fontMono
                                        font.pixelSize: 11
                                        font.weight: Font.DemiBold
                                        color: theme.textPrimary
                                    }

                                    Item { Layout.fillWidth: true }

                                    Button {
                                        visible: anCard.spanQuery.length > 0
                                        text: "Bytes " + anCard.spanLabel
                                        implicitHeight: 22
                                        onClicked: view.jumpToHexOffset(anCard.spanQuery)
                                        background: Rectangle {
                                            color: parent.hovered ? theme.bgHover : theme.bgElevated
                                            border.color: theme.borderStrong
                                            border.width: 1
                                            radius: Theme.radiusSm
                                        }
                                        contentItem: Text {
                                            text: parent.text
                                            color: theme.accent
                                            font.family: Theme.fontMono
                                            font.pixelSize: 10
                                            leftPadding: 7
                                            rightPadding: 7
                                            verticalAlignment: Text.AlignVCenter
                                        }
                                    }
                                }

                                Text {
                                    Layout.fillWidth: true
                                    wrapMode: Text.WordWrap
                                    text: anCard.message
                                    font.family: Theme.fontUi
                                    font.pixelSize: 11
                                    color: theme.textPrimary
                                }

                                Text {
                                    visible: anCard.osBehaviour.length > 0
                                    Layout.fillWidth: true
                                    wrapMode: Text.WordWrap
                                    text: "OS loader behavior: " + anCard.osBehaviour
                                    font.family: Theme.fontUi
                                    font.pixelSize: 10
                                    color: theme.textSecondary
                                }
                            }
                        }
                    }
                }

                Item { Layout.preferredHeight: 16 }
            }
        }

        // ==================== Sub-tab 2: Segments vs Sections & Headers ====================
        SplitView {
            visible: view.subTab === "regions"
            Layout.fillWidth: true
            Layout.fillHeight: true
            orientation: Qt.Vertical

            handle: Rectangle {
                implicitHeight: 1
                color: SplitHandle.hovered ? theme.accent : theme.borderSubtle
            }

            // Top: Loader-Truth Segments vs Advisory Sections
            Rectangle {
                SplitView.fillHeight: true
                SplitView.minimumHeight: 180
                color: theme.bgSurface

                ColumnLayout {
                    anchors.fill: parent
                    spacing: 0

                    Rectangle {
                        Layout.fillWidth: true
                        Layout.preferredHeight: 34
                        color: theme.bgElevated

                        RowLayout {
                            anchors.fill: parent
                            anchors.leftMargin: 10
                            anchors.rightMargin: 10
                            spacing: 6

                            Rectangle {
                                height: 22
                                implicitWidth: regToggleRow.implicitWidth + 4
                                radius: 3
                                color: theme.bgSurface
                                border.color: theme.borderSubtle
                                border.width: 1

                                RowLayout {
                                    id: regToggleRow
                                    anchors.centerIn: parent
                                    spacing: 2

                                    Rectangle {
                                        height: 18
                                        implicitWidth: segBtnTxt.implicitWidth + 12
                                        radius: 2
                                        color: view.regionModel.activeKind === "segments" ? theme.bgSelection : "transparent"
                                        Text {
                                            id: segBtnTxt
                                            anchors.centerIn: parent
                                            text: "Segments · Loader Truth (" + view.regionModel.segmentCount + ")"
                                            font.family: Theme.fontUi
                                            font.pixelSize: 11
                                            font.weight: view.regionModel.activeKind === "segments" ? Font.DemiBold : Font.Normal
                                            color: view.regionModel.activeKind === "segments" ? theme.textPrimary : theme.textSecondary
                                        }
                                        MouseArea {
                                            anchors.fill: parent
                                            cursorShape: Qt.PointingHandCursor
                                            onClicked: view.regionModel.setRegionKind("segments")
                                        }
                                    }

                                    Rectangle {
                                        height: 18
                                        implicitWidth: secBtnTxt.implicitWidth + 12
                                        radius: 2
                                        color: view.regionModel.activeKind === "sections" ? theme.bgSelection : "transparent"
                                        Text {
                                            id: secBtnTxt
                                            anchors.centerIn: parent
                                            text: "Sections · Advisory (" + view.regionModel.sectionCount + ")"
                                            font.family: Theme.fontUi
                                            font.pixelSize: 11
                                            font.weight: view.regionModel.activeKind === "sections" ? Font.DemiBold : Font.Normal
                                            color: view.regionModel.activeKind === "sections" ? theme.textPrimary : theme.textSecondary
                                        }
                                        MouseArea {
                                            anchors.fill: parent
                                            cursorShape: Qt.PointingHandCursor
                                            onClicked: view.regionModel.setRegionKind("sections")
                                        }
                                    }
                                }
                            }

                            Item { Layout.fillWidth: true }

                            Text {
                                text: "Double-click row to jump · Click header span to inspect bytes"
                                font.family: Theme.fontUi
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

                    // Column headers
                    Rectangle {
                        Layout.fillWidth: true
                        Layout.preferredHeight: 22
                        color: theme.bgCanvas

                        RowLayout {
                            anchors.fill: parent
                            anchors.leftMargin: 10
                            anchors.rightMargin: 10
                            spacing: 8
                            Text { Layout.preferredWidth: 130; text: "NAME"; font.family: Theme.fontMono; font.pixelSize: 10; font.weight: Font.DemiBold; color: theme.textMuted }
                            Text { Layout.preferredWidth: 106; text: "VIRTUAL ADDR"; font.family: Theme.fontMono; font.pixelSize: 10; font.weight: Font.DemiBold; color: theme.textMuted }
                            Text { Layout.preferredWidth: 78; text: "MEM SIZE"; font.family: Theme.fontMono; font.pixelSize: 10; font.weight: Font.DemiBold; color: theme.textMuted }
                            Text { Layout.preferredWidth: 92; text: "FILE OFF"; font.family: Theme.fontMono; font.pixelSize: 10; font.weight: Font.DemiBold; color: theme.textMuted }
                            Text { Layout.preferredWidth: 78; text: "FILE SIZE"; font.family: Theme.fontMono; font.pixelSize: 10; font.weight: Font.DemiBold; color: theme.textMuted }
                            Text { Layout.preferredWidth: 66; text: "PERMS"; font.family: Theme.fontMono; font.pixelSize: 10; font.weight: Font.DemiBold; color: theme.textMuted }
                            Text { Layout.fillWidth: true; text: "DEFINED BY (HEADER SPAN)"; font.family: Theme.fontMono; font.pixelSize: 10; font.weight: Font.DemiBold; color: theme.textMuted }
                        }

                        Rectangle {
                            anchors.bottom: parent.bottom
                            anchors.left: parent.left
                            anchors.right: parent.right
                            height: 1
                            color: theme.borderSubtle
                        }
                    }

                    ListView {
                        id: regionList
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        clip: true
                        model: view.regionModel
                        boundsBehavior: Flickable.StopAtBounds
                        ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }

                        delegate: Rectangle {
                            id: rRow
                            required property int index
                            required property string name
                            required property string vaHex
                            required property string memSizeText
                            required property string fileOffsetHex
                            required property string fileOffsetQuery
                            required property string fileSizeText
                            required property string permsText
                            required property bool isRwx
                            required property string definedByLabel
                            required property string definedByQuery

                            width: regionList.width
                            height: 24
                            color: rMa.containsMouse
                                   ? theme.bgHover
                                   : (rRow.isRwx ? Qt.rgba(0.75, 0.18, 0.18, 0.14) : (index % 2 === 1 ? theme.bgCanvas : "transparent"))

                            MouseArea {
                                id: rMa
                                anchors.fill: parent
                                hoverEnabled: true
                                cursorShape: Qt.PointingHandCursor
                                onDoubleClicked: {
                                    if (rRow.vaHex !== "unmapped") {
                                        view.jumpToVa(rRow.vaHex)
                                    } else {
                                        view.jumpToHexOffset(rRow.fileOffsetQuery)
                                    }
                                }
                            }

                            RowLayout {
                                anchors.fill: parent
                                anchors.leftMargin: 10
                                anchors.rightMargin: 10
                                spacing: 8

                                Text { Layout.preferredWidth: 130; text: rRow.name; font.family: Theme.fontMono; font.pixelSize: 11; color: theme.textPrimary; elide: Text.ElideRight }
                                Text { Layout.preferredWidth: 106; text: rRow.vaHex; font.family: Theme.fontMono; font.pixelSize: 11; color: rRow.vaHex === "unmapped" ? theme.textMuted : theme.syntaxAddr }
                                Text { Layout.preferredWidth: 78; text: rRow.memSizeText; font.family: Theme.fontMono; font.pixelSize: 10; color: theme.textSecondary }
                                Text { Layout.preferredWidth: 92; text: rRow.fileOffsetHex; font.family: Theme.fontMono; font.pixelSize: 10; color: theme.textSecondary }
                                Text { Layout.preferredWidth: 78; text: rRow.fileSizeText; font.family: Theme.fontMono; font.pixelSize: 10; color: theme.textSecondary }

                                Item {
                                    Layout.preferredWidth: 66
                                    Layout.fillHeight: true
                                    Rectangle {
                                        anchors.verticalCenter: parent.verticalCenter
                                        height: 17
                                        implicitWidth: pTxt.implicitWidth + 10
                                        radius: 3
                                        color: rRow.isRwx ? theme.confLow : "transparent"
                                        Text {
                                            id: pTxt
                                            anchors.centerIn: parent
                                            text: rRow.permsText
                                            font.family: Theme.fontMono
                                            font.pixelSize: 10
                                            font.weight: rRow.isRwx ? Font.Bold : Font.Normal
                                            color: rRow.isRwx ? theme.accentFg : (rRow.permsText.indexOf("X") >= 0 ? theme.confCertain : theme.textSecondary)
                                        }
                                    }
                                }

                                Text {
                                    Layout.fillWidth: true
                                    text: rRow.definedByLabel
                                    font.family: Theme.fontMono
                                    font.pixelSize: 10
                                    color: theme.accent
                                    MouseArea {
                                        anchors.fill: parent
                                        cursorShape: Qt.PointingHandCursor
                                        onClicked: view.jumpToHexOffset(rRow.definedByQuery)
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Bottom: Format Header Fields
            Rectangle {
                SplitView.preferredHeight: 240
                SplitView.minimumHeight: 130
                color: theme.bgSurface

                ColumnLayout {
                    anchors.fill: parent
                    spacing: 0

                    Rectangle {
                        Layout.fillWidth: true
                        Layout.preferredHeight: 28
                        color: theme.bgElevated
                        RowLayout {
                            anchors.fill: parent
                            anchors.leftMargin: 10
                            anchors.rightMargin: 10
                            Text {
                                text: "FORMAT HEADERS (" + view.headerFieldModel.rowTotal + " fields with byte spans)"
                                font.family: Theme.fontUi
                                font.pixelSize: 11
                                font.weight: Font.DemiBold
                                color: theme.textSecondary
                            }
                            Item { Layout.fillWidth: true }
                        }
                        Rectangle {
                            anchors.bottom: parent.bottom
                            anchors.left: parent.left
                            anchors.right: parent.right
                            height: 1
                            color: theme.borderSubtle
                        }
                    }

                    ListView {
                        id: hdrList
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        clip: true
                        model: view.headerFieldModel
                        boundsBehavior: Flickable.StopAtBounds
                        ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }

                        delegate: Rectangle {
                            id: hRow
                            required property int index
                            required property string group
                            required property string name
                            required property string value
                            required property string spanLabel
                            required property string spanQuery

                            width: hdrList.width
                            height: 24
                            color: hMa.containsMouse
                                   ? theme.bgHover
                                   : (index % 2 === 1 ? theme.bgCanvas : "transparent")

                            MouseArea {
                                id: hMa
                                anchors.fill: parent
                                hoverEnabled: true
                                cursorShape: hRow.spanQuery.length > 0 ? Qt.PointingHandCursor : Qt.ArrowCursor
                                onClicked: {
                                    if (hRow.spanQuery.length > 0) {
                                        view.jumpToHexOffset(hRow.spanQuery)
                                    }
                                }
                            }

                            RowLayout {
                                anchors.fill: parent
                                anchors.leftMargin: 10
                                anchors.rightMargin: 10
                                spacing: 8

                                Text { Layout.preferredWidth: 120; text: hRow.group; font.family: Theme.fontUi; font.pixelSize: 10; color: theme.textMuted }
                                Text { Layout.preferredWidth: 165; text: hRow.name; font.family: Theme.fontMono; font.pixelSize: 11; color: theme.textPrimary }
                                Text { Layout.fillWidth: true; text: hRow.value; font.family: Theme.fontMono; font.pixelSize: 11; color: theme.syntaxImm; elide: Text.ElideRight }
                                Text { Layout.preferredWidth: 125; text: hRow.spanLabel; font.family: Theme.fontMono; font.pixelSize: 10; color: theme.accent; horizontalAlignment: Text.AlignRight }
                            }
                        }
                    }
                }
            }
        }

        // ==================== Sub-tab 3: Symbols ====================
        SymbolsPane {
            visible: view.subTab === "symbols"
            Layout.fillWidth: true
            Layout.fillHeight: true
            theme: view.theme
            model: view.symbolsModel
            onJumpToVa: function(vaHex) { view.jumpToVa(vaHex) }
        }

        // ==================== Sub-tab 4: Strings ====================
        StringsPane {
            visible: view.subTab === "strings"
            Layout.fillWidth: true
            Layout.fillHeight: true
            theme: view.theme
            controller: view.controller
            model: view.stringsModel
            onJumpToString: function(vaHex, offQuery) { view.jumpToStringHex(vaHex, offQuery) }
            onJumpToXref: function(xrefVaHex) { view.jumpToVa(xrefVaHex) }
        }
    }
}
