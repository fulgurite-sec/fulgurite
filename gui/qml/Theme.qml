// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

pragma Singleton
import QtQuick

QtObject {
    readonly property string fontUi: "Inter"
    property string fontMono: "JetBrains Mono"
    property real workbenchZoom: 1.0

    readonly property int fontSizeXs: 10
    readonly property int fontSizeSm: 11
    readonly property int fontSizeMd: 12
    readonly property int fontSizeCode: Math.max(8, Math.round(12 * workbenchZoom))
    readonly property int fontSizeHex: Math.max(8, Math.round(11 * workbenchZoom))
    readonly property int fontSizeLg: 14

    readonly property int radiusSm: 4
    readonly property int radiusMd: 6
    readonly property int radiusLg: 8

    readonly property int topBarHeight: 40
    readonly property int statusBarHeight: 26
    readonly property int paneHeaderHeight: 32
    readonly property int codeRowHeight: Math.max(16, Math.round(22 * workbenchZoom))
    readonly property int hexRowHeight: Math.max(15, Math.round(20 * workbenchZoom))
    readonly property int labelRowHeight: Math.max(20, Math.round(26 * workbenchZoom))
    readonly property int funcRowHeight: 44

    function setWorkbenchZoom(z) {
        workbenchZoom = Math.max(0.70, Math.min(2.20, z))
    }

    function zoomWorkbenchBy(factor) {
        setWorkbenchZoom(workbenchZoom * factor)
    }

    function resetWorkbenchZoom() {
        workbenchZoom = 1.0
    }
}
