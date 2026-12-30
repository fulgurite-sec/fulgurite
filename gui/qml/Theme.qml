// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

pragma Singleton
import QtQuick

QtObject {
    readonly property string fontUi: "Inter"
    readonly property string fontMono: "JetBrains Mono"

    readonly property int fontSizeXs: 10
    readonly property int fontSizeSm: 11
    readonly property int fontSizeMd: 12
    readonly property int fontSizeCode: 12
    readonly property int fontSizeLg: 14

    readonly property int radiusSm: 4
    readonly property int radiusMd: 6
    readonly property int radiusLg: 8

    readonly property int topBarHeight: 40
    readonly property int statusBarHeight: 26
    readonly property int paneHeaderHeight: 32
    readonly property int codeRowHeight: 22
    readonly property int funcRowHeight: 44
}
