#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
# SPDX-License-Identifier: Apache-2.0

# Packages a self-contained Linux `fulgurite` bundle directory (produced by
# `tools/release/bundle-linux-gui.sh`) into both:
#   - a Debian/Ubuntu `.deb` package (`dpkg-deb`)
#   - a Fedora/RHEL/openSUSE `dnf` `.rpm` package (`rpmbuild`)
#
# Both packages install the self-contained Qt 6 runtime under `/opt/fulgurite`,
# expose `/usr/bin/fulgurite` as a symlink, and install the desktop entry and
# 512x512 app icon under `/usr/share/{applications,icons/hicolor}`.
#
# Usage:
#   bash tools/release/package-linux-gui.sh <bundle_dir> <version> <target> <out_dir>

set -euo pipefail

if [ "$#" -ne 4 ]; then
    echo "usage: $0 <bundle_dir> <version> <target> <out_dir>" >&2
    exit 2
fi

BUNDLE_DIR="$(cd "$1" && pwd)"
VERSION="$2"
TARGET="$3"
mkdir -p "$4"
OUT_DIR="$(cd "$4" && pwd)"

if [ ! -x "$BUNDLE_DIR/fulgurite" ]; then
    echo "expected executable at $BUNDLE_DIR/fulgurite" >&2
    exit 1
fi

case "$TARGET" in
    x86_64-unknown-linux-gnu)
        DEB_ARCH="amd64"
        RPM_ARCH="x86_64"
        ;;
    aarch64-unknown-linux-gnu)
        DEB_ARCH="arm64"
        RPM_ARCH="aarch64"
        ;;
    *)
        echo "unsupported Linux target for .deb/.rpm packaging: $TARGET" >&2
        exit 1
        ;;
esac

# Normalize semver prerelease tags for Debian (`~`) and RPM (`Release`).
DEB_VER="${VERSION//-/\~}"
if [[ "$VERSION" == *-* ]]; then
    RPM_VER="${VERSION%%-*}"
    RPM_REL="0.${VERSION#*-}"
    RPM_REL="${RPM_REL//-/.}"
else
    RPM_VER="$VERSION"
    RPM_REL="1"
fi

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

# Stage the shared FHS payload tree once.
STAGE="$WORK_DIR/stage"
mkdir -p \
    "$STAGE/opt/fulgurite" \
    "$STAGE/usr/bin" \
    "$STAGE/usr/share/applications" \
    "$STAGE/usr/share/icons/hicolor/512x512/apps" \
    "$STAGE/usr/share/doc/fulgurite"

for item in fulgurite lib plugins qml qt.conf fulgurite.png LICENSE NOTICE README.md; do
    if [ -e "$BUNDLE_DIR/$item" ]; then
        cp -a "$BUNDLE_DIR/$item" "$STAGE/opt/fulgurite/"
    fi
done

ln -s /opt/fulgurite/fulgurite "$STAGE/usr/bin/fulgurite"

if [ -f "$BUNDLE_DIR/share/icons/hicolor/512x512/apps/fulgurite.png" ]; then
    install -m 0644 \
        "$BUNDLE_DIR/share/icons/hicolor/512x512/apps/fulgurite.png" \
        "$STAGE/usr/share/icons/hicolor/512x512/apps/fulgurite.png"
elif [ -f "$BUNDLE_DIR/fulgurite.png" ]; then
    install -m 0644 \
        "$BUNDLE_DIR/fulgurite.png" \
        "$STAGE/usr/share/icons/hicolor/512x512/apps/fulgurite.png"
fi

cat > "$STAGE/usr/share/applications/fulgurite.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=Fulgurite
Comment=Evidence-backed reverse-engineering workbench
Exec=/usr/bin/fulgurite %f
Icon=fulgurite
Terminal=false
Categories=Development;Security;
StartupWMClass=fulgurite
EOF
chmod 0644 "$STAGE/usr/share/applications/fulgurite.desktop"

for doc in LICENSE NOTICE README.md; do
    if [ -f "$BUNDLE_DIR/$doc" ]; then
        install -m 0644 "$BUNDLE_DIR/$doc" "$STAGE/usr/share/doc/fulgurite/$doc"
    fi
done

# ---------------------------------------------------------------------------
# 1. Build Debian / Ubuntu package (.deb)
# ---------------------------------------------------------------------------
DEB_ROOT="$WORK_DIR/deb"
mkdir -p "$DEB_ROOT/DEBIAN"
cp -a "$STAGE/." "$DEB_ROOT/"

INSTALLED_KB="$(du -sk "$STAGE" | awk '{print $1}')"

cat > "$DEB_ROOT/DEBIAN/control" <<EOF
Package: fulgurite
Version: $DEB_VER
Section: devel
Priority: optional
Architecture: $DEB_ARCH
Installed-Size: $INSTALLED_KB
Maintainer: MD Naved Raja Khan <noreply@navedkhan.dev>
Homepage: https://github.com/fulgurite-sec/fulgurite
Depends: libc6, libstdc++6, libgl1 | libgl1-mesa-glx, libegl1, libxkbcommon0, libfontconfig1, libdbus-1-3, libxcb-cursor0, libssl3t64 | libssl3
Description: Evidence-backed reverse-engineering workbench
 Fulgurite is a native Rust and QML disassembler and analysis workbench
 that attaches calibrated confidence and evidence to every claim it makes,
 explains its reasoning, and lets analysts reject inferences stickily.
EOF

cat > "$DEB_ROOT/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi
EOF
chmod 0755 "$DEB_ROOT/DEBIAN/postinst"

cat > "$DEB_ROOT/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi
EOF
chmod 0755 "$DEB_ROOT/DEBIAN/postrm"

OUT_DEB="$OUT_DIR/fulgurite_${DEB_VER}_${DEB_ARCH}.deb"
dpkg-deb --root-owner-group --build "$DEB_ROOT" "$OUT_DEB"
echo "Built Debian package: $OUT_DEB"

# ---------------------------------------------------------------------------
# 2. Build Fedora / RHEL / openSUSE dnf package (.rpm)
# ---------------------------------------------------------------------------
RPM_TOP="$WORK_DIR/rpmbuild"
mkdir -p "$RPM_TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}

RPM_SPEC="$RPM_TOP/SPECS/fulgurite.spec"
cat > "$RPM_SPEC" <<EOF
%define debug_package %{nil}
%define _build_id_links none
%define __os_install_post %{nil}

Name:           fulgurite
Version:        $RPM_VER
Release:        $RPM_REL
Summary:        Evidence-backed reverse-engineering workbench
License:        Apache-2.0
URL:            https://github.com/fulgurite-sec/fulgurite
AutoReqProv:    no
Requires:       libGL.so.1()(64bit)
Requires:       libEGL.so.1()(64bit)
Requires:       libxkbcommon.so.0()(64bit)
Requires:       libfontconfig.so.1()(64bit)
Requires:       libdbus-1.so.3()(64bit)
Requires:       libxcb-cursor.so.0()(64bit)
Requires:       libssl.so.3()(64bit)
Requires:       libstdc++.so.6()(64bit)

%description
Fulgurite is a native Rust and QML disassembler and analysis workbench
that attaches calibrated confidence and evidence to every claim it makes,
explains its reasoning, and lets analysts reject inferences stickily.

%install
rm -rf %{buildroot}
mkdir -p %{buildroot}
cp -a "$STAGE/." %{buildroot}/
mkdir -p %{buildroot}/usr/share/licenses/fulgurite
if [ -f %{buildroot}/usr/share/doc/fulgurite/LICENSE ]; then
    mv %{buildroot}/usr/share/doc/fulgurite/LICENSE %{buildroot}/usr/share/licenses/fulgurite/LICENSE
fi
if [ -f %{buildroot}/usr/share/doc/fulgurite/NOTICE ]; then
    mv %{buildroot}/usr/share/doc/fulgurite/NOTICE %{buildroot}/usr/share/licenses/fulgurite/NOTICE
fi

%post
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications || :
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || :
fi

%postun
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications || :
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || :
fi

%files
%defattr(-,root,root,-)
/opt/fulgurite
/usr/bin/fulgurite
/usr/share/applications/fulgurite.desktop
/usr/share/icons/hicolor/512x512/apps/fulgurite.png
/usr/share/licenses/fulgurite
/usr/share/doc/fulgurite
EOF

rpmbuild -bb --target "$RPM_ARCH" --define "_topdir $RPM_TOP" "$RPM_SPEC"
BUILT_RPM="$(find "$RPM_TOP/RPMS" -name '*.rpm' -type f | head -n 1)"
if [ -z "$BUILT_RPM" ] || [ ! -f "$BUILT_RPM" ]; then
    echo "rpmbuild did not produce an .rpm file" >&2
    exit 1
fi
OUT_RPM="$OUT_DIR/fulgurite-${RPM_VER}-${RPM_REL}.${RPM_ARCH}.rpm"
cp "$BUILT_RPM" "$OUT_RPM"
echo "Built RPM package: $OUT_RPM"
