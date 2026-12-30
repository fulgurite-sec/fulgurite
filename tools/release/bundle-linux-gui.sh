#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
# SPDX-License-Identifier: Apache-2.0

# Bundles the Qt 6 QML modules, platform plugins, transitive Qt/ICU shared
# libraries, icon, and desktop entry needed by `fulgurite` into a self-contained
# portable Linux directory using `$ORIGIN` RUNPATHs and a local `qt.conf`
# (without bundling glibc, libstdc++, libGL, or libEGL).
#
# Usage: bash tools/release/bundle-linux-gui.sh <qt_root_dir> <dist_dir>

set -euo pipefail

if [ "$#" -ne 2 ]; then
    echo "usage: $0 <qt_root_dir> <dist_dir>" >&2
    exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
QT_ROOT="$(cd "$1" && pwd)"
DIST="$(cd "$2" && pwd)"

if [ ! -x "$DIST/fulgurite" ]; then
    echo "expected executable at $DIST/fulgurite" >&2
    exit 1
fi

mkdir -p "$DIST/lib" "$DIST/plugins" "$DIST/qml"

# Copy the official Fulgurite app icon and a ready-to-install .desktop entry.
if [ -f "$REPO_ROOT/docs/assets/logo-512.png" ]; then
    cp "$REPO_ROOT/docs/assets/logo-512.png" "$DIST/fulgurite.png"
    mkdir -p "$DIST/share/icons/hicolor/512x512/apps"
    cp "$REPO_ROOT/docs/assets/logo-512.png" "$DIST/share/icons/hicolor/512x512/apps/fulgurite.png"
fi

cat > "$DIST/fulgurite.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=Fulgurite
Comment=Evidence-backed reverse-engineering workbench
Exec=fulgurite %f
Icon=fulgurite
Terminal=false
Categories=Development;Security;
StartupWMClass=fulgurite
EOF

# Copy the QML module trees used by gui/qml/*.qml.
for mod in QtCore QtQml QtQuick; do
    if [ -d "$QT_ROOT/qml/$mod" ]; then
        cp -a "$QT_ROOT/qml/$mod" "$DIST/qml/"
    else
        echo "missing required Qt QML module: $QT_ROOT/qml/$mod" >&2
        exit 1
    fi
done

# Copy platform, Wayland, XCB, theme, image, and TLS plugins when present.
for pdir in \
    platforms \
    xcbglintegrations \
    wayland-decoration-client \
    wayland-graphics-integration-client \
    wayland-shell-integration \
    platformthemes \
    platforminputcontexts \
    imageformats \
    iconengines \
    tls
do
    if [ -d "$QT_ROOT/plugins/$pdir" ]; then
        cp -a "$QT_ROOT/plugins/$pdir" "$DIST/plugins/"
    fi
done

# Resolve transitive DT_NEEDED dependencies that live inside $QT_ROOT/lib and
# patch every binary and plugin with relative $ORIGIN RUNPATHs.
python3 - "$QT_ROOT" "$DIST" <<'PY'
import collections
import os
import re
import shutil
import subprocess
import sys

qt_root = os.path.abspath(sys.argv[1])
qt_lib = os.path.join(qt_root, "lib")
dist = os.path.abspath(sys.argv[2])
dist_lib = os.path.join(dist, "lib")

needed_re = re.compile(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]")


def dt_needed(elf_path: str) -> list[str]:
    out = subprocess.check_output(
        ["readelf", "-d", elf_path], text=True, stderr=subprocess.DEVNULL
    )
    return needed_re.findall(out)


def set_rpath(elf_path: str, rpath: str) -> None:
    subprocess.check_call(["patchelf", "--set-rpath", rpath, elf_path])


queue: collections.deque[str] = collections.deque()
seen_elfs: set[str] = set()
copied_libs: set[str] = set()

queue.append(os.path.join(dist, "fulgurite"))
for sub in ("plugins", "qml"):
    base = os.path.join(dist, sub)
    for root, _, files in os.walk(base):
        for fname in files:
            if ".so" in fname:
                path = os.path.join(root, fname)
                if not os.path.islink(path):
                    queue.append(path)

while queue:
    elf = queue.popleft()
    if elf in seen_elfs:
        continue
    seen_elfs.add(elf)
    for soname in dt_needed(elf):
        if soname in copied_libs:
            continue
        candidate = os.path.join(qt_lib, soname)
        if os.path.exists(candidate):
            dst = os.path.join(dist_lib, soname)
            shutil.copy2(os.path.realpath(candidate), dst)
            os.chmod(dst, 0o755)
            copied_libs.add(soname)
            queue.append(dst)

# Patch RUNPATHs so everything resolves from $DIST/lib without LD_LIBRARY_PATH.
set_rpath(os.path.join(dist, "fulgurite"), "$ORIGIN/lib")
for soname in sorted(copied_libs):
    set_rpath(os.path.join(dist_lib, soname), "$ORIGIN")

for sub in ("plugins", "qml"):
    base = os.path.join(dist, sub)
    for root, _, files in os.walk(base):
        rel = os.path.relpath(dist_lib, root)
        rpath = "$ORIGIN" if rel == "." else f"$ORIGIN/{rel}"
        for fname in files:
            if ".so" in fname:
                path = os.path.join(root, fname)
                if not os.path.islink(path):
                    set_rpath(path, rpath)

print(f"Bundled {len(copied_libs)} Qt/ICU shared libraries into {dist_lib}")
PY

cat > "$DIST/qt.conf" <<'EOF'
[Paths]
Prefix = .
Libraries = lib
Plugins = plugins
QmlImports = qml
Qml2Imports = qml
EOF

# Confirm fulgurite no longer references $QT_ROOT anywhere.
ldd_out="$(env -i PATH=/usr/bin:/bin ldd "$DIST/fulgurite")"
echo "$ldd_out"
if grep -qF "$QT_ROOT" <<< "$ldd_out"; then
    echo "error: fulgurite still links against $QT_ROOT" >&2
    exit 1
fi
if grep -q "not found" <<< "$ldd_out"; then
    echo "error: fulgurite has unresolved shared libraries" >&2
    exit 1
fi
