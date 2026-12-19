#!/usr/bin/env bash
set -euo pipefail

# Compila e instala o Orion Service Dashboard v2.0 (Qt 6 C++ nativo stripped)
# + helper root /usr/libexec/orion-service-ctl + Polkit + atalho no Menu Plasma 6

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PATH="/opt/qt6/bin:/opt/kf6/bin:/usr/bin:/usr/sbin:/bin:/sbin:${PATH}"
export PKG_CONFIG_PATH="/opt/qt6/lib/pkgconfig:/usr/lib/pkgconfig:${PKG_CONFIG_PATH:-}"
export LD_LIBRARY_PATH="/opt/qt6/lib:${LD_LIBRARY_PATH:-}"

if [ "$(id -u)" -ne 0 ]; then
    echo "ERRO: execute com sudo: sudo $0" >&2
    exit 1
fi

TMP_BUILD="$(mktemp -d /tmp/orion-dash-build.XXXXXX)"
trap 'rm -rf "$TMP_BUILD"' EXIT

echo "==> 1. Compilando orion-dash (Qt 6 C++ nativo stripped)..."
QT_CFLAGS="$(pkg-config --cflags Qt6Widgets)"
QT_LIBS="$(pkg-config --libs Qt6Widgets)"
# shellcheck disable=SC2086
g++ -O2 -s -std=c++17 -fPIC \
    "${SCRIPT_DIR}/orion_dash.cpp" \
    -o "${TMP_BUILD}/orion-dash" \
    $QT_CFLAGS $QT_LIBS -Wl,-rpath,/opt/qt6/lib

if command -v objcopy >/dev/null 2>&1; then
    WM_FILE="${TMP_BUILD}/wm.txt"
    printf 'ORION-OS-AUTHENTIC-BUILD | Orion OS 2.0.1 (Mintaka) KDE Plasma 6 | Built from scratch (LFS r13.1-42 / BLFS r13.1-721) | https://www.quarkapps.com.br/\n' > "$WM_FILE"
    objcopy --add-section ".note.orion=${WM_FILE}" \
            --set-section-flags .note.orion=noload,readonly \
            "${TMP_BUILD}/orion-dash"
fi

echo "==> 2. Instalando binario, helper, Polkit e atalho..."
install -Dm755 "${TMP_BUILD}/orion-dash" /usr/bin/orion-dash
mkdir -p /usr/local/bin
ln -sfn /usr/bin/orion-dash /usr/local/bin/orion-dash

install -Dm755 "${SCRIPT_DIR}/orion-service-ctl" /usr/libexec/orion-service-ctl
install -Dm644 "${SCRIPT_DIR}/br.com.quarkapps.orion-dash.policy" \
    /usr/share/polkit-1/actions/br.com.quarkapps.orion-dash.policy
install -Dm644 "${SCRIPT_DIR}/orion-dash.desktop" \
    /usr/share/applications/orion-dash.desktop

command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database /usr/share/applications 2>/dev/null || true

echo "==> Verificacao:"
QT_QPA_PLATFORM=offscreen /usr/bin/orion-dash --version
ls -lh /usr/bin/orion-dash /usr/libexec/orion-service-ctl \
    /usr/share/polkit-1/actions/br.com.quarkapps.orion-dash.policy \
    /usr/share/applications/orion-dash.desktop
