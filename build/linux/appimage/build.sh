#!/usr/bin/env bash
# Copyright (c) 2018-Present Lea Anthony
# SPDX-License-Identifier: MIT

# Fail script on any error
set -euxo pipefail

# Define variables
APP_DIR="${APP_NAME}.AppDir"

# Create AppDir structure
mkdir -p "${APP_DIR}/usr/bin"
cp -r "${APP_BINARY}" "${APP_DIR}/usr/bin/"
cp "${ICON_PATH}" "${APP_DIR}/"
cp "${DESKTOP_FILE}" "${APP_DIR}/"

# Bundle the pinned engine binaries and manifest inside the AppImage.
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ENGINE_DIR="${SCRIPT_DIR}/../../../engines/bin/linux-amd64"
ENGINE_MANIFEST="${SCRIPT_DIR}/../../../engines/manifest.json"
if [ ! -d "${ENGINE_DIR}" ] || [ ! -f "${ENGINE_MANIFEST}" ]; then
    echo "Missing bundled engines; run: go run ./scripts/fetch-engines -os linux -arch amd64" >&2
    exit 1
fi
mkdir -p "${APP_DIR}/usr/share/e2ray/engines"
cp -a "${ENGINE_DIR}/." "${APP_DIR}/usr/share/e2ray/engines/"
cp "${ENGINE_MANIFEST}" "${APP_DIR}/usr/share/e2ray/engines/manifest.json"

if [[ $(uname -m) == *x86_64* ]]; then
    # Download linuxdeploy and make it executable
    wget -q -4 -N https://github.com/linuxdeploy/linuxdeploy/releases/download/continuous/linuxdeploy-x86_64.AppImage
    chmod +x linuxdeploy-x86_64.AppImage

    # Run linuxdeploy to bundle the application
    ./linuxdeploy-x86_64.AppImage --appdir "${APP_DIR}" --output appimage
else
    # Download linuxdeploy and make it executable (arm64)
    wget -q -4 -N https://github.com/linuxdeploy/linuxdeploy/releases/download/continuous/linuxdeploy-aarch64.AppImage
    chmod +x linuxdeploy-aarch64.AppImage

    # Run linuxdeploy to bundle the application (arm64)
    ./linuxdeploy-aarch64.AppImage --appdir "${APP_DIR}" --output appimage
fi

# Rename the generated AppImage
mv "${APP_NAME}*.AppImage" "${APP_NAME}.AppImage"

