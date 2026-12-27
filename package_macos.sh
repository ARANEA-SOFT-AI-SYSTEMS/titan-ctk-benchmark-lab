#!/usr/bin/env bash
set -euo pipefail

APP_NAME="TitanCTKLab"
VERSION="1.1.0"
BUNDLE_DIR="dist/${APP_NAME}.app"
DMG_NAME="${APP_NAME}-${VERSION}-macOS.dmg"
DMG_PATH="dist/${DMG_NAME}"
LOGO_SRC="assets/logos/titan_logo.jpeg"
ICONSET_DIR="/tmp/${APP_NAME}.iconset"
ICNS_OUT="assets/icons/${APP_NAME}.icns"
STAGING_DIR="/tmp/${APP_NAME}_dmg_staging"

USE_PQC=1
INSTALL_APP=0
NOTARY_PROFILE=""

while [ $# -gt 0 ]; do
    case "$1" in
        --no-pqc) USE_PQC=0 ;;
        --pqc) USE_PQC=1 ;;
        --install) INSTALL_APP=1 ;;
        --notarize)
            shift
            NOTARY_PROFILE="${1:-}"
            ;;
        *)
            echo "Option inconnue : $1"
            echo "Usage : ./package_macos.sh [--install] [--no-pqc] [--notarize <profil-keychain>]"
            exit 1
            ;;
    esac
    shift
done

if [ "$USE_PQC" -eq 1 ]; then
    echo "1/5 Compilation Release optimisée + Post-Quantique liboqs (--features pqc)..."
    cargo build --release --features pqc
else
    echo "1/5 Compilation Release optimisée (sans liboqs)..."
    cargo build --release
fi

echo "2/5 Génération de l'icône macOS (.icns)..."
if [ ! -f "$LOGO_SRC" ]; then
    echo "ERREUR : ${LOGO_SRC} introuvable."
    exit 1
fi

W=$(sips -g pixelWidth "$LOGO_SRC" | awk '/pixelWidth/{print $2}')
H=$(sips -g pixelHeight "$LOGO_SRC" | awk '/pixelHeight/{print $2}')
SIDE=$(( H * 54 / 100 ))
OFFSET_X=$(( (W - SIDE) / 2 ))
OFFSET_Y=$(( H * 10 / 100 ))

rm -rf "$ICONSET_DIR" /tmp/titan_icon_base.png
mkdir -p "$ICONSET_DIR" assets/icons
sips --cropOffset "$OFFSET_Y" "$OFFSET_X" -c "$SIDE" "$SIDE" -s format png "$LOGO_SRC" --out /tmp/titan_icon_base.png >/dev/null

for SIZE in 16 32 128 256 512; do
    DOUBLE=$(( SIZE * 2 ))
    sips -z "$SIZE" "$SIZE" /tmp/titan_icon_base.png --out "${ICONSET_DIR}/icon_${SIZE}x${SIZE}.png" >/dev/null
    sips -z "$DOUBLE" "$DOUBLE" /tmp/titan_icon_base.png --out "${ICONSET_DIR}/icon_${SIZE}x${SIZE}@2x.png" >/dev/null
done

iconutil -c icns "$ICONSET_DIR" -o "$ICNS_OUT"
rm -rf "$ICONSET_DIR" /tmp/titan_icon_base.png

echo "3/5 Assemblage du bundle ${BUNDLE_DIR}..."
rm -rf "$BUNDLE_DIR"
mkdir -p "${BUNDLE_DIR}/Contents/MacOS" "${BUNDLE_DIR}/Contents/Resources"

cp "target/release/${APP_NAME}" "${BUNDLE_DIR}/Contents/MacOS/${APP_NAME}"
chmod +x "${BUNDLE_DIR}/Contents/MacOS/${APP_NAME}"
cp "$ICNS_OUT" "${BUNDLE_DIR}/Contents/Resources/${APP_NAME}.icns"

cat <<'PLIST' > "${BUNDLE_DIR}/Contents/Info.plist"
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key>
    <string>TitanCTKLab</string>
    <key>CFBundleDisplayName</key>
    <string>TITAN CTK BENCHMARK LAB</string>
    <key>CFBundleIdentifier</key>
    <string>fr.araneasoft.titan-ctk-benchmark-lab</string>
    <key>CFBundleVersion</key>
    <string>1.1.0</string>
    <key>CFBundleShortVersionString</key>
    <string>1.1.0</string>
    <key>CFBundleExecutable</key>
    <string>TitanCTKLab</string>
    <key>CFBundleIconFile</key>
    <string>TitanCTKLab</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>LSMinimumSystemVersion</key>
    <string>12.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSHumanReadableCopyright</key>
    <string>© ARANEA SOFT &amp; AI SYSTEMS</string>
</dict>
</plist>
PLIST

echo "4/5 Signature du bundle..."
DEV_ID=$(security find-identity -v -p codesigning 2>/dev/null \
    | grep "Developer ID Application" \
    | grep -E "G9XJ3WF44U|ARANEA SOFT" \
    | head -n 1 \
    | sed -E 's/.*"([^"]+)".*/\1/' || true)

if [ -n "$DEV_ID" ]; then
    echo "    Certificat Apple détecté : ${DEV_ID}"
    codesign --force --deep --options runtime --timestamp --sign "$DEV_ID" "$BUNDLE_DIR"
else
    echo "    Certificat Developer ID absent : signature locale ad-hoc appliquée."
    codesign --force --deep --sign - "$BUNDLE_DIR"
fi

echo "5/5 Création de l'installeur macOS ${DMG_PATH}..."
rm -rf "$STAGING_DIR" "$DMG_PATH"
mkdir -p "$STAGING_DIR"
cp -R "$BUNDLE_DIR" "${STAGING_DIR}/${APP_NAME}.app"
ln -s /Applications "${STAGING_DIR}/Applications"

cat <<'TXT' > "${STAGING_DIR}/LISEZ-MOI_README.txt"
TITAN CTK BENCHMARK LAB v1.1.0 — ARANEA SOFT & AI SYSTEMS
=========================================================

[FRANÇAIS]
Installation (aucun Terminal requis) :
1. Glissez "TitanCTKLab.app" sur le dossier "Applications".
2. Ouvrez "TitanCTKLab" depuis Applications ou le Launchpad.
3. Utilisez le bouton "FR | EN" en haut à droite pour changer de langue, et "? Aide" (F1) pour le manuel DSI/RSSI.
4. Espace de travail local : ~/TitanCTKLab/ (100 % hors-ligne — zéro cloud, zéro télémétrie).
5. Mode CLI serveur :
   /Applications/TitanCTKLab.app/Contents/MacOS/TitanCTKLab --verify
   /Applications/TitanCTKLab.app/Contents/MacOS/TitanCTKLab --headless -n 20 -o audit.json
   /Applications/TitanCTKLab.app/Contents/MacOS/TitanCTKLab --verify-sig audit.json audit.json.sig.txt

[ENGLISH]
Installation (no Terminal required):
1. Drag "TitanCTKLab.app" onto the "Applications" folder.
2. Launch "TitanCTKLab" from Applications or Launchpad.
3. Use the "FR | EN" toggle in the top-right bar to switch languages, and "? Help" (F1) for the CIO/CISO guide.
4. Local workspace: ~/TitanCTKLab/ (100% offline — zero cloud, zero telemetry).
5. Headless / Server CLI:
   /Applications/TitanCTKLab.app/Contents/MacOS/TitanCTKLab --lang en --verify
   /Applications/TitanCTKLab.app/Contents/MacOS/TitanCTKLab --lang en --headless -n 20 -o audit.json
   /Applications/TitanCTKLab.app/Contents/MacOS/TitanCTKLab --verify-sig audit.json audit.json.sig.txt
TXT

hdiutil create \
    -volname "TITAN CTK BENCHMARK LAB" \
    -srcfolder "$STAGING_DIR" \
    -ov -format UDZO \
    "$DMG_PATH" >/dev/null
rm -rf "$STAGING_DIR"

if [ -n "$DEV_ID" ]; then
    codesign --force --timestamp --sign "$DEV_ID" "$DMG_PATH"
fi

if [ -n "$NOTARY_PROFILE" ]; then
    if [ -z "$DEV_ID" ]; then
        echo "ERREUR : impossible de notariser sans certificat Developer ID Application."
        exit 1
    fi
    echo "Notarisation Apple en cours (profil : ${NOTARY_PROFILE})..."
    xcrun notarytool submit "$DMG_PATH" --keychain-profile "$NOTARY_PROFILE" --wait
    xcrun stapler staple "$DMG_PATH"
    echo "OK : DMG notarisé et agrafé (prêt pour diffusion externe sans alerte Gatekeeper)."
fi

if [ "$INSTALL_APP" -eq 1 ]; then
    echo "Installation dans /Applications/${APP_NAME}.app..."
    rm -rf "/Applications/${APP_NAME}.app"
    cp -R "$BUNDLE_DIR" "/Applications/${APP_NAME}.app"
fi

echo "=========================================================="
echo "  Bundle prêt    : ${BUNDLE_DIR}"
echo "  Installeur DMG : ${DMG_PATH} ($(du -h "$DMG_PATH" | awk '{print $1}'))"
if [ "$INSTALL_APP" -eq 1 ]; then
    echo "  Installé dans  : /Applications/${APP_NAME}.app"
fi
echo "=========================================================="
