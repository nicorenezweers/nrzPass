#!/bin/sh
# nrzPass Bar (Menueleisten-App, reines Rust) als App-Bundle + Zip:
#   scripts/build-bar.sh  ->  dist/bar/nrzPass Bar.app, dist/bar/nrzPass-Bar-<version>-macOS.zip
# UNIVERSAL=1: Apple Silicon + Intel (braucht beide Rust-Targets). Signatur ad hoc, nicht notarisiert:
# beim ersten Start Rechtsklick -> Oeffnen.
set -eu
cd "$(dirname "$0")/.."
version="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)"
out=dist/bar
app="$out/nrzPass Bar.app"

if [ "${UNIVERSAL:-0}" = 1 ]; then
  rustup target add aarch64-apple-darwin x86_64-apple-darwin >/dev/null 2>&1 || true
  cargo build --release -p nrzpass-bar --target aarch64-apple-darwin
  cargo build --release -p nrzpass-bar --target x86_64-apple-darwin
  bin="$(mktemp -d)/nrzpass-bar"
  lipo -create -output "$bin" target/aarch64-apple-darwin/release/nrzpass-bar target/x86_64-apple-darwin/release/nrzpass-bar
else
  cargo build --release -p nrzpass-bar
  bin=target/release/nrzpass-bar
fi

rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp "$bin" "$app/Contents/MacOS/nrzpass-bar"
cp crates/desktop/icons/icon.icns "$app/Contents/Resources/icon.icns"
cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key><string>ch.zweers.nrzpass.bar</string>
  <key>CFBundleName</key><string>nrzPass Bar</string>
  <key>CFBundleDisplayName</key><string>nrzPass Bar</string>
  <key>CFBundleExecutable</key><string>nrzpass-bar</string>
  <key>CFBundleIconFile</key><string>icon</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleVersion</key><string>$version</string>
  <key>CFBundleShortVersionString</key><string>$version</string>
  <key>LSMinimumSystemVersion</key><string>11.0</string>
  <key>LSUIElement</key><true/>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST
codesign --force --sign - --identifier ch.zweers.nrzpass.bar "$app"
codesign --verify --strict "$app"

zip="$out/nrzPass-Bar-$version-macOS.zip"
rm -f "$zip"
ditto -c -k --norsrc --noextattr --keepParent "$app" "$zip"
stage="$(mktemp -d)"
cp -R "$app" "$stage/"
ln -s /Applications "$stage/Applications"
dmg="$out/nrzPass-Bar-$version-macOS.dmg"
rm -f "$dmg"
hdiutil create -quiet -volname "nrzPass Bar" -srcfolder "$stage" -ov -format UDZO "$dmg"
rm -rf "$stage"
echo "$app (+ $zip, $dmg)"
