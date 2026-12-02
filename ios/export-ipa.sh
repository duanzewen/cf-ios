#!/bin/bash
# 打 IPA（需要已跑过 build-ios.sh，并已配置开发者账号）
# 用法：TEAM_ID=ABCDE12345 ./ios/export-ipa.sh
set -euo pipefail
cd "$(dirname "$0")/.."

TEAM_ID="${TEAM_ID:-}"
if [ -z "$TEAM_ID" ]; then
	echo "用法：TEAM_ID=你的10位TeamID ./ios/export-ipa.sh"
	echo "Team ID 在 https://developer.apple.com/account → Membership 里看"
	exit 1
fi
[ -d ios/CFYouxuan.xcodeproj ] || { echo "先执行 ./ios/build-ios.sh 生成工程"; exit 1; }

mkdir -p build
echo "==> Archive"
xcodebuild archive \
	-project ios/CFYouxuan.xcodeproj \
	-scheme CFYouxuan \
	-configuration Release \
	-destination 'generic/platform=iOS' \
	-archivePath build/CFYouxuan.xcarchive \
	DEVELOPMENT_TEAM="$TEAM_ID" \
	CODE_SIGN_STYLE=Automatic \
	-allowProvisioningUpdates

cat > build/ExportOptions.plist <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>method</key>
	<string>development</string>
	<key>teamID</key>
	<string>$TEAM_ID</string>
	<key>signingStyle</key>
	<string>automatic</string>
	<key>stripSwiftSymbols</key>
	<true/>
	<key>compileBitcode</key>
	<false/>
	<key>destination</key>
	<string>export</string>
</dict>
</plist>
PLIST

echo "==> Export IPA"
rm -rf build/ipa
xcodebuild -exportArchive \
	-archivePath build/CFYouxuan.xcarchive \
	-exportOptionsPlist build/ExportOptions.plist \
	-exportPath build/ipa \
	-allowProvisioningUpdates

ls -lh build/ipa
echo
echo "IPA 在 build/ipa/ 里。安装方式："
echo "  · Xcode → Window → Devices and Simulators → 拖进去"
echo "  · 或 Apple Configurator / AltStore / 爱思助手"
