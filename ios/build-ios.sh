#!/bin/bash
# 在 macOS 上一条命令产出可编译的 Xcode 工程（含 Go 引擎 framework）。
# 依赖：Xcode、Go 1.22+、xcodegen（brew install xcodegen）
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT="$PWD"

echo "==> 1/3 准备 gomobile"
GOBIN="$(go env GOPATH)/bin"
export PATH="$PATH:$GOBIN"
if ! command -v gomobile >/dev/null 2>&1; then
	go install golang.org/x/mobile/cmd/gomobile@latest
fi
gomobile init >/dev/null 2>&1 || true

echo "==> 2/3 编译 Go 引擎为 Mobile.xcframework（iOS arm64 / 模拟器）"
mkdir -p ios/Frameworks
gomobile bind \
	-target=ios \
	-iosversion=15.0 \
	-o ios/Frameworks/Mobile.xcframework \
	./apple/mobile

echo "==> 3/3 生成 Xcode 工程"
cd ios
if command -v xcodegen >/dev/null 2>&1; then
	xcodegen generate
else
	echo "未安装 xcodegen，正在安装…"
	brew install xcodegen
	xcodegen generate
fi

cat <<'EOF'

完成。接下来：
  1. open ios/CFYouxuan.xcodeproj
  2. 选中 CFYouxuan target → Signing & Capabilities → 填自己的 Team
  3. 连上设备 ⌘R，或 Product → Archive 导出 IPA

命令行编译示例：
  xcodebuild -project ios/CFYouxuan.xcodeproj -scheme CFYouxuan \
    -destination 'generic/platform=iOS' -configuration Release \
    -archivePath build/CFYouxuan.xcarchive archive
EOF
