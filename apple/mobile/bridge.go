// Package mobile 是 gomobile bind 的绑定入口，只暴露 iOS 侧需要的最小接口。
// 生成命令（需在 macOS 上执行）：
//
//	gomobile bind -target=ios -o ios/Frameworks/Mobile.xcframework ./apple/mobile
package mobile

import "cfandroid/core"

// Version 返回外壳版本号。
func Version() string { return "1.0.2" }

// StartEngine 在 dataDir 中启动本地引擎（移动模式），返回带一次性令牌的访问地址。
// 重复调用返回同一个地址。
func StartEngine(dataDir string) (string, error) {
	return core.Start(dataDir, true)
}
