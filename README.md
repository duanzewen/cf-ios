# CF 优选 · iOS 版（iPhone / iPad）

移植自安卓版 **12-02 07:48 的最新源码**（也就是打包出「无限制」APK 的那一版）。
引擎一行没改，只是换了个外壳：安卓用 `MainActivity + WebView`，iOS 用
`SwiftUI + WKWebView`，中间那层 Go 本地服务完全复用。

---

## 一、原理

安卓版的结构是：Go 引擎（`core`）编成 `libcfengine.so`，起一个只监听
`127.0.0.1` 的 HTTP 服务，前端 `index.html` 装在 WebView 里，靠 `window.Android`
这个 JS 桥调原生能力（复制/导出/分享/设置持久化）。

iOS 走同一条路，只换三个零件：

| 环节 | 安卓 | iOS |
| --- | --- | --- |
| 引擎 | `gomobile bind -target=android` → `.so` | `gomobile bind -target=ios` → `Mobile.xcframework` |
| 容器 | `WebView` + `MainActivity` | `WKWebView` + SwiftUI |
| JS 桥 | `addJavascriptInterface(Android)` | `WKUserScript` 注入同名的 `window.Android` |

因为桥的名字和签名一模一样，`core/index.html` **一个字都不用改**；
没实现的桥方法（`loadTargetList` / `getVlessVerificationEnabled`）前端会自动
回落到 `localStorage`。

---

## 二、目录

```
CF优选iOS源码/
├── core/                     Go 引擎（与安卓版同一份，未修改）
│   ├── cfdata.go             扫描 / 测速 / 优选 / VLESS 生成
│   ├── runtime.go            本地 HTTP + WebSocket 服务、令牌鉴权
│   └── index.html            前端界面（113 KB，原样复用）
├── apple/mobile/bridge.go    gomobile 绑定入口，只暴露 StartEngine(dataDir)
├── ios/
│   ├── project.yml           XcodeGen 工程描述
│   ├── build-ios.sh          ★ 一条命令：绑引擎 + 生成 .xcodeproj
│   ├── export-ipa.sh         打 IPA
│   └── CFYouxuan/
│       ├── CFApp.swift       启动页 / 加载页 / 错误重试
│       ├── EngineStore.swift 后台线程起引擎，拿到带令牌的地址
│       ├── EngineWebView.swift  WKWebView + window.Android 注入 + 原生分享/复制
│       ├── Info.plist        ATS 放行 127.0.0.1
│       └── Assets.xcassets   图标（按安卓原图标重绘的 1024）
├── .github/workflows/ios-build.yml  没 Mac 时用 GitHub 免费编译出 IPA
├── cmd/desktop/main.go       桌面调试用（命令行起引擎，方便先验证）
└── tools/make_icons.py       重新生成图标
```

---

## 三、在 Mac 上出包（有 Mac 就走这条，最快）

> ⚠️ Xcode 只有 macOS 版，iOS 二进制必须在 Mac 上编。手上没有 Mac 的话，
> 租一台云 Mac（MacinCloud / MacStadium，几十块一天）跑完这一步就行，
> 我这边是 Windows，只能把工程做到「打开即可编译」。

```bash
cd CF优选iOS源码
./ios/build-ios.sh          # 会自动装 gomobile、编 xcframework、装 xcodegen、生成工程
open ios/CFYouxuan.xcodeproj
```

然后在 Xcode 里：

1. 选中 **CFYouxuan** target → *Signing & Capabilities* → Team 选自己的 Apple ID
   （免费的就行，只是 7 天要重签一次）；
2. 插上 iPhone，⌘R 直接跑到手机上。

要 IPA：

```bash
TEAM_ID=你的TeamID ./ios/export-ipa.sh     # 产物在 build/ipa/
```

装到手机：Xcode 的 *Devices and Simulators* 拖进去，或用 AltStore / 爱思助手。

---

## 四、手上没有 Mac：用 GitHub Actions 出 IPA（免费，不用装任何东西）

工程里已经放好 `.github/workflows/ios-build.yml`，推上去就会在 GitHub 的
macOS 机器上自动编译，产出 **未签名 IPA** 供下载。

```bash
cd CF优选iOS源码
git init -b main
git add .
git commit -m "CF 优选 iOS"
gh repo create cf-ios --private --source=. --push     # 或用网页建仓库再 git push
```

推完去仓库的 **Actions** 页，等 1~3 分钟（实测 GitHub 机器上 `gomobile bind` + archive
一共只要 60 秒左右，扣掉排队一般 2 分钟内），在该次运行的 **Artifacts** 里下
`CFYouxuan-unsigned-ipa`，里面就是 `CFYouxuan-unsigned.ipa`。

也可以命令行拉：

```bash
gh run list --limit 1
gh run download <run-id> -n CFYouxuan-unsigned-ipa -D build
```

**两个已经踩过的坑，改 workflow 时别踩回去：**

1. `runs-on` 只能用 `macos-15` / `macos-26` / `macos-latest`。
   `macos-13` 会永远排队（已下线），`macos-14` 直接报
   `The configuration 'macos-14-arm64-us-xl' is not supported`。
2. 新版 Go 要求 `golang.org/x/mobile` 出现在项目依赖图里，`go.mod` 里那行
   `tool golang.org/x/mobile/cmd/gobind` 不能删，否则 `gomobile bind` 直接报
   `missing golang.org/x/mobile dependency`。

这一步拿到的是**未签名**包，装上手机要自己签：

| 方式 | 适用 | 说明 |
| --- | --- | --- |
| AltStore / Sideloadly | 普通 iPhone | 用你自己的 Apple ID 重签，免费账号 7 天有效、最多 3 个 App |
| TrollStore | 支持的系统版本 | 本地签，不过期 |
| 企业/开发者证书 + zsign | 有证书的 | 命令行重签，可分发 |

想让它直接出**已签名**的 IPA，就在仓库 Settings → Secrets 里放
`BUILD_CERTIFICATE_BASE64` / `P12_PASSWORD` / `PROVISIONING_PROFILE_BASE64`，
再把 workflow 的「编译（不签名）」那步的 `CODE_SIGNING_ALLOWED=NO` 去掉 —— 需要的话说一声，我把这段补上。

---

## 五、和安卓版的差别

- **引擎、界面、算法、结果格式完全一致**，扫描/测速/优选/VLESS 都一样。
- 数据目录：`Library/Application Support/CFData`（安卓是 `/data/data/.../files`）。
- 设置项：存 `UserDefaults`，启动时**同步注入**页面，不会像异步桥那样丢设置。
- 复制/导出/分享走系统原生：导出是存临时文件 + 系统分享面板（可存到「文件」）。
- 没有安卓的前台服务/通知栏，**锁屏或切后台超过约 30 秒会被系统挂起**，扫到一半的任务
  会暂停 —— 这是 iOS 的硬限制，长任务请在亮屏前台跑。

---

## 六、已验证 / 未验证

已验证：

- 源码与安卓 12-02 07:48 的版本逐字节一致（`cfdata.go` 84214 字节、`index.html` 113468 字节）；
- Go 引擎在本机跑通：带 token 返回页面 113468 字节、无 token 403、`/api/status` 正常；
- **GitHub Actions 上完整编译通过**（run 46801612651，1 分 01 秒）：
  `gomobile bind` → `xcodegen` → `xcodebuild archive` → 打 IPA 全部成功；
- 产物已解包核对：主二进制是 `Mach-O 64 arm64`（7.4 MB），内含 `cfandroid/core`、
  `cf_session`、`websocket` 等引擎符号与内嵌页面；`Mobile.framework` 已嵌入；
  `Info.plist` 的 bundle id `com.cfdata.ios`、显示名「CF 优选」、ATS 例外都在。

未验证：真机运行。手上没有 iPhone/签名证书，装上去能不能跑、界面渲染和扫描是否符合
预期，得你签名装到机器上验证。真出问题把现象告我，我改完重推 CI。

一个小坑（在这台机器上遇到的）：`git push` 走 `HTTPS_PROXY` 过代理会报
`CONNECT tunnel failed, response 502`，改用 `socks5h://127.0.0.1:10808` 正常。

---

## 七、常见问题

**Xcode 报 `No such module 'Mobile'`**
`ios/Frameworks/Mobile.xcframework` 没生成，回去跑 `./ios/build-ios.sh`。

**真机白屏 / 报网络错误**
`Info.plist` 里的 ATS 例外被删了。`NSAllowsLocalNetworking` 和
`127.0.0.1` 的 `NSExceptionAllowsInsecureHTTPLoads` 必须保留，否则 WKWebView
加载不了本地的 http 服务。

**签名报 `Provisioning profile doesn't support ...`**
免费账号只能装 3 台设备、bundle id 不能和别人撞。把 `project.yml` 里的
`PRODUCT_BUNDLE_IDENTIFIER` 改成你自己的（如 `com.你的名字.cfdata`），重新跑脚本。
