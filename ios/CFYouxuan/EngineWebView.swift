import SwiftUI
import WebKit

/// 把 Go 引擎提供的本地页面装进 WKWebView，并把 Android 外壳原有的 JS 桥
/// (window.Android) 用 WKUserScript 补齐，前端代码一行都不用改。
struct EngineWebView: UIViewRepresentable {
    let endpoint: URL

    func makeCoordinator() -> Coordinator { Coordinator(endpoint: endpoint) }

    func makeUIView(context: Context) -> WKWebView {
        let config = WKWebViewConfiguration()

        // 设置不落盘到 WebKit，而是由原生 UserDefaults 注入，保证同步读取。
        config.userContentController.addUserScript(
            WKUserScript(source: Coordinator.bridgeScript(),
                         injectionTime: .atDocumentStart,
                         forMainFrameOnly: true)
        )
        config.userContentController.add(context.coordinator, name: "cf")

        let web = WKWebView(frame: .zero, configuration: config)
        web.navigationDelegate = context.coordinator
        web.uiDelegate = context.coordinator
        web.allowsBackForwardNavigationGestures = false
        web.scrollView.contentInsetAdjustmentBehavior = .never
        if #available(iOS 16.4, *) {
            web.isInspectable = true
        }
        context.coordinator.webView = web
        web.load(URLRequest(url: endpoint))
        return web
    }

    func updateUIView(_ webView: WKWebView, context: Context) {}

    static func dismantleUIView(_ webView: WKWebView, coordinator: Coordinator) {
        webView.configuration.userContentController.removeScriptMessageHandler(forName: "cf")
    }

    // MARK: - 协调器

    final class Coordinator: NSObject, WKNavigationDelegate, WKUIDelegate, WKScriptMessageHandler {
        let endpoint: URL
        weak var webView: WKWebView?
        private let defaults = UserDefaults.standard
        private static let settingsKey = "cf_settings"

        init(endpoint: URL) {
            self.endpoint = endpoint
        }

        /// 注入 window.Android 桥。设置项在启动时同步注入，避免异步取值造成设置丢失。
        static func bridgeScript() -> String {
            let raw = UserDefaults.standard.string(forKey: settingsKey) ?? "{}"
            var literal = "{}"
            if let data = try? JSONSerialization.data(withJSONObject: [raw]),
               let array = String(data: data, encoding: .utf8) {
                // ["..."] -> "..."  取出带转义的 JSON 字符串字面量
                literal = String(array.dropFirst().dropLast())
            }
            return """
            (function(){
              if (window.Android) return;
              var SETTINGS = \(literal);
              function post(p){ try { window.webkit.messageHandlers.cf.postMessage(p); } catch(e){} }
              window.Android = {
                loadSettings: function(){ return SETTINGS; },
                saveSettings: function(json){
                  try { SETTINGS = String(json); } catch(e){}
                  post({cmd:'saveSettings', text:String(json)});
                },
                copy: function(t){ post({cmd:'copy', text:String(t)}); },
                export: function(name, t){ post({cmd:'export', name:String(name), text:String(t)}); },
                share: function(t){ post({cmd:'share', text:String(t)}); },
                exit: function(){ post({cmd:'exit'}); }
              };
            })();
            """
        }

        // 只允许本地引擎地址
        private func trusted(_ url: URL?) -> Bool {
            guard let url, let host = url.host else { return false }
            return url.scheme == "http" && host == "127.0.0.1" && url.port == endpoint.port
        }

        func webView(_ webView: WKWebView,
                     decidePolicyFor navigationAction: WKNavigationAction,
                     decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
            guard let url = navigationAction.request.url else { return decisionHandler(.cancel) }
            if trusted(url) {
                decisionHandler(.allow)
            } else {
                if let scheme = url.scheme, scheme == "http" || scheme == "https" {
                    UIApplication.shared.open(url)
                }
                decisionHandler(.cancel)
            }
        }

        // MARK: JS 消息

        func userContentController(_ controller: WKUserContentController,
                                   didReceive message: WKScriptMessage) {
            guard let body = message.body as? [String: Any],
                  let cmd = body["cmd"] as? String else { return }
            switch cmd {
            case "copy":
                let text = body["text"] as? String ?? ""
                UIPasteboard.general.string = text
                Native.toast("已复制")
            case "saveSettings":
                if let text = body["text"] as? String, text.count <= 65536 {
                    defaults.set(text, forKey: Self.settingsKey)
                }
            case "export":
                let text = body["text"] as? String ?? ""
                let name = body["name"] as? String ?? "CF优选结果.txt"
                Native.shareFile(name: name, text: text)
            case "share":
                Native.shareText(body["text"] as? String ?? "")
            case "exit":
                Native.confirmExit()
            default:
                break
            }
        }

        // MARK: 原生弹窗（前端目前未使用，留作兜底）

        func webView(_ webView: WKWebView, runJavaScriptAlertPanelWithMessage message: String,
                     initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping () -> Void) {
            let alert = UIAlertController(title: nil, message: message, preferredStyle: .alert)
            alert.addAction(UIAlertAction(title: "好", style: .default) { _ in completionHandler() })
            Native.top?.present(alert, animated: true)
        }

        func webView(_ webView: WKWebView, runJavaScriptConfirmPanelWithMessage message: String,
                     initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping (Bool) -> Void) {
            let alert = UIAlertController(title: nil, message: message, preferredStyle: .alert)
            alert.addAction(UIAlertAction(title: "取消", style: .cancel) { _ in completionHandler(false) })
            alert.addAction(UIAlertAction(title: "确认", style: .default) { _ in completionHandler(true) })
            Native.top?.present(alert, animated: true)
        }
    }
}

// MARK: - 原生能力

enum Native {
    static var top: UIViewController? {
        let scene = UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .first { $0.activationState == .foregroundActive }
            ?? UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first
        var controller = scene?.windows.first(where: { $0.isKeyWindow })?.rootViewController
        while let presented = controller?.presentedViewController { controller = presented }
        return controller
    }

    static func toast(_ text: String) {
        guard let host = top?.view else { return }
        let label = UILabel()
        label.text = text
        label.font = .systemFont(ofSize: 14, weight: .medium)
        label.textColor = .white
        label.backgroundColor = UIColor.black.withAlphaComponent(0.78)
        label.textAlignment = .center
        label.layer.cornerRadius = 10
        label.clipsToBounds = true
        label.alpha = 0
        label.translatesAutoresizingMaskIntoConstraints = false
        host.addSubview(label)
        NSLayoutConstraint.activate([
            label.centerXAnchor.constraint(equalTo: host.centerXAnchor),
            label.bottomAnchor.constraint(equalTo: host.safeAreaLayoutGuide.bottomAnchor, constant: -80),
            label.heightAnchor.constraint(equalToConstant: 40),
            label.widthAnchor.constraint(greaterThanOrEqualToConstant: 120)
        ])
        UIView.animate(withDuration: 0.2) { label.alpha = 1 } completion: { _ in
            UIView.animate(withDuration: 0.2, delay: 1.1) { label.alpha = 0 } completion: { _ in
                label.removeFromSuperview()
            }
        }
    }

    static func shareText(_ text: String) {
        guard !text.isEmpty else { return }
        present(UIActivityViewController(activityItems: [text], applicationActivities: nil))
    }

    static func shareFile(name: String, text: String) {
        let safeName = name.replacingOccurrences(of: "/", with: "_")
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(safeName)
        do {
            try text.write(to: url, atomically: true, encoding: .utf8)
        } catch {
            shareText(text)
            return
        }
        present(UIActivityViewController(activityItems: [url], applicationActivities: nil))
    }

    static func confirmExit() {
        let alert = UIAlertController(title: nil, message: "停止当前任务并退出？",
                                      preferredStyle: .alert)
        alert.addAction(UIAlertAction(title: "取消", style: .cancel))
        alert.addAction(UIAlertAction(title: "退出", style: .destructive) { _ in
            exit(0)
        })
        top?.present(alert, animated: true)
    }

    private static func present(_ controller: UIViewController) {
        guard let host = top else { return }
        if let popover = controller.popoverPresentationController {
            popover.sourceView = host.view
            popover.sourceRect = CGRect(x: host.view.bounds.midX, y: host.view.bounds.maxY,
                                        width: 1, height: 1)
            popover.permittedArrowDirections = []
        }
        host.present(controller, animated: true)
    }
}
