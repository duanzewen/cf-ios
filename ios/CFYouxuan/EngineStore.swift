import Combine
import Foundation
import Mobile

/// 负责在后台线程启动 Go 引擎，并把带令牌的本地地址交给界面。
///
/// 注意：gomobile 生成的是 **C 函数**（不是 Objective-C 方法），
/// `error` 通过 `NSError**` 出参返回，Swift 不会自动变成 `throws`，
/// 所以必须传 `&nsError`，不能用 `try`。
final class EngineStore: ObservableObject {
    @Published var endpoint: URL?
    @Published var errorText: String?

    private var starting = false

    /// 引擎数据目录：Library/Application Support/CFData
    static var dataDir: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return base.appendingPathComponent("CFData", isDirectory: true)
    }

    func start() {
        guard endpoint == nil, !starting else { return }
        starting = true
        let dir = EngineStore.dataDir
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        DispatchQueue.global(qos: .userInitiated).async {
            var nsError: NSError?
            let address = MobileStartEngine(dir.path, &nsError)

            if let nsError = nsError {
                self.fail("引擎启动失败：\(nsError.localizedDescription)")
                return
            }
            guard !address.isEmpty, let url = URL(string: address) else {
                self.fail("引擎返回了无效地址")
                return
            }
            DispatchQueue.main.async {
                self.starting = false
                self.endpoint = url
            }
        }
    }

    func retry() {
        errorText = nil
        start()
    }

    private func fail(_ message: String) {
        DispatchQueue.main.async {
            self.starting = false
            self.errorText = message
        }
    }
}
