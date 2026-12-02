import Combine
import Foundation
import Mobile

/// 负责在后台线程启动 Go 引擎，并把带令牌的本地地址交给界面。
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
            do {
                // gomobile 生成的 Swift 接口：StartEngine(dataDir) -> (String, error)
                let address = try MobileStartEngine(dir.path)
                guard let url = URL(string: address) else {
                    throw NSError(domain: "cfdata", code: 1,
                                  userInfo: [NSLocalizedDescriptionKey: "引擎返回了无效地址"])
                }
                DispatchQueue.main.async {
                    self.starting = false
                    self.endpoint = url
                }
            } catch {
                DispatchQueue.main.async {
                    self.starting = false
                    self.errorText = "引擎启动失败：\(error.localizedDescription)"
                }
            }
        }
    }

    func retry() {
        errorText = nil
        start()
    }
}
