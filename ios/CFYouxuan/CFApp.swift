import SwiftUI

let brandOrange = Color(red: 0.96, green: 0.51, blue: 0.13)

@main
struct CFApp: App {
    @StateObject private var engine = EngineStore()

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(engine)
                .onAppear { engine.start() }
        }
    }
}

struct RootView: View {
    @EnvironmentObject private var engine: EngineStore

    var body: some View {
        ZStack {
            Color(red: 0.96, green: 0.97, blue: 0.98).ignoresSafeArea()
            if let endpoint = engine.endpoint {
                EngineWebView(endpoint: endpoint)
                    .ignoresSafeArea(edges: .bottom)
            } else if let error = engine.errorText {
                VStack(spacing: 16) {
                    Image(systemName: "exclamationmark.triangle")
                        .font(.system(size: 40))
                        .foregroundColor(brandOrange)
                    Text(error).multilineTextAlignment(.center)
                    Button("重试") { engine.retry() }
                        .buttonStyle(.borderedProminent)
                        .tint(brandOrange)
                }
                .padding(32)
            } else {
                VStack(spacing: 18) {
                    ProgressView()
                    Text("正在启动 CF 优选引擎…")
                        .foregroundColor(.secondary)
                }
            }
        }
    }
}
