import ExpoModulesCore
import Network

// The iOS side of `mdp-platform`. Not built yet: iOS needs a Mac (build plan,
// step 14). It mirrors the Android module so the TypeScript side is the same.
//
// - Store: `Application Support/mdp`, with the exclude-from-backup flag set on
//   `Application Support` (the store creates `mdp` itself, with mode 0700, so the
//   flag cannot be set on it before it exists; step 14 revisits this).
// - Settings: `Application Support/settings`, file `settings.json`, written atomically.
// - Network changes: `NWPathMonitor`.
// - No foreground service: iOS has no equivalent; `startEndpointService` does
//   nothing (nor does `stopEndpointService`) and the app works in the
//   foreground (architecture.md).
public class MdpPlatformModule: Module {
  private var monitor: NWPathMonitor?

  public func definition() -> ModuleDefinition {
    Name("MdpPlatform")

    Events("onNetworkChange")

    Function("getPaths") { () throws -> [String: String] in
      let fm = FileManager.default
      var root = try fm.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
      var values = URLResourceValues()
      values.isExcludedFromBackup = true
      try root.setResourceValues(values)
      let settings = root.appendingPathComponent("settings", isDirectory: true)
      try fm.createDirectory(at: settings, withIntermediateDirectories: true)
      return [
        "storeDir": root.appendingPathComponent("mdp", isDirectory: true).path,
        "storeRoot": root.path,
        "settingsDir": settings.path,
      ]
    }

    Function("readSettings") { () -> String? in
      guard let file = try? Self.settingsFile() else { return nil }
      return try? String(contentsOf: file, encoding: .utf8)
    }

    Function("writeSettings") { (text: String) throws in
      try Data(text.utf8).write(to: try Self.settingsFile(), options: .atomic)
    }

    Function("startEndpointService") {}

    Function("stopEndpointService") {}

    Function("getNetworkType") { () -> String in
      return self.monitor.map { Self.transport(of: $0.currentPath) } ?? "other"
    }

    OnStartObserving("onNetworkChange") {
      guard self.monitor == nil else { return }
      let monitor = NWPathMonitor()
      monitor.pathUpdateHandler = { [weak self] path in
        self?.sendEvent("onNetworkChange", [
          "reason": path.status == .satisfied ? "available" : "lost",
          "networkType": Self.transport(of: path),
        ])
      }
      monitor.start(queue: DispatchQueue(label: "mdp.platform.network"))
      self.monitor = monitor
    }

    OnStopObserving("onNetworkChange") {
      self.monitor?.cancel()
      self.monitor = nil
    }
  }

  private static func settingsFile() throws -> URL {
    let root = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
    return root.appendingPathComponent("settings", isDirectory: true).appendingPathComponent("settings.json")
  }

  private static func transport(of path: NWPath) -> String {
    if path.status != .satisfied { return "none" }
    if path.usesInterfaceType(.wifi) { return "wifi" }
    if path.usesInterfaceType(.cellular) { return "cellular" }
    if path.usesInterfaceType(.wiredEthernet) { return "ethernet" }
    return "other"
  }
}
