import Cocoa
import FlutterMacOS
import UserNotifications

@main
class AppDelegate: FlutterAppDelegate {
  override func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
    return !sender.windows.contains { ($0 as? MainFlutterWindow)?.retainsBackgroundSession == true }
  }

  override func applicationSupportsSecureRestorableState(_ app: NSApplication) -> Bool {
    return true
  }

  override func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
    if !flag {
      NSApp.windows.first(where: { $0 is MainFlutterWindow })?.makeKeyAndOrderFront(nil)
    }
    return true
  }
}

// The OS never receives a message body, sender name, account ID or route.
// Session and notification IDs are random opaque local handles only.
final class MeshLetterAttention: NSObject, UNUserNotificationCenterDelegate {
  private weak var window: NSWindow?
  private let channel: FlutterMethodChannel
  private var center: UNUserNotificationCenter?
  private var session = ""
  private var enabled = false
  private var statusItem: NSStatusItem?
  private var unread = 0
  var keepRunning = false
  private let prefix = "meshletter-local-"

  init(window: NSWindow, messenger: FlutterBinaryMessenger) {
    self.window = window
    channel = FlutterMethodChannel(name: "org.meshletter/desktop_attention", binaryMessenger: messenger)
    super.init()
    NotificationCenter.default.addObserver(self, selector: #selector(willTerminate(_:)),
      name: NSApplication.willTerminateNotification, object: nil)
    channel.setMethodCallHandler { [weak self] call, result in
      guard let self = self else { result(FlutterError(code: "closed", message: nil, details: nil)); return }
      self.handle(call, result)
    }
  }
  deinit { NotificationCenter.default.removeObserver(self) }
  @objc private func willTerminate(_ note: Notification) { clear() }

  private func notificationCenter() -> UNUserNotificationCenter {
    if let center = center { return center }
    let value = UNUserNotificationCenter.current()
    value.delegate = self
    center = value
    return value
  }
  private func validToken(_ value: String) -> Bool {
    value.count == 32 && value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
  }
  private var focused: Bool {
    guard let w = window else { return false }
    return NSApp.isActive && w.isKeyWindow && w.isVisible && !w.isMiniaturized
  }
  private func snapshot(_ permission: String) -> [String: Any] {
    ["permission": permission, "focused": focused, "tray": statusItem != nil, "badge": unread, "visible": window?.isVisible == true]
  }
  private func permissionStatus(_ result: @escaping FlutterResult) {
    notificationCenter().getNotificationSettings { [weak self] settings in
      DispatchQueue.main.async {
        guard let self = self else { result(["permission": "unavailable", "focused": false]); return }
        let p: String
        switch settings.authorizationStatus {
        case .authorized, .provisional: p = "authorized"
        case .denied: p = "denied"
        case .notDetermined: p = "notDetermined"
        default: p = "unavailable"
        }
        result(self.snapshot(p))
      }
    }
  }
  private func setTray(_ show: Bool) {
    if show != keepRunning {
      if show {
        ProcessInfo.processInfo.disableAutomaticTermination("MeshLetter unlocked background session")
      } else {
        ProcessInfo.processInfo.enableAutomaticTermination("MeshLetter unlocked background session")
      }
    }
    keepRunning = show
    if show && statusItem == nil {
      let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
      item.button?.image = NSImage(systemSymbolName: "bubble.left.and.bubble.right", accessibilityDescription: "MeshLetter")
      item.button?.toolTip = "MeshLetter"
      let menu = NSMenu()
      let open = NSMenuItem(title: "打开 MeshLetter", action: #selector(showWindow), keyEquivalent: "")
      open.target = self
      menu.addItem(open)
      menu.addItem(NSMenuItem.separator())
      let quit = NSMenuItem(title: "退出 MeshLetter", action: #selector(quitApp), keyEquivalent: "")
      quit.target = self
      menu.addItem(quit)
      item.menu = menu
      statusItem = item
    } else if !show, let item = statusItem {
      NSStatusBar.system.removeStatusItem(item)
      statusItem = nil
    }
  }
  @objc private func showWindow() {
    NSApp.activate(ignoringOtherApps: true)
    window?.deminiaturize(nil)
    window?.makeKeyAndOrderFront(nil)
  }
  @objc private func quitApp() {
    clear()
    NSApp.terminate(nil)
  }
  private func setBadge(_ count: Int) {
    unread = max(0, min(100, count))
    let label = unread == 0 ? "" : (unread >= 100 ? "99+" : String(unread))
    NSApp.dockTile.badgeLabel = label.isEmpty ? nil : label
    statusItem?.button?.title = label.isEmpty ? "" : " " + label
  }
  private func clear() {
    session = ""
    enabled = false
    center?.removeAllPendingNotificationRequests()
    center?.removeAllDeliveredNotifications()
    setBadge(0)
    setTray(false)
  }

  private func handle(_ call: FlutterMethodCall, _ result: @escaping FlutterResult) {
    let args = call.arguments as? [String: Any] ?? [:]
    switch call.method {
    case "configure":
      guard let next = args["session"] as? String, validToken(next) else {
        result(FlutterError(code: "invalid-session", message: nil, details: nil)); return
      }
      if session != next { clear() }
      session = next
      enabled = args["enabled"] as? Bool == true
      if !enabled {
        center?.removeAllPendingNotificationRequests()
        center?.removeAllDeliveredNotifications()
      }
      setTray(args["background"] as? Bool == true)
      permissionStatus(result)
    case "status":
      permissionStatus(result)
    case "permission":
      guard !session.isEmpty else { result(snapshot("unavailable")); return }
      notificationCenter().requestAuthorization(options: [.alert, .sound, .badge]) { [weak self] _, _ in
        DispatchQueue.main.async { self?.permissionStatus(result) }
      }
    case "post":
      guard enabled, let s = args["session"] as? String, s == session,
            let token = args["token"] as? String, validToken(token) else { result(false); return }
      let id = prefix + s + "-" + token
      let c = notificationCenter()
      c.getNotificationSettings { [weak self] settings in
        DispatchQueue.main.async {
          guard let self = self, self.session == s, self.enabled,
                settings.authorizationStatus == .authorized || settings.authorizationStatus == .provisional
          else { result(false); return }
          let content = UNMutableNotificationContent()
          content.title = "MeshLetter"
          content.body = "你有一条新消息"
          content.sound = .default
          c.add(UNNotificationRequest(identifier: id, content: content, trigger: nil)) { [weak self] error in
            DispatchQueue.main.async {
              guard let self = self, self.session == s, self.enabled else {
                c.removePendingNotificationRequests(withIdentifiers: [id])
                c.removeDeliveredNotifications(withIdentifiers: [id])
                result(false); return
              }
              result(error == nil)
            }
          }
        }
      }
    case "remove":
      guard args["session"] as? String == session, !session.isEmpty else { result(nil); return }
      let ids = (args["tokens"] as? [String] ?? []).prefix(128).filter(validToken).map { prefix + session + "-" + $0 }
      center?.removePendingNotificationRequests(withIdentifiers: ids)
      center?.removeDeliveredNotifications(withIdentifiers: ids)
      result(nil)
    case "badge":
      if args["session"] as? String == session, !session.isEmpty {
        setBadge(args["count"] as? Int ?? 0)
      }
      result(nil)
    #if DEBUG
    case "fixture_window":
      guard Bundle.main.bundleIdentifier == "org.p2pchat.nativefixture" else {
        result(FlutterMethodNotImplemented); return
      }
      if args["hide"] as? Bool == true {
        NSLog("MeshLetter native fixture: hide requested, keepRunning=%@", keepRunning ? "true" : "false")
        window?.performClose(nil)
        NSLog("MeshLetter native fixture: hide returned")
      } else { showWindow() }
      result(window?.isVisible == true)
    #endif
    case "clear":
      // Also remove generic notifications left from an earlier app process.
      _ = notificationCenter()
      clear()
      result(nil)
    default:
      result(FlutterMethodNotImplemented)
    }
  }
  func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification, withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void) {
    DispatchQueue.main.async {
      let current = self.prefix + self.session + "-"
      completionHandler(self.enabled && !self.session.isEmpty && notification.request.identifier.hasPrefix(current) ? [.banner, .list, .sound] : [])
    }
  }
  func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse, withCompletionHandler completionHandler: @escaping () -> Void) {
    DispatchQueue.main.async {
      let current = self.prefix + self.session + "-"
      let id = response.notification.request.identifier
      if response.actionIdentifier == UNNotificationDefaultActionIdentifier, !self.session.isEmpty, id.hasPrefix(current) {
        let token = String(id.dropFirst(current.count))
        if self.validToken(token) {
          self.showWindow()
          self.channel.invokeMethod("open", arguments: token)
        }
      }
      center.removeDeliveredNotifications(withIdentifiers: [id])
      completionHandler()
    }
  }
}
