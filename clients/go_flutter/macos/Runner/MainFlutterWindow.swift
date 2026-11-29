import Cocoa
import FlutterMacOS

class MainFlutterWindow: NSWindow {
  private var attention: MeshLetterAttention?
  var retainsBackgroundSession: Bool { attention?.keepRunning == true }

  override func performClose(_ sender: Any?) {
    if retainsBackgroundSession {
      orderOut(sender)
      return
    }
    super.performClose(sender)
  }

  override func close() {
    if retainsBackgroundSession {
      orderOut(nil)
      return
    }
    super.close()
  }

  override func awakeFromNib() {
    let flutterViewController = FlutterViewController()
    let windowFrame = self.frame
    self.contentViewController = flutterViewController
    self.setFrame(windowFrame, display: true)
    self.contentMinSize = NSSize(width: 400, height: 500)
    if let visible = self.screen?.visibleFrame ?? NSScreen.main?.visibleFrame {
      let width = min(1140, max(400, visible.width - 48))
      let height = min(780, max(500, visible.height - 48))
      self.setContentSize(NSSize(width: width, height: height))
      self.center()
    }

    RegisterGeneratedPlugins(registry: flutterViewController)
    attention = MeshLetterAttention(window: self, messenger: flutterViewController.engine.binaryMessenger)

    super.awakeFromNib()
  }
}
