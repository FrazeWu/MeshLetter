import Cocoa
import CoreImage
import ImageIO
import Vision
import FlutterMacOS
import LocalAuthentication
import Security

class MainFlutterWindow: NSWindow {
  override func awakeFromNib() {
    let flutterViewController = FlutterViewController()
    let windowFrame = self.frame
    self.contentViewController = flutterViewController
    self.setFrame(windowFrame, display: true)
    self.minSize = NSSize(width: 720, height: 480)
    self.setContentSize(NSSize(width: 1020, height: 680))
    self.center()

    RegisterGeneratedPlugins(registry: flutterViewController)
    let channel = FlutterMethodChannel(
      name: "org.p2pchat.local-auth", binaryMessenger: flutterViewController.engine.binaryMessenger)
    channel.setMethodCallHandler { call, result in
      if call.method == "available" {
        var error: NSError?
        result(LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: &error))
        return
      }
      guard ["create", "read"].contains(call.method),
            let account = call.arguments as? String,
            let uuid = UUID(uuidString: account),
            uuid.uuidString.lowercased() == account else {
        result(FlutterMethodNotImplemented)
        return
      }
      DispatchQueue.global(qos: .userInitiated).async {
        let value = LocalVaultKeychain.perform(call.method, account: account)
        DispatchQueue.main.async { result(value) }
      }
    }
    let qr = FlutterMethodChannel(
      name: "org.p2pchat.pairing-qr", binaryMessenger: flutterViewController.engine.binaryMessenger)
    qr.setMethodCallHandler { call, result in
      DispatchQueue.global(qos: .userInitiated).async {
        let value: Any
        switch call.method {
        case "encode":
          if let record = call.arguments as? String { value = PairingQR.encode(record) }
          else { value = PairingQR.failure("Invalid pairing record") }
        case "decode":
          if let data = call.arguments as? FlutterStandardTypedData { value = PairingQR.decode(data.data) }
          else { value = PairingQR.failure("Invalid image") }
        default: value = FlutterMethodNotImplemented
        }
        DispatchQueue.main.async { result(value) }
      }
    }
    super.awakeFromNib()
  }
}

// Device-local generic password entry, gated by the OS user-presence ACL.
// Not a WebAuthn Passkey; no server, no iCloud credential sync. If an unsigned
// development build lacks access to the data-protection keychain, fail closed.
private enum LocalVaultKeychain {
  static let service = "org.p2pchat.local-vault.v1"
  static func query(_ account: String) -> [String: Any] {
    [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
      kSecAttrSynchronizable as String: false,
      kSecUseDataProtectionKeychain as String: true
    ]
  }
  static func failure(_ status: OSStatus) -> FlutterError {
    let description = SecCopyErrorMessageString(status, nil) as String? ?? "Keychain operation failed"
    return FlutterError(code: "keychain_\(status)", message: description, details: nil)
  }
  static func read(_ account: String) -> (OSStatus, Data?) {
    let context = LAContext()
    context.touchIDAuthenticationAllowableReuseDuration = 0
    context.localizedReason = "解锁 P2PChat 本地账号"
    var request = query(account)
    request[kSecUseAuthenticationContext as String] = context
    request[kSecReturnData as String] = true
    request[kSecMatchLimit as String] = kSecMatchLimitOne
    var item: CFTypeRef?
    let status = SecItemCopyMatching(request as CFDictionary, &item)
    return (status, item as? Data)
  }
  static func perform(_ method: String, account: String) -> Any {
    if method == "read" {
      let (status, data) = read(account)
      guard status == errSecSuccess, let data = data, data.count == 32 else {
        return failure(status == errSecSuccess ? errSecDecode : status)
      }
      return FlutterStandardTypedData(bytes: data)
    }
    var error: Unmanaged<CFError>?
    guard let acl = SecAccessControlCreateWithFlags(nil,
      kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .userPresence, &error) else {
      return FlutterError(code: "keychain_acl", message: "无法创建系统认证保护的凭据", details: nil)
    }
    var bytes = Data(count: 32)
    let generated = bytes.withUnsafeMutableBytes { buffer in
      SecRandomCopyBytes(kSecRandomDefault, 32, buffer.baseAddress!)
    }
    guard generated == errSecSuccess else { return failure(generated) }
    var insert = query(account)
    insert[kSecAttrAccessControl as String] = acl
    insert[kSecValueData as String] = bytes
    let status = SecItemAdd(insert as CFDictionary, nil)
    guard status == errSecSuccess else { return failure(status) }
    // Verify the exact newly-created item is readable under the user-presence
    // policy before any account key is migrated. Never downgrade the ACL.
    let (readStatus, recovered) = read(account)
    guard readStatus == errSecSuccess, let recovered = recovered, recovered == bytes else {
      _ = SecItemDelete(query(account) as CFDictionary)
      return failure(readStatus == errSecSuccess ? errSecDecode : readStatus)
    }
    return FlutterStandardTypedData(bytes: recovered)
  }
}

// QR is a transport for public signed records, never a password or private key.
private enum PairingQR {
  static let prefix = "p2pchat-record-v1:"
  static func failure(_ message: String) -> FlutterError {
    FlutterError(code:"pairing_qr", message:message, details:nil)
  }
  static func encode(_ record:String) -> Any {
    guard !record.isEmpty, record.utf8.count <= 1900,
          let filter=CIFilter(name:"CIQRCodeGenerator") else {return failure("Record exceeds QR capacity; use signed file")}
    filter.setValue(Data((prefix+record).utf8),forKey:"inputMessage")
    filter.setValue("M",forKey:"inputCorrectionLevel")
    guard let code=filter.outputImage else {return failure("Cannot encode QR")}
    let white=CIImage(color:.white).cropped(to:code.extent.insetBy(dx:-4,dy:-4))
    let image=code.composited(over:white).transformed(by:CGAffineTransform(scaleX:6,y:6))
    guard let cg=CIContext().createCGImage(image,from:image.extent),
          let png=NSBitmapImageRep(cgImage:cg).representation(using:.png,properties:[:]) else {return failure("Cannot render QR")}
    return FlutterStandardTypedData(bytes:png)
  }
  static func decode(_ data:Data) -> Any {
    guard !data.isEmpty,data.count<=8*1024*1024,
          let source=CGImageSourceCreateWithData(data as CFData,nil),
          let props=CGImageSourceCopyPropertiesAtIndex(source,0,nil) as? [CFString:Any],
          let width=props[kCGImagePropertyPixelWidth] as? Int,
          let height=props[kCGImagePropertyPixelHeight] as? Int,
          width>0,height>0,width<=4096,height<=4096,
          let image=CGImageSourceCreateImageAtIndex(source,0,nil) else {return failure("Unsupported or oversized QR image")}
    let request=VNDetectBarcodesRequest()
    request.symbologies=[.qr]
    do {try VNImageRequestHandler(cgImage:image,options:[:]).perform([request])}
    catch {return failure("Cannot recognize QR image")}
    guard let codes=request.results,codes.count==1,
          let value=codes[0].payloadStringValue,value.hasPrefix(prefix) else {return failure("Require exactly one P2PChat QR record")}
    let record=String(value.dropFirst(prefix.count))
    guard !record.isEmpty,record.utf8.count<=1900 else {return failure("Invalid QR record size")}
    return record
  }
}
