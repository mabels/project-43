import AVFoundation
import CoreNFC
import Flutter
import Foundation
import UIKit

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  private var nfcBridge: NfcCardBridge?
  private var qrBridge: QrScannerBridge?

  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
    let messenger = engineBridge.applicationRegistrar.messenger()
    nfcBridge = NfcCardBridge.register(with: messenger)
    qrBridge = QrScannerBridge.register(with: messenger)
  }
}

/// Bridges iOS CoreNFC ISO 7816 tag sessions to Flutter via MethodChannel("p43/nfc_card").
@objc final class NfcCardBridge: NSObject, NFCTagReaderSessionDelegate {
  private var session: NFCTagReaderSession?
  private var activeTag: NFCISO7816Tag?
  private var connectResult: FlutterResult?

  static func register(with messenger: FlutterBinaryMessenger) -> NfcCardBridge {
    let bridge = NfcCardBridge()
    let channel = FlutterMethodChannel(name: "p43/nfc_card", binaryMessenger: messenger)
    channel.setMethodCallHandler { [weak bridge] call, result in
      bridge?.handle(call, result: result)
    }
    return bridge
  }

  private func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    switch call.method {
    case "isAvailable":
      result(NFCTagReaderSession.readingAvailable)

    case "connect":
      guard NFCTagReaderSession.readingAvailable else {
        result(
          FlutterError(
            code: "NFC_UNAVAILABLE",
            message: "NFC is not available on this device",
            details: nil
          ))
        return
      }
      let args = call.arguments as? [String: Any]
      let alertMessage =
        (args?["message"] as? String) ?? "Hold your YubiKey near the top of iPhone"
      self.connectResult = result
      self.activeTag = nil
      let s = NFCTagReaderSession(pollingOption: [.iso14443], delegate: self, queue: nil)
      s?.alertMessage = alertMessage
      self.session = s
      s?.begin()

    case "transceive":
      guard let tag = self.activeTag else {
        result(FlutterError(code: "NO_TAG", message: "No active NFC ISO 7816 tag", details: nil))
        return
      }
      guard let args = call.arguments as? [String: Any],
        let typed = args["apdu"] as? FlutterStandardTypedData,
        let apdu = NFCISO7816APDU(data: typed.data)
      else {
        result(FlutterError(code: "BAD_APDU", message: "Invalid APDU bytes", details: nil))
        return
      }
      tag.sendCommand(apdu: apdu) { data, sw1, sw2, error in
        if let error = error {
          result(FlutterError(code: "NFC_IO", message: error.localizedDescription, details: nil))
          return
        }
        var resp = Data(data)
        resp.append(sw1)
        resp.append(sw2)
        result(FlutterStandardTypedData(bytes: resp))
      }

    case "close":
      let args = call.arguments as? [String: Any]
      if let errMsg = args?["error"] as? String, !errMsg.isEmpty {
        self.session?.invalidate(errorMessage: errMsg)
      } else {
        if let msg = args?["message"] as? String, !msg.isEmpty {
          self.session?.alertMessage = msg
        }
        self.session?.invalidate()
      }
      self.activeTag = nil
      self.session = nil
      result(nil)

    default:
      result(FlutterMethodNotImplemented)
    }
  }

  // MARK: - NFCTagReaderSessionDelegate

  func tagReaderSessionDidBecomeActive(_ session: NFCTagReaderSession) {}

  func tagReaderSession(_ session: NFCTagReaderSession, didInvalidateWithError error: Error) {
    self.activeTag = nil
    self.session = nil
    if let cb = self.connectResult {
      self.connectResult = nil
      cb(FlutterError(code: "NFC_CANCELLED", message: error.localizedDescription, details: nil))
    }
  }

  func tagReaderSession(_ session: NFCTagReaderSession, didDetect tags: [NFCTag]) {
    guard let first = tags.first else { return }
    if case let .iso7816(isoTag) = first {
      session.connect(to: first) { [weak self] error in
        guard let self = self else { return }
        if let error = error {
          session.invalidate(errorMessage: "Failed to connect to YubiKey")
          if let cb = self.connectResult {
            self.connectResult = nil
            cb(FlutterError(code: "NFC_CONNECT", message: error.localizedDescription, details: nil))
          }
          return
        }
        self.activeTag = isoTag
        if let cb = self.connectResult {
          self.connectResult = nil
          cb(true)
        }
      }
    } else {
      session.invalidate(errorMessage: "Unsupported NFC tag — please tap a YubiKey")
    }
  }
}

/// Bridges native iOS AVFoundation QR code scanning to Flutter via MethodChannel("p43/qr_scanner").
@objc final class QrScannerBridge: NSObject {
  static func register(with messenger: FlutterBinaryMessenger) -> QrScannerBridge {
    let bridge = QrScannerBridge()
    let channel = FlutterMethodChannel(name: "p43/qr_scanner", binaryMessenger: messenger)
    channel.setMethodCallHandler { [weak bridge] call, result in
      bridge?.handle(call, result: result)
    }
    return bridge
  }

  private func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    guard call.method == "scan" else {
      result(FlutterMethodNotImplemented)
      return
    }
    let args = call.arguments as? [String: Any]
    let title = (args?["title"] as? String) ?? "Scan QR Code"

    DispatchQueue.main.async {
      guard let presenter = self.topViewController() else {
        result(FlutterError(code: "NO_VC", message: "No active view controller", details: nil))
        return
      }
      let scannerVC = QrScannerViewController(titleText: title) { scanned, errorMsg in
        if let errorMsg = errorMsg {
          result(FlutterError(code: "QR_SCAN_ERROR", message: errorMsg, details: nil))
        } else {
          result(scanned)
        }
      }
      scannerVC.modalPresentationStyle = .fullScreen
      presenter.present(scannerVC, animated: true)
    }
  }

  private func topViewController() -> UIViewController? {
    let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
    let keyWindow = scenes.flatMap { $0.windows }.first { $0.isKeyWindow }
    var top = keyWindow?.rootViewController
    while let presented = top?.presentedViewController {
      top = presented
    }
    return top
  }
}

/// Full-screen native AVFoundation QR scanner with cancel button and torch toggle.
private final class QrScannerViewController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
  private let titleText: String
  private let onFinish: (String?, String?) -> Void
  private var captureSession: AVCaptureSession?
  private var previewLayer: AVCaptureVideoPreviewLayer?
  private var finished = false
  private var torchOn = false

  init(titleText: String, onFinish: @escaping (String?, String?) -> Void) {
    self.titleText = titleText
    self.onFinish = onFinish
    super.init(nibName: nil, bundle: nil)
  }

  required init?(coder: NSCoder) {
    fatalError("init(coder:) has not been implemented")
  }

  override func viewDidLoad() {
    super.viewDidLoad()
    view.backgroundColor = .black
    setupCamera()
    setupOverlay()
  }

  override func viewDidLayoutSubviews() {
    super.viewDidLayoutSubviews()
    previewLayer?.frame = view.layer.bounds
  }

  override func viewWillDisappear(_ animated: Bool) {
    super.viewWillDisappear(animated)
    stopSession()
  }

  private func setupCamera() {
    let session = AVCaptureSession()
    guard let device = AVCaptureDevice.default(for: .video) else {
      finish(scanned: nil, error: "No camera available on this device")
      return
    }
    do {
      let input = try AVCaptureDeviceInput(device: device)
      guard session.canAddInput(input) else {
        finish(scanned: nil, error: "Could not attach camera input")
        return
      }
      session.addInput(input)

      let output = AVCaptureMetadataOutput()
      guard session.canAddOutput(output) else {
        finish(scanned: nil, error: "Could not attach QR metadata output")
        return
      }
      session.addOutput(output)
      output.setMetadataObjectsDelegate(self, queue: DispatchQueue.main)
      output.metadataObjectTypes = [.qr]

      let preview = AVCaptureVideoPreviewLayer(session: session)
      preview.videoGravity = .resizeAspectFill
      preview.frame = view.layer.bounds
      view.layer.addSublayer(preview)
      previewLayer = preview
      captureSession = session

      DispatchQueue.global(qos: .userInitiated).async {
        session.startRunning()
      }
    } catch {
      finish(scanned: nil, error: "Camera error: \(error.localizedDescription)")
    }
  }

  private func setupOverlay() {
    let topBar = UIView()
    topBar.backgroundColor = UIColor.black.withAlphaComponent(0.65)
    topBar.translatesAutoresizingMaskIntoConstraints = false
    view.addSubview(topBar)

    let cancelBtn = UIButton(type: .system)
    cancelBtn.setTitle("Cancel", for: .normal)
    cancelBtn.setTitleColor(.white, for: .normal)
    cancelBtn.titleLabel?.font = .systemFont(ofSize: 16, weight: .medium)
    cancelBtn.translatesAutoresizingMaskIntoConstraints = false
    cancelBtn.addTarget(self, action: #selector(cancelTapped), for: .touchUpInside)
    topBar.addSubview(cancelBtn)

    let titleLabel = UILabel()
    titleLabel.text = titleText
    titleLabel.textColor = .white
    titleLabel.font = .systemFont(ofSize: 16, weight: .semibold)
    titleLabel.translatesAutoresizingMaskIntoConstraints = false
    topBar.addSubview(titleLabel)

    let torchBtn = UIButton(type: .system)
    torchBtn.setTitle("Flash", for: .normal)
    torchBtn.setTitleColor(.white, for: .normal)
    torchBtn.titleLabel?.font = .systemFont(ofSize: 16, weight: .medium)
    torchBtn.translatesAutoresizingMaskIntoConstraints = false
    torchBtn.addTarget(self, action: #selector(torchTapped), for: .touchUpInside)
    topBar.addSubview(torchBtn)

    let reticle = UIView()
    reticle.layer.borderColor = UIColor.systemBlue.cgColor
    reticle.layer.borderWidth = 2.5
    reticle.layer.cornerRadius = 12
    reticle.isUserInteractionEnabled = false
    reticle.translatesAutoresizingMaskIntoConstraints = false
    view.addSubview(reticle)

    let hintLabel = UILabel()
    hintLabel.text = "Point the camera at the QR code"
    hintLabel.textColor = .white
    hintLabel.font = .systemFont(ofSize: 14, weight: .medium)
    hintLabel.textAlignment = .center
    hintLabel.translatesAutoresizingMaskIntoConstraints = false
    view.addSubview(hintLabel)

    NSLayoutConstraint.activate([
      topBar.topAnchor.constraint(equalTo: view.topAnchor),
      topBar.leadingAnchor.constraint(equalTo: view.leadingAnchor),
      topBar.trailingAnchor.constraint(equalTo: view.trailingAnchor),
      topBar.bottomAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor, constant: 52),

      cancelBtn.leadingAnchor.constraint(equalTo: topBar.leadingAnchor, constant: 16),
      cancelBtn.bottomAnchor.constraint(equalTo: topBar.bottomAnchor, constant: -12),

      titleLabel.centerXAnchor.constraint(equalTo: topBar.centerXAnchor),
      titleLabel.centerYAnchor.constraint(equalTo: cancelBtn.centerYAnchor),

      torchBtn.trailingAnchor.constraint(equalTo: topBar.trailingAnchor, constant: -16),
      torchBtn.centerYAnchor.constraint(equalTo: cancelBtn.centerYAnchor),

      reticle.centerXAnchor.constraint(equalTo: view.centerXAnchor),
      reticle.centerYAnchor.constraint(equalTo: view.centerYAnchor),
      reticle.widthAnchor.constraint(equalToConstant: 240),
      reticle.heightAnchor.constraint(equalToConstant: 240),

      hintLabel.topAnchor.constraint(equalTo: reticle.bottomAnchor, constant: 24),
      hintLabel.centerXAnchor.constraint(equalTo: view.centerXAnchor),
    ])
  }

  @objc private func cancelTapped() {
    finish(scanned: nil, error: nil)
  }

  @objc private func torchTapped() {
    guard let device = AVCaptureDevice.default(for: .video), device.hasTorch else { return }
    do {
      try device.lockForConfiguration()
      torchOn.toggle()
      device.torchMode = torchOn ? .on : .off
      device.unlockForConfiguration()
    } catch {
      // Ignore torch errors
    }
  }

  func metadataOutput(
    _ output: AVCaptureMetadataOutput,
    didOutput metadataObjects: [AVMetadataObject],
    from connection: AVCaptureConnection
  ) {
    guard !finished else { return }
    for obj in metadataObjects {
      if let readable = obj as? AVMetadataMachineReadableCodeObject,
         let value = readable.stringValue?.trimmingCharacters(in: .whitespacesAndNewlines),
         !value.isEmpty {
        finish(scanned: value, error: nil)
        return
      }
    }
  }

  private func stopSession() {
    if let session = captureSession, session.isRunning {
      DispatchQueue.global(qos: .userInitiated).async {
        session.stopRunning()
      }
    }
  }

  private func finish(scanned: String?, error: String?) {
    guard !finished else { return }
    finished = true
    stopSession()
    dismiss(animated: true) { [onFinish] in
      onFinish(scanned, error)
    }
  }
}
