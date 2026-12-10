import Cocoa
import FlutterMacOS
import LocalAuthentication
import LocalAuthenticationEmbeddedUI

class TouchIdHudPanel: NSPanel {
  var onCancel: (() -> Void)?
  var onApprove: (() -> Void)?

  override var canBecomeKey: Bool {
    return true
  }

  override func cancelOperation(_ sender: Any?) {
    onCancel?()
  }

  override func keyDown(with event: NSEvent) {
    if event.keyCode == 53 { // ESC key
      onCancel?()
    } else if event.keyCode == 36 || event.keyCode == 76 { // Return / Enter
      if let onApprove = onApprove {
        onApprove()
      } else {
        super.keyDown(with: event)
      }
    } else {
      super.keyDown(with: event)
    }
  }

  @objc func skipPressed(_ sender: Any?) {
    onCancel?()
  }

  @objc func approvePressed(_ sender: Any?) {
    onApprove?()
  }
}

class TouchPromptPanel: NSPanel {
  var onSkip: (() -> Void)?

  override var canBecomeKey: Bool {
    return true
  }

  override func cancelOperation(_ sender: Any?) {
    onSkip?()
  }

  override func keyDown(with event: NSEvent) {
    if event.keyCode == 53 { // ESC key
      onSkip?()
    } else {
      super.keyDown(with: event)
    }
  }

  @objc func skipPressed(_ sender: Any?) {
    onSkip?()
  }
}

class MainFlutterWindow: NSWindow {
  private var currentAuthContext: LAContext?
  /// Completion of the passkey prompt on screen, if any (see showFidoPrompt).
  private var pendingFidoFinish: ((Bool) -> Void)?
  private var authPanel: TouchIdHudPanel?
  private var touchPanel: TouchIdHudPanel?
  /// Biometric HUD kept open after a successful unlock so the same panel can
  /// continue into the YubiKey touch phase (combined approval).
  private var heldSignPanel: TouchIdHudPanel?
  private var previousFrontmostApp: NSRunningApplication?
  private var isAuthenticating: Bool = false

  override func awakeFromNib() {
    let flutterViewController = FlutterViewController()
    let windowFrame = self.frame
    self.contentViewController = flutterViewController
    self.setFrame(windowFrame, display: true)

    RegisterGeneratedPlugins(registry: flutterViewController)

    setupNativeTouchIdChannel(controller: flutterViewController)

    super.awakeFromNib()
  }

  private func setupNativeTouchIdChannel(controller: FlutterViewController) {
    let channel = FlutterMethodChannel(
      name: "p43/native_touch_id",
      binaryMessenger: controller.engine.binaryMessenger
    )

    channel.setMethodCallHandler { [weak self, weak controller] (call: FlutterMethodCall, result: @escaping FlutterResult) in
      guard let self = self, let _ = controller else {
        result(FlutterError(code: "UNAVAILABLE", message: "Window closed", details: nil))
        return
      }

      switch call.method {
      case "isAvailable":
        let context = LAContext()
        var error: NSError?
        let canEvaluate = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
        result(canEvaluate)

      case "bringToFrontAndSavePrevious":
        if self.previousFrontmostApp == nil,
           let frontApp = NSWorkspace.shared.frontmostApplication,
           frontApp.bundleIdentifier != Bundle.main.bundleIdentifier {
          self.previousFrontmostApp = frontApp
        }
        result(nil)

      case "restorePreviousApp":
        let prevApp = self.previousFrontmostApp
        self.previousFrontmostApp = nil

        if let app = prevApp {
          if #available(macOS 14.0, *) {
            NSApp.yieldActivation(to: app)
            app.activate()
          } else {
            app.activate(options: .activateIgnoringOtherApps)
          }
        }
        result(nil)

      case "showTouchPrompt":
        let args = call.arguments as? [String: Any]
        let reason = args?["reason"] as? String ?? "Approve SSH sign request"
        let card = args?["card"] as? String
        let phase = args?["phase"] as? String ?? "touch"
        self.showTouchPrompt(
          reason: reason,
          card: card,
          phase: phase,
          channel: channel
        )
        result(nil)

      case "hideTouchPrompt":
        self.hideTouchPrompt()
        result(nil)

      case "showFidoPrompt":
        let args = call.arguments as? [String: Any]
        let title = args?["title"] as? String ?? "Passkey request"
        let description = args?["description"] as? String ?? ""
        let rpId = args?["rpId"] as? String ?? ""
        let deviceLabel = args?["deviceLabel"] as? String ?? ""
        self.showFidoPrompt(
          title: title,
          description: description,
          rpId: rpId,
          deviceLabel: deviceLabel,
          result: result
        )

      case "authenticate":
        guard !self.isAuthenticating else {
          result(FlutterError(code: "BUSY", message: "Biometric authentication already in progress", details: nil))
          return
        }

        guard let args = call.arguments as? [String: Any],
              let reason = args["reason"] as? String else {
          result(FlutterError(code: "INVALID_ARGS", message: "Missing reason", details: nil))
          return
        }

        // When `hold` is true, keep the HUD open after a successful unlock so
        // the same panel can continue into the YubiKey touch phase.
        let hold = (args["hold"] as? Bool) ?? false

        self.isAuthenticating = true

        // Capture previous frontmost app if not already recorded
        if self.previousFrontmostApp == nil,
           let frontApp = NSWorkspace.shared.frontmostApplication,
           frontApp.bundleIdentifier != Bundle.main.bundleIdentifier {
          self.previousFrontmostApp = frontApp
        }

        let context = LAContext()
        context.localizedFallbackTitle = "" // Hides fallback password button
        self.currentAuthContext = context

        // Get main screen and calculate horizontal card: 330 x 84 pt centered on screen
        guard let screen = NSScreen.main ?? self.screen else {
          result(false)
          return
        }

        let cardWidth: CGFloat = 330.0
        let cardHeight: CGFloat = 84.0
        let originX = round(screen.visibleFrame.midX - (cardWidth / 2.0))
        let originY = round(screen.visibleFrame.midY - (cardHeight / 2.0))
        let windowRect = NSRect(x: originX, y: originY, width: cardWidth, height: cardHeight)

        // Create sleek floating HUD card panel
        let panel = TouchIdHudPanel(
          contentRect: windowRect,
          styleMask: [.borderless, .nonactivatingPanel],
          backing: .buffered,
          defer: false
        )
        panel.isFloatingPanel = true
        panel.level = .floating
        panel.backgroundColor = .clear
        panel.isOpaque = false
        panel.hasShadow = true

        let visualEffect = NSVisualEffectView(frame: NSRect(origin: .zero, size: windowRect.size))
        visualEffect.material = .hudWindow
        visualEffect.state = .active
        visualEffect.wantsLayer = true
        visualEffect.layer?.cornerRadius = 18
        visualEffect.layer?.masksToBounds = true
        visualEffect.layer?.borderWidth = 0.5
        visualEffect.layer?.borderColor = NSColor.white.withAlphaComponent(0.15).cgColor
        panel.contentView = visualEffect

        // 1. Left: App Icon (44x44, squircle rounded corners)
        let appIconView = NSImageView()
        appIconView.translatesAutoresizingMaskIntoConstraints = false
        let icon = NSImage(named: NSImage.applicationIconName) ?? NSWorkspace.shared.icon(forFile: Bundle.main.bundlePath)
        appIconView.image = icon
        appIconView.imageScaling = .scaleProportionallyUpOrDown
        appIconView.wantsLayer = true
        appIconView.layer?.cornerRadius = 10
        appIconView.layer?.masksToBounds = true

        // 2. Middle: Title + Subtitle
        let titleLabel = NSTextField(labelWithString: "p43")
        titleLabel.translatesAutoresizingMaskIntoConstraints = false
        titleLabel.font = NSFont.systemFont(ofSize: 15, weight: .bold)
        titleLabel.textColor = .labelColor

        let displayReason = reason.replacingOccurrences(of: "p43 ", with: "")
        let reasonLabel = NSTextField(labelWithString: displayReason)
        reasonLabel.translatesAutoresizingMaskIntoConstraints = false
        reasonLabel.font = NSFont.systemFont(ofSize: 12, weight: .regular)
        reasonLabel.textColor = .secondaryLabelColor
        reasonLabel.lineBreakMode = .byTruncatingTail
        reasonLabel.maximumNumberOfLines = 1

        let textStack = NSStackView(views: [titleLabel, reasonLabel])
        textStack.orientation = .vertical
        textStack.alignment = .leading
        textStack.spacing = 2
        textStack.translatesAutoresizingMaskIntoConstraints = false
        textStack.setContentHuggingPriority(.defaultLow, for: .horizontal)

        // 3. Right: Apple's native LAAuthenticationView Touch ID control
        let authView = LAAuthenticationView(context: context)
        authView.translatesAutoresizingMaskIntoConstraints = false

        // Horizontal card layout: [AppIcon]  [Text Stack]  [Touch ID Glyph]
        let cardStack = NSStackView(views: [appIconView, textStack, authView])
        cardStack.orientation = .horizontal
        cardStack.alignment = .centerY
        cardStack.spacing = 16
        cardStack.translatesAutoresizingMaskIntoConstraints = false
        visualEffect.addSubview(cardStack)

        NSLayoutConstraint.activate([
          appIconView.widthAnchor.constraint(equalToConstant: 44),
          appIconView.heightAnchor.constraint(equalToConstant: 44),
          cardStack.leadingAnchor.constraint(equalTo: visualEffect.leadingAnchor, constant: 18),
          cardStack.trailingAnchor.constraint(equalTo: visualEffect.trailingAnchor, constant: -18),
          cardStack.centerYAnchor.constraint(equalTo: visualEffect.centerYAnchor),
        ])

        weak let weakSelf = self
        var finished = false
        let finishAuth = { (success: Bool) in
          guard !finished else { return }
          finished = true
          self.isAuthenticating = false
          self.currentAuthContext = nil

          if success && hold {
            // Keep this exact panel open for the YubiKey phase. Flutter calls
            // showTouchPrompt(), which reuses it; the panel closes only when
            // the touch finishes (or Skip/Escape is pressed).
            self.authPanel = nil
            self.heldSignPanel = panel
            panel.onCancel = {
              weakSelf?.hideTouchPrompt()
              channel.invokeMethod("touchPromptSkipped", arguments: nil)
            }
            result(true)
            return
          }

          panel.close()
          self.authPanel = nil

          if let prevApp = self.previousFrontmostApp {
            self.previousFrontmostApp = nil
            if #available(macOS 14.0, *) {
              NSApp.yieldActivation(to: prevApp)
              prevApp.activate()
            } else {
              prevApp.activate(options: .activateIgnoringOtherApps)
            }
          }

          result(success)
        }

        panel.onCancel = {
          context.invalidate()
          DispatchQueue.main.async {
            finishAuth(false)
          }
        }

        self.authPanel?.close()
        self.authPanel = panel
        panel.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)

        context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { success, _ in
          DispatchQueue.main.async {
            finishAuth(success)
          }
        }

      default:
        result(FlutterMethodNotImplemented)
      }
    }
  }

  // MARK: - YubiKey touch prompt (native floating HUD, like Touch ID)

  private func hideTouchPrompt() {
    // A passkey prompt being replaced or dismissed still owes Dart an answer;
    // resolve it as denied so the request doesn't hang until the agent's
    // timeout. Clear it first: `finish` calls back into this function.
    if let pending = pendingFidoFinish {
      pendingFidoFinish = nil
      pending(false)
    }
    touchPanel?.close()
    touchPanel = nil
    heldSignPanel?.close()
    heldSignPanel = nil
  }

  private func showTouchPrompt(
    reason: String,
    card: String?,
    phase: String,
    channel: FlutterMethodChannel
  ) {
    guard let screen = NSScreen.main ?? self.screen else { return }

    let cardWidth: CGFloat = 420
    let cardHeight: CGFloat = 132
    let originX = round(screen.visibleFrame.midX - (cardWidth / 2.0))
    let originY = round(screen.visibleFrame.midY - (cardHeight / 2.0))
    let rect = NSRect(x: originX, y: originY, width: cardWidth, height: cardHeight)

    // Reuse the biometric HUD if it was held open after a successful unlock,
    // so the combined flow stays in one panel and closes only when both the
    // unlock and the touch are done (or the user skips).
    let panel: TouchIdHudPanel
    if let held = heldSignPanel {
      heldSignPanel = nil
      panel = held
      panel.setFrame(rect, display: true)
    } else if let existing = touchPanel {
      // Advance the same panel from "connect" to "touch".
      panel = existing
      panel.setFrame(rect, display: true)
    } else {
      hideTouchPrompt()
      let created = TouchIdHudPanel(
        contentRect: rect,
        styleMask: [.borderless, .nonactivatingPanel],
        backing: .buffered,
        defer: false
      )
      created.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
      panel = created
    }
    panel.isFloatingPanel = true
    panel.level = .floating
    panel.backgroundColor = .clear
    panel.isOpaque = false
    panel.hasShadow = true

    let effect = NSVisualEffectView(frame: NSRect(origin: .zero, size: rect.size))
    effect.material = .hudWindow
    effect.state = .active
    effect.wantsLayer = true
    effect.layer?.cornerRadius = 18
    effect.layer?.masksToBounds = true
    effect.layer?.borderWidth = 0.5
    effect.layer?.borderColor = NSColor.white.withAlphaComponent(0.15).cgColor
    panel.contentView = effect

    // Top row: app icon · p43 / reason · fingerprint glyph
    let iconView = NSImageView()
    iconView.image = NSImage(named: NSImage.applicationIconName)
      ?? NSWorkspace.shared.icon(forFile: Bundle.main.bundlePath)
    iconView.imageScaling = .scaleProportionallyUpOrDown
    iconView.wantsLayer = true
    iconView.layer?.cornerRadius = 9
    iconView.layer?.masksToBounds = true
    iconView.translatesAutoresizingMaskIntoConstraints = false
    iconView.widthAnchor.constraint(equalToConstant: 38).isActive = true
    iconView.heightAnchor.constraint(equalToConstant: 38).isActive = true

    let titleLabel = NSTextField(labelWithString: "p43")
    titleLabel.font = NSFont.systemFont(ofSize: 15, weight: .bold)
    titleLabel.textColor = .labelColor

    let reasonLabel = NSTextField(labelWithString: reason)
    reasonLabel.font = NSFont.systemFont(ofSize: 12, weight: .regular)
    reasonLabel.textColor = .secondaryLabelColor
    reasonLabel.lineBreakMode = .byTruncatingTail
    reasonLabel.maximumNumberOfLines = 1

    let textStack = NSStackView(views: [titleLabel, reasonLabel])
    textStack.orientation = .vertical
    textStack.alignment = .leading
    textStack.spacing = 2
    textStack.setContentHuggingPriority(.defaultLow, for: .horizontal)

    if let card, !card.isEmpty {
      let cardLabel = NSTextField(labelWithString: card)
      cardLabel.font = NSFont.monospacedSystemFont(ofSize: 11, weight: .regular)
      cardLabel.textColor = .tertiaryLabelColor
      cardLabel.lineBreakMode = .byTruncatingMiddle
      cardLabel.maximumNumberOfLines = 1
      textStack.addArrangedSubview(cardLabel)
    }

    let glyphView = NSImageView()
    if let symbol = NSImage(systemSymbolName: "touchid", accessibilityDescription: nil) {
      glyphView.image = symbol
      glyphView.contentTintColor = .systemBlue
    }
    glyphView.translatesAutoresizingMaskIntoConstraints = false
    glyphView.widthAnchor.constraint(equalToConstant: 38).isActive = true
    glyphView.heightAnchor.constraint(equalToConstant: 38).isActive = true

    let topRow = NSStackView(views: [iconView, textStack, glyphView])
    topRow.orientation = .horizontal
    topRow.alignment = .centerY
    topRow.spacing = 12

    // Bottom row: spinner · instruction · Skip
    let spinner = NSProgressIndicator()
    spinner.style = .spinning
    spinner.controlSize = .small
    spinner.translatesAutoresizingMaskIntoConstraints = false
    spinner.widthAnchor.constraint(equalToConstant: 16).isActive = true
    spinner.heightAnchor.constraint(equalToConstant: 16).isActive = true
    spinner.startAnimation(nil)

    let instructionText: String
    switch phase {
    case "connect":
      instructionText = "Connect the YubiKey to continue."
    case "preparing":
      instructionText = "Preparing to sign…"
    case "wrong":
      instructionText = "This is not the requested YubiKey. Insert the requested one."
    default:
      instructionText = "Press the button on your YubiKey to approve."
    }
    let instruction = NSTextField(labelWithString: instructionText)
    instruction.font = NSFont.systemFont(ofSize: 12)
    instruction.textColor = .secondaryLabelColor
    instruction.lineBreakMode = .byWordWrapping
    instruction.maximumNumberOfLines = 2
    instruction.setContentHuggingPriority(.defaultLow, for: .horizontal)

    let skipButton = NSButton(
      title: "Skip",
      target: panel,
      action: #selector(TouchIdHudPanel.skipPressed(_:))
    )
    skipButton.isBordered = false
    skipButton.contentTintColor = .linkColor
    skipButton.font = NSFont.systemFont(ofSize: 13, weight: .medium)
    skipButton.translatesAutoresizingMaskIntoConstraints = false

    let bottomRow = NSStackView(views: [spinner, instruction, skipButton])
    bottomRow.orientation = .horizontal
    bottomRow.alignment = .centerY
    bottomRow.spacing = 8

    let mainStack = NSStackView(views: [topRow, bottomRow])
    mainStack.orientation = .vertical
    mainStack.alignment = .leading
    mainStack.spacing = 14
    mainStack.translatesAutoresizingMaskIntoConstraints = false
    effect.addSubview(mainStack)

    NSLayoutConstraint.activate([
      mainStack.leadingAnchor.constraint(equalTo: effect.leadingAnchor, constant: 18),
      mainStack.trailingAnchor.constraint(equalTo: effect.trailingAnchor, constant: -18),
      mainStack.centerYAnchor.constraint(equalTo: effect.centerYAnchor),
      topRow.widthAnchor.constraint(equalTo: mainStack.widthAnchor),
      bottomRow.widthAnchor.constraint(equalTo: mainStack.widthAnchor),
    ])

    panel.onCancel = { [weak self] in
      self?.hideTouchPrompt()
      channel.invokeMethod("touchPromptSkipped", arguments: nil)
    }

    self.touchPanel = panel
    panel.makeKeyAndOrderFront(nil)
    NSApp.activate(ignoringOtherApps: true)
  }

  // MARK: - Passkey (FIDO2) approval prompt (native floating HUD)

  private func showFidoPrompt(
    title: String,
    description: String,
    rpId: String,
    deviceLabel: String,
    result: @escaping FlutterResult
  ) {
    guard let screen = NSScreen.main ?? self.screen else {
      result(false)
      return
    }

    if self.previousFrontmostApp == nil,
       let frontApp = NSWorkspace.shared.frontmostApplication,
       frontApp.bundleIdentifier != Bundle.main.bundleIdentifier {
      self.previousFrontmostApp = frontApp
    }

    hideTouchPrompt()

    let cardWidth: CGFloat = 400
    let cardHeight: CGFloat = 148
    let originX = round(screen.visibleFrame.midX - (cardWidth / 2.0))
    let originY = round(screen.visibleFrame.midY - (cardHeight / 2.0))
    let rect = NSRect(x: originX, y: originY, width: cardWidth, height: cardHeight)

    let panel = TouchIdHudPanel(
      contentRect: rect,
      styleMask: [.borderless, .nonactivatingPanel],
      backing: .buffered,
      defer: false
    )
    panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
    panel.isFloatingPanel = true
    panel.level = .floating
    panel.backgroundColor = .clear
    panel.isOpaque = false
    panel.hasShadow = true

    let effect = NSVisualEffectView(frame: NSRect(origin: .zero, size: rect.size))
    effect.material = .hudWindow
    effect.state = .active
    effect.wantsLayer = true
    effect.layer?.cornerRadius = 18
    effect.layer?.masksToBounds = true
    effect.layer?.borderWidth = 0.5
    effect.layer?.borderColor = NSColor.white.withAlphaComponent(0.15).cgColor
    panel.contentView = effect

    let iconView = NSImageView()
    iconView.image = NSImage(named: NSImage.applicationIconName)
      ?? NSWorkspace.shared.icon(forFile: Bundle.main.bundlePath)
    iconView.imageScaling = .scaleProportionallyUpOrDown
    iconView.wantsLayer = true
    iconView.layer?.cornerRadius = 9
    iconView.layer?.masksToBounds = true
    iconView.translatesAutoresizingMaskIntoConstraints = false
    iconView.widthAnchor.constraint(equalToConstant: 38).isActive = true
    iconView.heightAnchor.constraint(equalToConstant: 38).isActive = true

    let titleLabel = NSTextField(labelWithString: title)
    titleLabel.font = NSFont.systemFont(ofSize: 15, weight: .bold)
    titleLabel.textColor = .labelColor

    let descLabel = NSTextField(labelWithString: description)
    descLabel.font = NSFont.systemFont(ofSize: 13, weight: .regular)
    descLabel.textColor = .secondaryLabelColor
    descLabel.lineBreakMode = .byTruncatingTail
    descLabel.maximumNumberOfLines = 1

    let textStack = NSStackView(views: [titleLabel, descLabel])
    textStack.orientation = .vertical
    textStack.alignment = .leading
    textStack.spacing = 2
    textStack.setContentHuggingPriority(.defaultLow, for: .horizontal)

    var metaParts: [String] = []
    if !rpId.isEmpty { metaParts.append("RP: \(rpId)") }
    if !deviceLabel.isEmpty { metaParts.append("From: \(deviceLabel)") }
    if !metaParts.isEmpty {
      let metaLabel = NSTextField(labelWithString: metaParts.joined(separator: "  ·  "))
      metaLabel.font = NSFont.monospacedSystemFont(ofSize: 11, weight: .regular)
      metaLabel.textColor = .tertiaryLabelColor
      metaLabel.lineBreakMode = .byTruncatingMiddle
      metaLabel.maximumNumberOfLines = 1
      textStack.addArrangedSubview(metaLabel)
    }

    let glyphView = NSImageView()
    if let symbol = NSImage(systemSymbolName: "person.badge.key.fill", accessibilityDescription: nil)
      ?? NSImage(systemSymbolName: "key.fill", accessibilityDescription: nil) {
      glyphView.image = symbol
      glyphView.contentTintColor = .systemBlue
    }
    glyphView.translatesAutoresizingMaskIntoConstraints = false
    glyphView.widthAnchor.constraint(equalToConstant: 34).isActive = true
    glyphView.heightAnchor.constraint(equalToConstant: 34).isActive = true

    let topRow = NSStackView(views: [iconView, textStack, glyphView])
    topRow.orientation = .horizontal
    topRow.alignment = .centerY
    topRow.spacing = 12

    let spacer = NSView()
    spacer.setContentHuggingPriority(.defaultLow, for: .horizontal)

    let denyButton = NSButton(
      title: "Deny",
      target: panel,
      action: #selector(TouchIdHudPanel.skipPressed(_:))
    )
    denyButton.bezelStyle = .rounded
    denyButton.controlSize = .regular
    denyButton.keyEquivalent = "\u{1b}"

    let activateButton = NSButton(
      title: "Activate",
      target: panel,
      action: #selector(TouchIdHudPanel.approvePressed(_:))
    )
    activateButton.bezelStyle = .rounded
    activateButton.controlSize = .regular
    activateButton.keyEquivalent = "\r"

    let bottomRow = NSStackView(views: [spacer, denyButton, activateButton])
    bottomRow.orientation = .horizontal
    bottomRow.alignment = .centerY
    bottomRow.spacing = 10

    let mainStack = NSStackView(views: [topRow, bottomRow])
    mainStack.orientation = .vertical
    mainStack.alignment = .leading
    mainStack.spacing = 18
    mainStack.translatesAutoresizingMaskIntoConstraints = false
    effect.addSubview(mainStack)

    NSLayoutConstraint.activate([
      mainStack.leadingAnchor.constraint(equalTo: effect.leadingAnchor, constant: 18),
      mainStack.trailingAnchor.constraint(equalTo: effect.trailingAnchor, constant: -18),
      mainStack.centerYAnchor.constraint(equalTo: effect.centerYAnchor),
      topRow.widthAnchor.constraint(equalTo: mainStack.widthAnchor),
      bottomRow.widthAnchor.constraint(equalTo: mainStack.widthAnchor),
    ])

    var finished = false
    let finish: (Bool) -> Void = { [weak self] approved in
      guard !finished else { return }
      finished = true
      self?.pendingFidoFinish = nil
      self?.hideTouchPrompt()
      if let prevApp = self?.previousFrontmostApp {
        self?.previousFrontmostApp = nil
        if #available(macOS 14.0, *) {
          NSApp.yieldActivation(to: prevApp)
          prevApp.activate()
        } else {
          prevApp.activate(options: .activateIgnoringOtherApps)
        }
      }
      result(approved)
    }

    panel.onCancel = { finish(false) }
    panel.onApprove = { finish(true) }
    self.pendingFidoFinish = finish

    self.touchPanel = panel
    panel.makeKeyAndOrderFront(nil)
    NSApp.activate(ignoringOtherApps: true)
  }
}
