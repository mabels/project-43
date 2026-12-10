import Cocoa
import FlutterMacOS

@main
class AppDelegate: FlutterAppDelegate {
  /// Process entry point.  The app executable doubles as the `p43` CLI:
  /// `p43.app/Contents/MacOS/p43 <subcommand> …` runs the Rust CLI (linked in
  /// via rust_lib_p43, see ui/rust/src/cli_entry.rs) and exits without ever
  /// starting AppKit or Flutter.  No arguments (or launcher noise such as
  /// `-psn_…`) starts the UI as before.
  static func main() {
    let argc = CommandLine.argc
    let argv = UnsafePointer(CommandLine.unsafeArgv)
    if let isCli = cliSymbol(IsInvocationFn.self, "p43_cli_is_invocation"),
       let cliMain = cliSymbol(CliMainFn.self, "p43_cli_main"),
       isCli(argc, argv) != 0 {
      exit(cliMain(argc, argv))
    }
    _ = NSApplicationMain(argc, CommandLine.unsafeArgv)
  }

  private typealias IsInvocationFn =
    @convention(c) (Int32, UnsafePointer<UnsafeMutablePointer<CChar>?>) -> Int32
  private typealias CliMainFn =
    @convention(c) (Int32, UnsafePointer<UnsafeMutablePointer<CChar>?>) -> Int32

  /// Looks up a C symbol exported by the force-loaded Rust library
  /// (kept alive by `-export_dynamic` in rust_lib_p43/Package.swift).
  private static func cliSymbol<T>(_: T.Type, _ name: String) -> T? {
    guard let sym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), name) else {
      return nil
    }
    return unsafeBitCast(sym, to: T.self)
  }

  override func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
    return true
  }

  override func applicationSupportsSecureRestorableState(_ app: NSApplication) -> Bool {
    return true
  }
}
