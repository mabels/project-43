// swift-tools-version: 5.9
//
// Swift Package Manager integration for the rust_lib_p43 FFI plugin (macOS).
//
// SwiftPM packages cannot run build scripts, so the Rust static library is
// built by a "Build Rust library (cargokit)" Run Script phase in the host
// app's Runner target (see ../../cargokit/build_spm.sh). That phase runs
// before the app is linked and writes the library to `.cargokit/` inside this
// package as Xcode resolves it (Flutter's copy under build/macos/). This
// package only contributes the linker flags that pull it into the app
// executable. Xcode rejects build-setting macros such as $(BUILT_PRODUCTS_DIR)
// in unsafeFlags, hence the package-relative path.
//
// The CocoaPods integration (../rust_lib_p43.podspec) is kept as a fallback
// for builds with SwiftPM disabled.

import PackageDescription

let rustLib = "\(Context.packageDirectory)/.cargokit/librust_lib_p43.a"

let package = Package(
    name: "rust_lib_p43",
    platforms: [
        .macOS("12.0")
    ],
    products: [
        .library(name: "rust-lib-p43", targets: ["rust_lib_p43"])
    ],
    dependencies: [],
    targets: [
        .target(
            name: "rust_lib_p43",
            dependencies: [],
            linkerSettings: [
                .linkedFramework("PCSC"),
                // Virtual FIDO HID device (p43-cli's macos_hid shim).
                .linkedFramework("IOKit"),
                .linkedFramework("CoreFoundation"),
                .unsafeFlags([
                    "-force_load",
                    rustLib,
                    // The library ends up in the app executable, where
                    // -dead_strip would drop every symbol Dart looks up via
                    // dlsym; export them so they survive and stay resolvable.
                    "-Wl,-export_dynamic",
                    "-Wl,-no_compact_unwind",
                ]),
            ]
        )
    ]
)
