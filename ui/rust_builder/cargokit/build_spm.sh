#!/bin/sh
# Builds the Rust static library for the Swift Package Manager integration.
#
# SwiftPM packages cannot run build scripts, so this is invoked from a Run
# Script phase in the host app's Runner target (before linking). It mirrors
# build_pod.sh, but derives paths from the Runner target instead of the pod
# target.
#
# Usage: build_spm.sh <rust dir relative to this script's dir> <lib name> <output dir>
#
# <output dir> must be the `.cargokit` directory inside the Swift package as
# Xcode resolves it (Flutter copies local plugins into build/<platform>/
# SourcePackages and links them from Flutter/ephemeral/Packages/.packages),
# because Package.swift force-loads <output dir>/lib<lib name>.a.
set -e

BASEDIR=$(dirname "$0")

# Workaround for https://github.com/dart-lang/pub/issues/4010
BASEDIR=$(cd "$BASEDIR" ; pwd -P)

# Remove XCode SDK from path. Otherwise this breaks tool compilation when building iOS project
NEW_PATH=`echo $PATH | tr ":" "\n" | grep -v "Contents/Developer/" | tr "\n" ":"`

export PATH=${NEW_PATH%?} # remove trailing :

# Platform name (macosx, iphoneos, iphonesimulator)
export CARGOKIT_DARWIN_PLATFORM_NAME=$PLATFORM_NAME

# Active architectures (arm64, x86_64), space separated.
export CARGOKIT_DARWIN_ARCHS=$ARCHS

# Current build configuration (Debug, Release)
export CARGOKIT_CONFIGURATION=$CONFIGURATION

# Path to directory containing Cargo.toml.
export CARGOKIT_MANIFEST_DIR=$BASEDIR/$1

# Cargo --target-dir. Stable per configuration/platform so CI can pre-build into it.
export CARGOKIT_TARGET_TEMP_DIR=$OBJROOT/cargokit/$2/$CONFIGURATION$EFFECTIVE_PLATFORM_NAME

# Output directory for final artifacts (lib$2.a).
export CARGOKIT_OUTPUT_DIR=$3

# Directory to store built tool artifacts.
export CARGOKIT_TOOL_TEMP_DIR=$CARGOKIT_TARGET_TEMP_DIR/build_tool

# Directory inside root project. Not necessarily the top level directory of root project.
export CARGOKIT_ROOT_PROJECT_DIR=$SRCROOT

for path in \
  "$SRCROOT/Flutter/ephemeral/flutter_export_environment.sh" \
  "$SRCROOT/Flutter/flutter_export_environment.sh"
do
  if [ -f "$path" ]; then
    . "$path"
  fi
done

sh "$BASEDIR/run_build_tool.sh" build-pod "$1" "$2"
