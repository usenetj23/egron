#!/bin/sh
# Builds the Rust rule engine and puts it into an app bundle and the system extensions inside it, where EgronCore
# looks for it. Sign the bundle afterwards. Without the library the app decides in Swift, with the same answers.
#
# Usage: scripts/embed-rust-engine.sh /path/to/Egron.app
set -eu
app="${1:?usage: embed-rust-engine.sh /path/to/Egron.app}"
root="$(cd "$(dirname "$0")/.." && pwd)"
export PATH="/opt/homebrew/bin:$HOME/.cargo/bin:$PATH"
(cd "$root/rust/egron-engine" && cargo build --release --quiet)
lib="$root/rust/egron-engine/target/release/libegron_engine.dylib"
for bundle in "$app" "$app"/Contents/Library/SystemExtensions/*.systemextension; do
  [ -d "$bundle" ] || continue
  mkdir -p "$bundle/Contents/Frameworks"
  cp "$lib" "$bundle/Contents/Frameworks/libegron_engine.dylib"
  echo "embedded in $bundle"
done
