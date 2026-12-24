#!/usr/bin/env bash
# Build & run both ports, assert identical KAT output (excluding order).
set -euo pipefail
cd "$(dirname "$0")"
tmp=$(mktemp -d)
javac -d "$tmp" java/TWILL.java
java -cp "$tmp" TWILL kat | sort > "$tmp/java.txt"
rustc -O rust/main.rs -o "$tmp/twill_rs"
"$tmp/twill_rs" | sort > "$tmp/rust.txt"
diff -u "$tmp/java.txt" "$tmp/rust.txt"
echo "ports KAT OK"
