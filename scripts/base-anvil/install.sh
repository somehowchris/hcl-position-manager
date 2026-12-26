#!/usr/bin/env bash
# Installs the pinned, Base-aware Foundry build (base/base-anvil) next to stock Foundry.
#
# Why: Base's B20 tokens (for example Coinbase's tokenized stocks) are native precompiles. Stock
# anvil has no code for them, so a local fork fails with `OpcodeNotFound`. base-anvil is Base's own
# Foundry build; its precompiles are compiled in from the Base node's source at a pinned commit.
#
# Safety: this script never runs a remote installer. It downloads one release archive, checks it
# against the SHA-256 pinned below, and verifies each binary's build provenance (GitHub artifact
# attestation: built by base/base-anvil's release workflow from the pinned tag and commit).
#
# It also writes SHA256SUMS next to the binaries, so an install can be re-checked by hand
# (`sha256sum -c SHA256SUMS`). The fork-proof harness does not read it: that file sits in the same
# writable directory as the binaries, so the harness checks `anvil` in process against digests
# compiled into crates/hpm-fork-proofs/src/pins.rs.
#
# usage: install.sh            # installs into ${BASE_ANVIL_HOME:-$HOME/.local/share/hpm/base-anvil}/<version>
#        BASE_ANVIL_SKIP_ATTESTATION=1 install.sh   # checksum only; use only where `gh` is unavailable
set -euo pipefail

VERSION=v1.5.1                                             # Base chain release reproduced: Denim
SOURCE_COMMIT=571865d16650580623d69a1eba4840badbaa1843     # base/base-anvil at that tag
BASE_NODE_COMMIT=990694fce8f1358b71cf0854e871f74e2a3e2cb9  # base/base commit the precompiles come from
REPO=base/base-anvil
WORKFLOW=base/base-anvil/.github/workflows/release.yml

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64)   ASSET=foundry_${VERSION}_linux_amd64.tar.gz;  SHA=9fc087a687e48ec626bcac9d86e67737f7cf095d11bd2033227fe4ccbdcb14ff ;;
  Linux-aarch64)  ASSET=foundry_${VERSION}_linux_arm64.tar.gz;  SHA=b8d4e274b7a1a96ac6c6aa1eaff61258da54edc37283e29134d5db3a231d42ab ;;
  Darwin-arm64)   ASSET=foundry_${VERSION}_darwin_arm64.tar.gz; SHA=9078ca5bb8fb877a47cb3164714c87ffd50fe7f852d33319c3c0968215d71853 ;;
  Darwin-x86_64)  ASSET=foundry_${VERSION}_darwin_amd64.tar.gz; SHA=5a583064bfbc3a5e72430091b83550d9e4b1fb8b6a1aecdc8230824d99ec726d ;;
  *) echo "unsupported platform: $(uname -s)-$(uname -m)" >&2; exit 1 ;;
esac

HOME_DIR=${BASE_ANVIL_HOME:-$HOME/.local/share/hpm/base-anvil}
DEST=$HOME_DIR/$VERSION
TMP=$(mktemp -d)
ATTEST_PIDS=()
CLEANED=0

cleanup() {
  if [ "$CLEANED" -eq 1 ]; then
    return
  fi
  CLEANED=1
  local pid
  for pid in "${ATTEST_PIDS[@]}"; do
    kill "$pid" 2>/dev/null || true
  done
  for pid in "${ATTEST_PIDS[@]}"; do
    wait "$pid" 2>/dev/null || true
  done
  ATTEST_PIDS=()
  rm -rf "$TMP"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

echo "downloading $ASSET"
curl -fsSL -o "$TMP/$ASSET" "https://github.com/$REPO/releases/download/$VERSION/$ASSET"

sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }

echo "checking SHA-256"
GOT=$(sha256 "$TMP/$ASSET")
[ "$GOT" = "$SHA" ] || { echo "checksum mismatch: got $GOT, want $SHA" >&2; exit 1; }

mkdir "$TMP/x"; tar -xzf "$TMP/$ASSET" -C "$TMP/x"
for b in anvil cast forge chisel; do [ -x "$TMP/x/$b" ] || { echo "archive is missing $b" >&2; exit 1; }; done

if [ "${BASE_ANVIL_SKIP_ATTESTATION:-0}" = "1" ]; then
  echo "WARNING: build provenance NOT verified (BASE_ANVIL_SKIP_ATTESTATION=1)" >&2
else
  command -v gh >/dev/null 2>&1 || { echo "gh is required to verify build provenance (or set BASE_ANVIL_SKIP_ATTESTATION=1)" >&2; exit 1; }
  ATTEST_BINS=(anvil cast forge chisel)
  for b in "${ATTEST_BINS[@]}"; do
    echo "verifying provenance of $b"
    gh attestation verify "$TMP/x/$b" --repo "$REPO" --source-ref "refs/tags/$VERSION" \
      --source-digest "$SOURCE_COMMIT" --signer-workflow "$WORKFLOW" >/dev/null 2>"$TMP/attest-$b.err" &
    ATTEST_PIDS+=("$!")
  done
  ATTEST_RC=0
  for i in "${!ATTEST_BINS[@]}"; do
    b="${ATTEST_BINS[$i]}"
    pid="${ATTEST_PIDS[$i]}"
    if ! wait "$pid"; then
      echo "provenance verification failed for $b" >&2
      cat "$TMP/attest-$b.err" >&2 || true
      ATTEST_RC=1
    fi
  done
  ATTEST_PIDS=()
  [ "$ATTEST_RC" -eq 0 ] || exit "$ATTEST_RC"
fi

mkdir -p "$DEST"
rm -f "$DEST/SHA256SUMS"   # never leave old checksums vouching for a half-replaced install
for b in anvil cast forge chisel; do install -m 0755 "$TMP/x/$b" "$DEST/$b"; done
# `anvil --base` enables the Base precompiles; this wrapper makes that the default.
printf '#!/usr/bin/env bash\nexec "%s/anvil" --base "$@"\n' "$DEST" > "$DEST/base-anvil"; chmod 0755 "$DEST/base-anvil"
# Checksums of what was just verified and installed, in `sha256sum -c` format, written atomically.
if command -v sha256sum >/dev/null 2>&1; then
  (cd "$DEST" && sha256sum anvil cast forge chisel base-anvil) > "$DEST/SHA256SUMS.tmp"
else
  (cd "$DEST" && shasum -a 256 anvil cast forge chisel base-anvil) > "$DEST/SHA256SUMS.tmp"
fi
mv "$DEST/SHA256SUMS.tmp" "$DEST/SHA256SUMS"

echo
echo "installed $("$DEST/anvil" --version | head -1) into $DEST"
echo "checksums in $DEST/SHA256SUMS"
echo "precompiles from base/base@$BASE_NODE_COMMIT"
echo "fork Base with:  $DEST/base-anvil --fork-url <base rpc>"
echo "talk to that node with $DEST/cast (stock cast refuses nodes that advertise the Base network family)"
