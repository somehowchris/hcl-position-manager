//! Verifies `contracts/manifest.toml` + `contracts/manifest.json` parity, EIP-55 address
//! checksums, and the SHA-256 hash and `JsonAbi` parse of every ABI on disk, with computed counts
//! held to floors; and holds every guard pin to the one guard artifact offline (design §5.11).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use alloy_json_abi::AbiItem;
use alloy_primitives::{B256, keccak256};
use hpm_domain::{Chain, ChainId, ProtocolArchetype};
use hpm_execution_ir::guard_artifact::{
    CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH, CANONICAL_HPM_POST_CONDITION_GUARD_V2_CODEHASH,
    DETERMINISTIC_DEPLOYMENT_PROXY, HPM_POST_CONDITION_GUARD_ADDRESS,
    HPM_POST_CONDITION_GUARD_CREATION_CODE, HPM_POST_CONDITION_GUARD_INITCODE_KECCAK,
    HPM_POST_CONDITION_GUARD_RUNTIME_CODE, HPM_POST_CONDITION_GUARD_SALT,
    HPM_POST_CONDITION_GUARD_V2_ADDRESS, HPM_POST_CONDITION_GUARD_V2_CREATION_CODE,
    HPM_POST_CONDITION_GUARD_V2_INITCODE_KECCAK, HPM_POST_CONDITION_GUARD_V2_RUNTIME_CODE,
    HPM_POST_CONDITION_GUARD_V2_SALT,
};
use hpm_registry::manifest::DeploymentStatus;
use hpm_registry::registry::Create2Deployment;
use hpm_registry::{ContractRegistry, ManifestFile};
use serde::de::{Deserializer as _, SeqAccess, Visitor};
use sha2::{Digest as _, Sha256};

/// Floors on the manifest's size: the counts before the desired-state change (design §5.11).
/// Pins are added, never dropped silently, so a count below its floor is a lost entry.
const MIN_CONTRACTS: usize = 118;
const MIN_STANDARDS: usize = 3;
const MIN_DISK_ABIS: usize = 80;
const MAX_ABI_VERIFY_WORKERS: usize = 12;
const MAX_ABI_ITEMS: usize = 16_384;

/// What `contracts/manifest.toml` pins, counted, so the docs quote these numbers instead of
/// literals that go stale with every new pin.
#[expect(
    clippy::redundant_pub_crate,
    reason = "binary-crate private module cannot use pub without triggering unreachable_pub"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ManifestCounts {
    /// Pinned contracts, live-verified or predicted.
    pub(crate) contracts: usize,
    /// Of [`Self::contracts`], the predicted ones (no code on chain yet, design §5.11).
    pub(crate) predicted: usize,
    /// Distinct ABI files the manifest references, standards included.
    pub(crate) abis: usize,
}

impl ManifestCounts {
    fn of(manifest: &ManifestFile) -> Self {
        let abis: BTreeSet<&str> = manifest
            .standards
            .iter()
            .map(|s| s.abi_path.as_str())
            .chain(manifest.contracts.iter().map(|c| c.abi_path.as_str()))
            .collect();
        Self {
            contracts: manifest.contracts.len(),
            predicted: manifest
                .contracts
                .iter()
                .filter(|c| c.status == DeploymentStatus::Predicted)
                .count(),
            abis: abis.len(),
        }
    }
}

/// Counts what the workspace's `contracts/manifest.toml` pins.
#[expect(
    clippy::redundant_pub_crate,
    reason = "binary-crate private module cannot use pub without triggering unreachable_pub"
)]
pub(crate) fn manifest_counts(workspace_root: &Path) -> Result<ManifestCounts, String> {
    let manifest = read_manifest(&workspace_root.join("contracts/manifest.toml"))?;
    Ok(ManifestCounts::of(&manifest))
}

fn read_manifest(path: &Path) -> Result<ManifestFile, String> {
    let raw =
        fs::read_to_string(path).map_err(|e| format!("failed reading {}: {e}", path.display()))?;
    ManifestFile::from_toml_str(&raw).map_err(|e| format!("failed parsing {}: {e}", path.display()))
}

fn reject_symlink(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("metadata error at {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "symlink forbidden under contracts/: {}",
            path.display()
        ));
    }
    Ok(())
}

fn read_json_manifest(path: &Path) -> Result<ManifestFile, String> {
    let raw =
        fs::read_to_string(path).map_err(|e| format!("failed reading {}: {e}", path.display()))?;
    ManifestFile::from_json_str(&raw).map_err(|e| format!("failed parsing manifest.json: {e}"))
}

fn metadata_matches_lstat(lstat: &fs::Metadata, opened: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        lstat.dev() == opened.dev() && lstat.ino() == opened.ino()
    }
    #[cfg(not(unix))]
    {
        let _ = (lstat, opened);
        true
    }
}

fn parse_expected_sha256(hex_str: &str) -> Option<B256> {
    let trimmed = hex_str.strip_prefix("0x").unwrap_or(hex_str);
    let mut out = [0u8; 32];
    hex::decode_to_slice(trimmed, &mut out).ok()?;
    Some(B256::from(out))
}

fn read_confined_abi_into(
    contracts_dir: &Path,
    rel_path: &str,
    cursor: &mut PathBuf,
    buf: &mut Vec<u8>,
) -> Option<()> {
    if rel_path.is_empty() || rel_path.contains('\\') || rel_path.as_bytes().contains(&0) {
        return None;
    }
    let rel = Path::new(rel_path);
    let mut components = Vec::new();
    for comp in rel.components() {
        let Component::Normal(seg) = comp else {
            return None;
        };
        components.push(seg);
    }
    let (leaf, parents) = components.split_last()?;

    cursor.clear();
    cursor.push(contracts_dir);
    for parent in parents {
        cursor.push(parent);
        let meta = fs::symlink_metadata(&*cursor).ok()?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return None;
        }
    }

    cursor.push(leaf);
    let leaf_meta = fs::symlink_metadata(&*cursor).ok()?;
    if leaf_meta.file_type().is_symlink() || !leaf_meta.file_type().is_file() {
        return None;
    }

    let mut file = fs::File::open(&*cursor).ok()?;
    let fd_meta = file.metadata().ok()?;
    if !fd_meta.file_type().is_file() || !metadata_matches_lstat(&leaf_meta, &fd_meta) {
        return None;
    }

    buf.clear();
    let expected_len = usize::try_from(fd_meta.len()).unwrap_or(0);
    if buf.capacity() < expected_len {
        buf.reserve(expected_len.saturating_sub(buf.len()));
    }
    file.read_to_end(buf).ok()?;
    Some(())
}

/// Zero-retention single-pass JSON ABI validator matching `hpm_registry`'s `CountingAbiVisitor`
/// fail-closed semantics (strict `AbiItem` schema, `<= MAX_ABI_ITEMS`, unique
/// `constructor`/`fallback`/`receive`, and exact item count) without building or retaining
/// per-ABI `JsonAbi` hash tables.
struct StreamingAbiValidator;

impl<'de> Visitor<'de> for StreamingAbiValidator {
    type Value = usize;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a valid JSON ABI sequence")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut count = 0usize;
        let mut has_constructor = false;
        let mut has_fallback = false;
        let mut has_receive = false;
        while let Some(item) = seq.next_element::<AbiItem<'de>>()? {
            count = count
                .checked_add(1)
                .ok_or_else(|| serde::de::Error::custom("JSON ABI item count overflow"))?;
            if count > MAX_ABI_ITEMS {
                return Err(serde::de::Error::custom(format!(
                    "JSON ABI exceeds maximum allowed item count ({MAX_ABI_ITEMS})"
                )));
            }
            match item {
                AbiItem::Constructor(_) => {
                    if has_constructor {
                        return Err(serde::de::Error::duplicate_field("constructor"));
                    }
                    has_constructor = true;
                }
                AbiItem::Fallback(_) => {
                    if has_fallback {
                        return Err(serde::de::Error::duplicate_field("fallback"));
                    }
                    has_fallback = true;
                }
                AbiItem::Receive(_) => {
                    if has_receive {
                        return Err(serde::de::Error::duplicate_field("receive"));
                    }
                    has_receive = true;
                }
                AbiItem::Function(_) | AbiItem::Event(_) | AbiItem::Error(_) => {}
            }
        }
        Ok(count)
    }
}

/// Maximum nested tuple `components` depth validated on the zero-alloc SWAR ABI fast path
/// before delegating to `serde_json` + `StreamingAbiValidator`.
const MAX_ABI_COMPONENT_DEPTH: usize = 16;

#[inline]
const fn swar_abi_str_stop_mask(w: u64) -> u64 {
    const HI: u64 = 0x8080_8080_8080_8080;
    let ctrl = w.wrapping_sub(0x2020_2020_2020_2020) & !w & HI;
    let q = w ^ 0x2222_2222_2222_2222;
    let quote = q.wrapping_sub(0x0101_0101_0101_0101) & !q & HI;
    let s = w ^ 0x5c5c_5c5c_5c5c_5c5c;
    let slash = s.wrapping_sub(0x0101_0101_0101_0101) & !s & HI;
    (w & HI) | ctrl | quote | slash
}

#[inline]
fn abi_skip_ws(bytes: &[u8], pos: &mut usize) {
    let mut i = *pos;
    while let Some(&b) = bytes.get(i) {
        if b == b' ' || b == b'\t' || b == b'\r' {
            i = i.saturating_add(1);
        } else if b == b'\n' {
            i = i.saturating_add(1);
            while let Some(chunk) = bytes.get(i..).and_then(|rest| rest.first_chunk::<8>()) {
                if *chunk == *b"        " {
                    i = i.saturating_add(8);
                } else {
                    break;
                }
            }
        } else {
            break;
        }
    }
    *pos = i;
}

#[inline]
fn abi_expect_byte(bytes: &[u8], pos: &mut usize, expected: u8) -> Option<()> {
    if bytes.get(*pos) == Some(&expected) {
        *pos = pos.saturating_add(1);
        Some(())
    } else {
        None
    }
}

#[inline]
fn abi_scan_plain_ascii_str<'a>(bytes: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let mut i = *pos;
    if bytes.get(i) != Some(&b'"') {
        return None;
    }
    i = i.saturating_add(1);
    let start = i;
    if let Some(rest) = bytes.get(i..) {
        let (chunks, _) = rest.as_chunks::<8>();
        for chunk in chunks {
            let mask = swar_abi_str_stop_mask(u64::from_le_bytes(*chunk));
            if mask != 0 {
                let offset = usize::try_from(mask.trailing_zeros() >> 3).ok()?;
                let hit = i.saturating_add(offset);
                if bytes.get(hit) == Some(&b'"') {
                    *pos = hit.saturating_add(1);
                    return bytes.get(start..hit);
                }
                return None;
            }
            i = i.saturating_add(8);
        }
    }
    while let Some(&b) = bytes.get(i) {
        if b == b'"' {
            *pos = i.saturating_add(1);
            return bytes.get(start..i);
        }
        if !(0x20..0x80).contains(&b) || b == b'\\' {
            return None;
        }
        i = i.saturating_add(1);
    }
    None
}

#[inline]
fn abi_parse_bool(bytes: &[u8], pos: &mut usize) -> Option<bool> {
    let rest = bytes.get(*pos..)?;
    if rest.starts_with(b"true") {
        *pos = pos.saturating_add(4);
        Some(true)
    } else if rest.starts_with(b"false") {
        *pos = pos.saturating_add(5);
        Some(false)
    } else {
        None
    }
}

#[inline]
fn is_valid_sol_ident_or_empty(ident: &[u8]) -> bool {
    let Some((&first, rest)) = ident.split_first() else {
        return true;
    };
    if !(first.is_ascii_alphabetic() || first == b'_' || first == b'$') {
        return false;
    }
    rest.iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
}

#[inline]
fn parse_small_ascii_uint(digits: &[u8], max_val: u16) -> Option<u16> {
    if digits.is_empty() || (digits.len() > 1 && digits.first() == Some(&b'0')) {
        return None;
    }
    let mut acc = 0_u16;
    for &b in digits {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc
            .checked_mul(10)?
            .checked_add(u16::from(b.wrapping_sub(b'0')))?;
        if acc > max_val {
            return None;
        }
    }
    Some(acc)
}

#[inline]
fn is_valid_simple_sol_type(mut ty: &[u8]) -> bool {
    // Strip optional trailing array suffixes: `[]` or `[N]` (positive integer without leading zero).
    while let Some(stripped) = ty.strip_suffix(b"]") {
        let Some(open_idx) = stripped.iter().rposition(|&b| b == b'[') else {
            return false;
        };
        let Some(size_bytes) = stripped.get(open_idx.saturating_add(1)..) else {
            return false;
        };
        if !size_bytes.is_empty()
            && (size_bytes.first() == Some(&b'0')
                || !size_bytes.iter().all(u8::is_ascii_digit)
                || size_bytes.len() > 18)
        {
            return false;
        }
        let Some(prefix) = stripped.get(..open_idx) else {
            return false;
        };
        ty = prefix;
    }

    match ty {
        b"address" | b"bool" | b"string" | b"bytes" | b"uint" | b"int" | b"tuple" => true,
        _ => ty.strip_prefix(b"uint").map_or_else(
            || {
                ty.strip_prefix(b"int").map_or_else(
                    || {
                        ty.strip_prefix(b"bytes").is_some_and(|rest| {
                            parse_small_ascii_uint(rest, 32).is_some_and(|n| n >= 1)
                        })
                    },
                    |rest| {
                        parse_small_ascii_uint(rest, 256)
                            .is_some_and(|bits| bits >= 8 && bits % 8 == 0)
                    },
                )
            },
            |rest| parse_small_ascii_uint(rest, 256).is_some_and(|bits| bits >= 8 && bits % 8 == 0),
        ),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IndexedFieldPolicy {
    Disallowed,
    Allowed,
}

fn validate_abi_param_fast(
    bytes: &[u8],
    pos: &mut usize,
    indexed_policy: IndexedFieldPolicy,
    depth: usize,
    any_indexed: &mut bool,
) -> Option<()> {
    if depth > MAX_ABI_COMPONENT_DEPTH {
        return None;
    }
    abi_expect_byte(bytes, pos, b'{')?;
    abi_skip_ws(bytes, pos);
    if bytes.get(*pos) == Some(&b'}') {
        return None;
    }

    let mut seen_mask = 0_u8;
    let mut ty_slice: Option<&[u8]> = None;
    let mut has_components = false;

    loop {
        let key = abi_scan_plain_ascii_str(bytes, pos)?;
        abi_skip_ws(bytes, pos);
        abi_expect_byte(bytes, pos, b':')?;
        abi_skip_ws(bytes, pos);

        match key {
            b"name" => {
                if (seen_mask & (1 << 0)) != 0 {
                    return None;
                }
                seen_mask |= 1 << 0;
                let name = abi_scan_plain_ascii_str(bytes, pos)?;
                if !is_valid_sol_ident_or_empty(name) {
                    return None;
                }
            }
            b"type" => {
                if (seen_mask & (1 << 1)) != 0 {
                    return None;
                }
                seen_mask |= 1 << 1;
                ty_slice = Some(abi_scan_plain_ascii_str(bytes, pos)?);
            }
            b"indexed" => {
                if indexed_policy == IndexedFieldPolicy::Disallowed || (seen_mask & (1 << 2)) != 0 {
                    return None;
                }
                seen_mask |= 1 << 2;
                let _ = abi_parse_bool(bytes, pos)?;
                *any_indexed = true;
            }
            b"internalType" => {
                if (seen_mask & (1 << 3)) != 0 {
                    return None;
                }
                seen_mask |= 1 << 3;
                let _ = abi_scan_plain_ascii_str(bytes, pos)?;
            }
            b"components" => {
                if (seen_mask & (1 << 4)) != 0 {
                    return None;
                }
                seen_mask |= 1 << 4;
                let mut ignored_indexed = false;
                let count = validate_abi_param_array_fast(
                    bytes,
                    pos,
                    IndexedFieldPolicy::Disallowed,
                    depth.saturating_add(1),
                    &mut ignored_indexed,
                )?;
                has_components = count > 0;
            }
            _ => return None,
        }

        abi_skip_ws(bytes, pos);
        match bytes.get(*pos).copied()? {
            b',' => {
                *pos = pos.saturating_add(1);
                abi_skip_ws(bytes, pos);
            }
            b'}' => {
                *pos = pos.saturating_add(1);
                break;
            }
            _ => return None,
        }
    }

    let ty = ty_slice?;
    if has_components {
        if !ty.starts_with(b"tuple") {
            return None;
        }
    } else if !is_valid_simple_sol_type(ty) {
        return None;
    }
    Some(())
}

fn validate_abi_param_array_fast(
    bytes: &[u8],
    pos: &mut usize,
    indexed_policy: IndexedFieldPolicy,
    depth: usize,
    any_indexed: &mut bool,
) -> Option<usize> {
    abi_expect_byte(bytes, pos, b'[')?;
    abi_skip_ws(bytes, pos);
    if bytes.get(*pos) == Some(&b']') {
        *pos = pos.saturating_add(1);
        return Some(0);
    }
    let mut count = 0_usize;
    loop {
        validate_abi_param_fast(bytes, pos, indexed_policy, depth, any_indexed)?;
        count = count.checked_add(1)?;
        abi_skip_ws(bytes, pos);
        match bytes.get(*pos).copied()? {
            b',' => {
                *pos = pos.saturating_add(1);
                abi_skip_ws(bytes, pos);
            }
            b']' => {
                *pos = pos.saturating_add(1);
                return Some(count);
            }
            _ => return None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FastAbiItemKind {
    Constructor,
    Fallback,
    Receive,
    Function,
    Event,
    Error,
}

const ABI_FIELD_TYPE: u8 = 1 << 0;
const ABI_FIELD_NAME: u8 = 1 << 1;
const ABI_FIELD_INPUTS: u8 = 1 << 2;
const ABI_FIELD_OUTPUTS: u8 = 1 << 3;
const ABI_FIELD_ANONYMOUS: u8 = 1 << 4;
const ABI_FIELD_STATE_MUTABILITY: u8 = 1 << 5;
const ABI_FIELD_PAYABLE: u8 = 1 << 6;
const ABI_FIELD_CONSTANT: u8 = 1 << 7;

const ABI_FLAG_INPUTS_INDEXED: u8 = 1 << 0;
const ABI_FLAG_PAYABLE_TRUE: u8 = 1 << 1;
const ABI_FLAG_CONSTANT_TRUE: u8 = 1 << 2;

#[derive(Default)]
struct FastAbiItemState {
    seen: u8,
    flags: u8,
    kind: Option<FastAbiItemKind>,
}

impl FastAbiItemState {
    fn parse_field(&mut self, key: &[u8], raw_bytes: &[u8], pos: &mut usize) -> Option<()> {
        match key {
            b"type" => {
                if (self.seen & ABI_FIELD_TYPE) != 0 {
                    return None;
                }
                self.seen |= ABI_FIELD_TYPE;
                let val = abi_scan_plain_ascii_str(raw_bytes, pos)?;
                self.kind = Some(match val {
                    b"function" => FastAbiItemKind::Function,
                    b"event" => FastAbiItemKind::Event,
                    b"error" => FastAbiItemKind::Error,
                    b"constructor" => FastAbiItemKind::Constructor,
                    b"fallback" => FastAbiItemKind::Fallback,
                    b"receive" => FastAbiItemKind::Receive,
                    _ => return None,
                });
            }
            b"name" => {
                if (self.seen & ABI_FIELD_NAME) != 0 {
                    return None;
                }
                self.seen |= ABI_FIELD_NAME;
                let name = abi_scan_plain_ascii_str(raw_bytes, pos)?;
                if !is_valid_sol_ident_or_empty(name) {
                    return None;
                }
            }
            b"inputs" => {
                if (self.seen & ABI_FIELD_INPUTS) != 0 {
                    return None;
                }
                self.seen |= ABI_FIELD_INPUTS;
                let mut had_indexed = false;
                validate_abi_param_array_fast(
                    raw_bytes,
                    pos,
                    IndexedFieldPolicy::Allowed,
                    0,
                    &mut had_indexed,
                )?;
                if had_indexed {
                    self.flags |= ABI_FLAG_INPUTS_INDEXED;
                }
            }
            b"outputs" => {
                if (self.seen & ABI_FIELD_OUTPUTS) != 0 {
                    return None;
                }
                self.seen |= ABI_FIELD_OUTPUTS;
                let mut ignored_indexed = false;
                validate_abi_param_array_fast(
                    raw_bytes,
                    pos,
                    IndexedFieldPolicy::Disallowed,
                    0,
                    &mut ignored_indexed,
                )?;
            }
            b"anonymous" => {
                if (self.seen & ABI_FIELD_ANONYMOUS) != 0 {
                    return None;
                }
                self.seen |= ABI_FIELD_ANONYMOUS;
                let _ = abi_parse_bool(raw_bytes, pos)?;
            }
            b"stateMutability" => {
                if (self.seen & ABI_FIELD_STATE_MUTABILITY) != 0 {
                    return None;
                }
                self.seen |= ABI_FIELD_STATE_MUTABILITY;
                let val = abi_scan_plain_ascii_str(raw_bytes, pos)?;
                if !matches!(val, b"pure" | b"view" | b"nonpayable" | b"payable") {
                    return None;
                }
            }
            b"payable" => {
                if (self.seen & ABI_FIELD_PAYABLE) != 0 {
                    return None;
                }
                self.seen |= ABI_FIELD_PAYABLE;
                if abi_parse_bool(raw_bytes, pos)? {
                    self.flags |= ABI_FLAG_PAYABLE_TRUE;
                }
            }
            b"constant" => {
                if (self.seen & ABI_FIELD_CONSTANT) != 0 {
                    return None;
                }
                self.seen |= ABI_FIELD_CONSTANT;
                if abi_parse_bool(raw_bytes, pos)? {
                    self.flags |= ABI_FLAG_CONSTANT_TRUE;
                }
            }
            _ => return None,
        }
        Some(())
    }

    fn finish(self) -> Option<FastAbiItemKind> {
        let item_kind = self.kind?;
        let inputs_had_indexed = (self.flags & ABI_FLAG_INPUTS_INDEXED) != 0;
        let payable_and_constant = (self.flags & (ABI_FLAG_PAYABLE_TRUE | ABI_FLAG_CONSTANT_TRUE))
            == (ABI_FLAG_PAYABLE_TRUE | ABI_FLAG_CONSTANT_TRUE);
        let mutability_ok = (self.seen & ABI_FIELD_STATE_MUTABILITY) != 0 || !payable_and_constant;
        let valid = match item_kind {
            FastAbiItemKind::Constructor => {
                (self.seen & ABI_FIELD_INPUTS) != 0 && !inputs_had_indexed && mutability_ok
            }
            FastAbiItemKind::Fallback | FastAbiItemKind::Receive => mutability_ok,
            FastAbiItemKind::Function => {
                const REQ: u8 = ABI_FIELD_NAME | ABI_FIELD_INPUTS | ABI_FIELD_OUTPUTS;
                (self.seen & REQ) == REQ && !inputs_had_indexed && mutability_ok
            }
            FastAbiItemKind::Event => {
                const REQ: u8 = ABI_FIELD_NAME | ABI_FIELD_INPUTS | ABI_FIELD_ANONYMOUS;
                (self.seen & REQ) == REQ
            }
            FastAbiItemKind::Error => {
                const REQ: u8 = ABI_FIELD_NAME | ABI_FIELD_INPUTS;
                (self.seen & REQ) == REQ && !inputs_had_indexed
            }
        };
        valid.then_some(item_kind)
    }
}

fn validate_abi_item_fast(raw_bytes: &[u8], pos: &mut usize) -> Option<FastAbiItemKind> {
    abi_expect_byte(raw_bytes, pos, b'{')?;
    abi_skip_ws(raw_bytes, pos);
    if raw_bytes.get(*pos) == Some(&b'}') {
        return None;
    }

    let mut state = FastAbiItemState::default();
    loop {
        let key = abi_scan_plain_ascii_str(raw_bytes, pos)?;
        abi_skip_ws(raw_bytes, pos);
        abi_expect_byte(raw_bytes, pos, b':')?;
        abi_skip_ws(raw_bytes, pos);
        state.parse_field(key, raw_bytes, pos)?;

        abi_skip_ws(raw_bytes, pos);
        match raw_bytes.get(*pos).copied()? {
            b',' => {
                *pos = pos.saturating_add(1);
                abi_skip_ws(raw_bytes, pos);
            }
            b'}' => {
                *pos = pos.saturating_add(1);
                break;
            }
            _ => return None,
        }
    }
    state.finish()
}

/// Zero-allocation SWAR strict JSON ABI validator matching `alloy_json_abi::AbiItem` and
/// [`StreamingAbiValidator`] semantics across all canonical ASCII ABI files.
fn try_validate_abi_json_fast(raw_bytes: &[u8]) -> Option<usize> {
    let mut pos = 0_usize;
    abi_skip_ws(raw_bytes, &mut pos);
    abi_expect_byte(raw_bytes, &mut pos, b'[')?;
    abi_skip_ws(raw_bytes, &mut pos);
    if raw_bytes.get(pos) == Some(&b']') {
        pos = pos.saturating_add(1);
        abi_skip_ws(raw_bytes, &mut pos);
        return (pos == raw_bytes.len()).then_some(0);
    }

    let mut count = 0_usize;
    let mut has_constructor = false;
    let mut has_fallback = false;
    let mut has_receive = false;

    loop {
        count = count.checked_add(1)?;
        if count > MAX_ABI_ITEMS {
            return None;
        }
        match validate_abi_item_fast(raw_bytes, &mut pos)? {
            FastAbiItemKind::Constructor => {
                if has_constructor {
                    return None;
                }
                has_constructor = true;
            }
            FastAbiItemKind::Fallback => {
                if has_fallback {
                    return None;
                }
                has_fallback = true;
            }
            FastAbiItemKind::Receive => {
                if has_receive {
                    return None;
                }
                has_receive = true;
            }
            FastAbiItemKind::Function | FastAbiItemKind::Event | FastAbiItemKind::Error => {}
        }

        abi_skip_ws(raw_bytes, &mut pos);
        match raw_bytes.get(pos).copied()? {
            b',' => {
                pos = pos.saturating_add(1);
                abi_skip_ws(raw_bytes, &mut pos);
            }
            b']' => {
                pos = pos.saturating_add(1);
                break;
            }
            _ => return None,
        }
    }

    abi_skip_ws(raw_bytes, &mut pos);
    (pos == raw_bytes.len()).then_some(count)
}

fn verify_abi_bytes_streaming(
    raw_bytes: &[u8],
    expected_sha: B256,
    expected_entries: usize,
) -> bool {
    let actual_sha = B256::from_slice(&Sha256::digest(raw_bytes));
    if actual_sha != expected_sha {
        return false;
    }
    if let Some(fast_count) = try_validate_abi_json_fast(raw_bytes) {
        return fast_count == expected_entries;
    }
    let mut de = serde_json::Deserializer::from_slice(raw_bytes);
    let Ok(actual_count) = de.deserialize_seq(StreamingAbiValidator) else {
        return false;
    };
    de.end().is_ok() && actual_count == expected_entries
}

fn collect_unique_abi_specs(manifest: &ManifestFile) -> Option<Vec<(&str, B256, usize)>> {
    let mut unique: BTreeMap<&str, (B256, usize)> = BTreeMap::new();
    for s in &manifest.standards {
        let sha = parse_expected_sha256(&s.abi_sha256)?;
        if let Some(&prev) = unique.get(s.abi_path.as_str()) {
            if prev != (sha, s.abi_entries) {
                return None;
            }
        } else {
            unique.insert(s.abi_path.as_str(), (sha, s.abi_entries));
        }
    }
    for c in &manifest.contracts {
        let sha = parse_expected_sha256(&c.abi_sha256)?;
        if let Some(&prev) = unique.get(c.abi_path.as_str()) {
            if prev != (sha, c.abi_entries) {
                return None;
            }
        } else {
            unique.insert(c.abi_path.as_str(), (sha, c.abi_entries));
        }
    }
    let mut work: Vec<(&str, B256, usize)> = unique
        .into_iter()
        .map(|(path, (sha, entries))| (path, sha, entries))
        .collect();
    // Schedule ABIs with the most entries first (LPT) to minimize parallel tail latency
    // without extra stat syscalls.
    work.sort_unstable_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(b.0)));
    Some(work)
}

/// Parallel LPT zero-retention verification of every unique ABI referenced by `manifest`.
///
/// Returns `true` only when every ABI passes confinement, SHA-256, strict `AbiItem` schema,
/// uniqueness, and entry-count checks; on `false`, the caller falls back to
/// `registry.verify_all()` to surface the exact deterministic `RegistryError`.
fn verify_manifest_abis_streaming(contracts_dir: &Path, manifest: &ManifestFile) -> bool {
    let Some(work) = collect_unique_abi_specs(manifest) else {
        return false;
    };
    if work.is_empty() {
        return true;
    }

    let workers = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(MAX_ABI_VERIFY_WORKERS)
        .min(work.len());
    let next_idx = AtomicUsize::new(0);
    let all_ok = AtomicBool::new(true);
    let work_ref = work.as_slice();

    let drain = || {
        let mut cursor = PathBuf::with_capacity(contracts_dir.as_os_str().len().saturating_add(64));
        let mut buf = Vec::with_capacity(32 * 1024);
        loop {
            if !all_ok.load(Ordering::Relaxed) {
                break;
            }
            let idx = next_idx.fetch_add(1, Ordering::Relaxed);
            let Some(&(abi_path, expected_sha, expected_entries)) = work_ref.get(idx) else {
                break;
            };
            if read_confined_abi_into(contracts_dir, abi_path, &mut cursor, &mut buf).is_none()
                || !verify_abi_bytes_streaming(&buf, expected_sha, expected_entries)
            {
                all_ok.store(false, Ordering::Relaxed);
                break;
            }
        }
    };

    if workers <= 1 {
        drain();
        return all_ok.load(Ordering::Relaxed);
    }

    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers.saturating_sub(1));
        for _ in 1..workers {
            if let Ok(handle) = std::thread::Builder::new().spawn_scoped(scope, drain) {
                handles.push(handle);
            }
        }
        drain();
        for handle in handles {
            if let Err(payload) = handle.join() {
                std::panic::resume_unwind(payload);
            }
        }
    });
    all_ok.load(Ordering::Relaxed)
}

fn join_or_run<T>(
    handle: Option<std::thread::ScopedJoinHandle<'_, T>>,
    fallback: impl FnOnce() -> T,
) -> T {
    handle.map_or_else(fallback, |h| match h.join() {
        Ok(res) => res,
        Err(payload) => std::panic::resume_unwind(payload),
    })
}

type Phase1Outputs = (
    Result<ManifestFile, String>,
    Result<(ManifestFile, bool), String>,
    Result<BTreeSet<String>, String>,
    Result<ContractRegistry, String>,
);

fn load_and_verify_phase1(
    contracts_dir: &Path,
    toml_path: &Path,
    json_path: &Path,
    abis_dir: &Path,
) -> Phase1Outputs {
    // Overlap TOML manifest parsing, JSON manifest parsing + streaming parallel ABI verification,
    // disk ABI walk, and lazy ContractRegistry validation (graceful sequential fallback if thread
    // creation is refused). Exact original error precedence is enforced by the caller.
    let read_and_stream_json = || {
        let json_manifest = read_json_manifest(json_path)?;
        let abis_ok = verify_manifest_abis_streaming(contracts_dir, &json_manifest);
        Ok((json_manifest, abis_ok))
    };
    let walk_disk_abis = || {
        let mut disk_abis = BTreeSet::new();
        collect_json_files(abis_dir, contracts_dir, &mut disk_abis).map(|()| disk_abis)
    };
    let load_registry = || {
        ContractRegistry::load_from_dir(contracts_dir)
            .map_err(|e| format!("ContractRegistry verification failed: {e}"))
    };

    std::thread::scope(|scope| {
        let json_handle = std::thread::Builder::new()
            .spawn_scoped(scope, read_and_stream_json)
            .ok();
        let disk_handle = std::thread::Builder::new()
            .spawn_scoped(scope, walk_disk_abis)
            .ok();
        let registry_handle = std::thread::Builder::new()
            .spawn_scoped(scope, load_registry)
            .ok();

        let toml_res = read_manifest(toml_path);
        let json_res = join_or_run(json_handle, read_and_stream_json);
        let disk_res = join_or_run(disk_handle, walk_disk_abis);
        let registry_res = join_or_run(registry_handle, load_registry);
        (toml_res, json_res, disk_res, registry_res)
    })
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "binary-crate private module cannot use pub without triggering unreachable_pub"
)]
pub(crate) fn run(workspace_root: &Path) -> Result<String, String> {
    let contracts_dir = workspace_root.join("contracts");
    let toml_path = contracts_dir.join("manifest.toml");
    let json_path = contracts_dir.join("manifest.json");
    let abis_dir = contracts_dir.join("abis");
    for p in [&contracts_dir, &toml_path, &json_path, &abis_dir] {
        reject_symlink(p)?;
    }

    let (toml_res, json_res, disk_res, registry_res) =
        load_and_verify_phase1(&contracts_dir, &toml_path, &json_path, &abis_dir);

    let toml_manifest = toml_res?;
    let (json_manifest, abis_verified_ok) = json_res?;

    if toml_manifest != json_manifest {
        return Err("manifest.toml and manifest.json diverge (parity check failed!)".to_owned());
    }

    check_floor(
        "contracts in the manifest",
        toml_manifest.contracts.len(),
        MIN_CONTRACTS,
    )?;
    check_floor(
        "standards in the manifest",
        toml_manifest.standards.len(),
        MIN_STANDARDS,
    )?;

    // Confirm lazy ContractRegistry manifest invariants (EIP-55 addresses, CREATE2 recipes,
    // archetypes, zero duplicate IDs/addresses). All ABI SHA-256s, strict JsonAbi schemas,
    // and entry counts were verified in parallel above; on any failure, replay `verify_all()`
    // to emit the exact deterministic `RegistryError`.
    let registry = registry_res?;
    if !abis_verified_ok {
        registry
            .verify_all()
            .map_err(|e| format!("ContractRegistry verification failed: {e}"))?;
        return Err(
            "ContractRegistry verification failed: streaming ABI verification rejected an ABI"
                .to_owned(),
        );
    }

    // Collect every `.json` file on disk beneath `contracts/abis/`: the manifest references each.
    let disk_abis = disk_res?;

    let mut manifest_abis: BTreeSet<&str> = BTreeSet::new();
    for s in &toml_manifest.standards {
        manifest_abis.insert(s.abi_path.as_str());
    }
    for c in &toml_manifest.contracts {
        manifest_abis.insert(c.abi_path.as_str());
    }

    check_floor(
        "ABI files under contracts/abis/",
        disk_abis.len(),
        MIN_DISK_ABIS,
    )?;
    if disk_abis.len() != manifest_abis.len()
        || !disk_abis.iter().all(|k| manifest_abis.contains(k.as_str()))
    {
        let extra_on_disk: Vec<&str> = disk_abis
            .iter()
            .map(String::as_str)
            .filter(|k| !manifest_abis.contains(k))
            .collect();
        let missing_on_disk: Vec<&str> = manifest_abis
            .iter()
            .copied()
            .filter(|k| !disk_abis.contains(*k))
            .collect();
        return Err(format!(
            "ABI set mismatch between manifest and disk: unreferenced_on_disk={extra_on_disk:?}, missing_on_disk={missing_on_disk:?}"
        ));
    }

    // Every disk ABI matches `manifest_abis` and was already SHA-256 + `JsonAbi` verified above;
    // `registry.abi_count()` counts distinct keys in `abis_by_id` (unique relative ABI paths plus
    // distinct standard IDs), confirming every ABI is indexed without re-parsing each file.
    let extra_standard_ids: BTreeSet<&str> = toml_manifest
        .standards
        .iter()
        .map(|s| s.id.as_str())
        .filter(|id| !manifest_abis.contains(id))
        .collect();
    if registry.abi_count() != disk_abis.len().saturating_add(extra_standard_ids.len()) {
        for rel in &disk_abis {
            if registry.abi_ref(rel).is_none() {
                return Err(format!(
                    "ABI {rel} was not indexed by ContractRegistry::from_manifest"
                ));
            }
        }
    }

    let guard_pins = check_guard_pins(&registry)?;
    let guard_v2_pins = check_guard_v2_pins(&registry)?;

    let counts = ManifestCounts::of(&toml_manifest);
    Ok(format!(
        "verify-contracts PASS: manifest.toml == manifest.json ({} contracts of which {} predicted, {} standards), {} ABI files SHA-256 & JsonAbi verified, all EIP-55 addresses valid, {guard_pins} v1 + {guard_v2_pins} v2 guard pins equal to the guard artifacts (codehash and CREATE2 address)",
        registry.contract_count(),
        counts.predicted,
        toml_manifest.standards.len(),
        disk_abis.len(),
    ))
}

/// The guard's CREATE2 recipe as the artifact pins it: the proxy, the salt, the init-code hash.
const GUARD_RECIPE: Create2Deployment = Create2Deployment {
    factory: DETERMINISTIC_DEPLOYMENT_PROXY,
    salt: HPM_POST_CONDITION_GUARD_SALT,
    initcode_keccak: HPM_POST_CONDITION_GUARD_INITCODE_KECCAK,
};

/// Holds every `PostConditionGuard` pin to the one guard artifact, offline (design §5.11), by the
/// rule `ensure_guard` applies on a proof node (`hpm_fork_proofs::guard::guard_pin`): on every
/// chain with a guard pin, exactly one `PostConditionGuard` entry, whose CREATE2 recipe is the
/// artifact's (the deterministic deployment proxy, the salt, the init-code hash) and whose
/// codehash is `keccak256(artifact runtime) == CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH`, and
/// a `DeterministicDeployer` entry at the proxy. Returns the number of guard pins, of which there
/// must be at least one.
fn check_guard_pins(registry: &ContractRegistry) -> Result<usize, String> {
    check_guard_artifact()?;
    let chains: BTreeSet<ChainId> = registry
        .iter_contracts()
        .filter(|c| c.archetype == ProtocolArchetype::PostConditionGuard)
        .map(|c| c.chain_id)
        .collect();
    if chains.is_empty() {
        return Err("the manifest pins no PostConditionGuard".to_owned());
    }
    for &chain in &chains {
        check_guard_pin(registry, chain)?;
    }
    Ok(chains.len())
}

/// The artifact against itself: its runtime hashes to the pinned codehash, its creation code to
/// the pinned init-code hash, and its recipe deploys to the pinned address (Appendix A.6).
fn check_guard_artifact() -> Result<(), String> {
    let runtime_hash = keccak256(HPM_POST_CONDITION_GUARD_RUNTIME_CODE);
    if runtime_hash != CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH {
        return Err(format!(
            "keccak256 of the guard artifact's runtime is {runtime_hash}, not \
             CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH {CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH}"
        ));
    }
    let initcode_hash = keccak256(HPM_POST_CONDITION_GUARD_CREATION_CODE);
    if initcode_hash != HPM_POST_CONDITION_GUARD_INITCODE_KECCAK {
        return Err(format!(
            "keccak256 of the guard artifact's creation code is {initcode_hash}, not \
             HPM_POST_CONDITION_GUARD_INITCODE_KECCAK {HPM_POST_CONDITION_GUARD_INITCODE_KECCAK}"
        ));
    }
    let address = GUARD_RECIPE.address();
    if address != HPM_POST_CONDITION_GUARD_ADDRESS {
        return Err(format!(
            "the guard artifact's CREATE2 recipe deploys to {address}, not \
             HPM_POST_CONDITION_GUARD_ADDRESS {HPM_POST_CONDITION_GUARD_ADDRESS}"
        ));
    }
    Ok(())
}

/// The one guard pin on `chain` against the artifact. Its address is the artifact's once its
/// recipe is: the registry refuses on load an entry whose recipe deploys elsewhere.
fn check_guard_pin(registry: &ContractRegistry, chain: ChainId) -> Result<(), String> {
    let mut guards = registry
        .iter_contracts()
        .filter(|c| c.chain_id == chain && c.archetype == ProtocolArchetype::PostConditionGuard);
    let guard = guards
        .next()
        .ok_or_else(|| format!("chain {chain}: the manifest pins no PostConditionGuard"))?;
    if let Some(second) = guards.next() {
        return Err(format!(
            "chain {chain}: the manifest pins more than one PostConditionGuard ({} and {})",
            guard.id, second.id
        ));
    }
    match guard.deployment {
        None => {
            return Err(format!(
                "{}: a guard pin needs its CREATE2 recipe",
                guard.id
            ));
        }
        Some(recipe) if recipe != GUARD_RECIPE => {
            return Err(format!(
                "{}: its CREATE2 recipe ({recipe}) is not the guard artifact's ({GUARD_RECIPE})",
                guard.id
            ));
        }
        Some(_) => {}
    }
    if guard.codehash != CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH {
        return Err(format!(
            "{}: manifest codehash {} is not the guard artifact's {CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH}",
            guard.id, guard.codehash
        ));
    }
    registry
        .get_by_address(chain, DETERMINISTIC_DEPLOYMENT_PROXY)
        .filter(|f| f.archetype == ProtocolArchetype::DeterministicDeployer)
        .ok_or_else(|| {
            format!(
                "{}: the manifest pins no DeterministicDeployer at {DETERMINISTIC_DEPLOYMENT_PROXY} on chain {chain}",
                guard.id
            )
        })?;
    Ok(())
}

/// The v2 guard's CREATE2 recipe as the artifact pins it: the proxy, v2 salt, and v2 init-code hash.
const GUARD_V2_RECIPE: Create2Deployment = Create2Deployment {
    factory: DETERMINISTIC_DEPLOYMENT_PROXY,
    salt: HPM_POST_CONDITION_GUARD_V2_SALT,
    initcode_keccak: HPM_POST_CONDITION_GUARD_V2_INITCODE_KECCAK,
};

/// Holds every `PostConditionGuardV2` pin to the v2 guard artifact across all supported chains,
/// offline (`SPEC-14 §3.5–3.6`, `ADR-030`).
fn check_guard_v2_pins(registry: &ContractRegistry) -> Result<usize, String> {
    check_guard_v2_artifact()?;
    let mut chains: BTreeSet<ChainId> = Chain::ALL.into_iter().map(Chain::chain_id).collect();
    for c in registry
        .iter_contracts()
        .filter(|c| c.archetype == ProtocolArchetype::PostConditionGuardV2)
    {
        chains.insert(c.chain_id);
    }
    for &chain in &chains {
        check_guard_v2_pin(registry, chain)?;
    }
    Ok(chains.len())
}

/// The v2 artifact against itself: its runtime hashes to the pinned codehash, its creation code
/// hashes to the pinned init-code hash, and its recipe deploys to the pinned address.
fn check_guard_v2_artifact() -> Result<(), String> {
    let runtime_hash = keccak256(HPM_POST_CONDITION_GUARD_V2_RUNTIME_CODE);
    if runtime_hash != CANONICAL_HPM_POST_CONDITION_GUARD_V2_CODEHASH {
        return Err(format!(
            "keccak256 of the v2 guard artifact's runtime is {runtime_hash}, not \
             CANONICAL_HPM_POST_CONDITION_GUARD_V2_CODEHASH {CANONICAL_HPM_POST_CONDITION_GUARD_V2_CODEHASH}"
        ));
    }
    let initcode_hash = keccak256(HPM_POST_CONDITION_GUARD_V2_CREATION_CODE);
    if initcode_hash != HPM_POST_CONDITION_GUARD_V2_INITCODE_KECCAK {
        return Err(format!(
            "keccak256 of the v2 guard artifact's creation code is {initcode_hash}, not \
             HPM_POST_CONDITION_GUARD_V2_INITCODE_KECCAK {HPM_POST_CONDITION_GUARD_V2_INITCODE_KECCAK}"
        ));
    }
    let address = GUARD_V2_RECIPE.address();
    if address != HPM_POST_CONDITION_GUARD_V2_ADDRESS {
        return Err(format!(
            "the v2 guard artifact's CREATE2 recipe deploys to {address}, not \
             HPM_POST_CONDITION_GUARD_V2_ADDRESS {HPM_POST_CONDITION_GUARD_V2_ADDRESS}"
        ));
    }
    Ok(())
}

/// The single `PostConditionGuardV2` pin on `chain` verified against the v2 guard artifact.
fn check_guard_v2_pin(registry: &ContractRegistry, chain: ChainId) -> Result<(), String> {
    let mut guards = registry
        .iter_contracts()
        .filter(|c| c.chain_id == chain && c.archetype == ProtocolArchetype::PostConditionGuardV2);
    let guard = guards
        .next()
        .ok_or_else(|| format!("chain {chain}: the manifest pins no PostConditionGuardV2"))?;
    if let Some(second) = guards.next() {
        return Err(format!(
            "chain {chain}: the manifest pins more than one PostConditionGuardV2 ({} and {})",
            guard.id, second.id
        ));
    }
    match guard.deployment {
        None => {
            return Err(format!(
                "{}: a v2 guard pin needs its CREATE2 recipe",
                guard.id
            ));
        }
        Some(recipe) if recipe != GUARD_V2_RECIPE => {
            return Err(format!(
                "{}: its CREATE2 recipe ({recipe}) is not the v2 guard artifact's ({GUARD_V2_RECIPE})",
                guard.id
            ));
        }
        Some(_) => {}
    }
    if guard.codehash != CANONICAL_HPM_POST_CONDITION_GUARD_V2_CODEHASH {
        return Err(format!(
            "{}: manifest codehash {} is not the v2 guard artifact's {CANONICAL_HPM_POST_CONDITION_GUARD_V2_CODEHASH}",
            guard.id, guard.codehash
        ));
    }
    registry
        .get_by_address(chain, DETERMINISTIC_DEPLOYMENT_PROXY)
        .filter(|f| f.archetype == ProtocolArchetype::DeterministicDeployer)
        .ok_or_else(|| {
            format!(
                "{}: the manifest pins no DeterministicDeployer at {DETERMINISTIC_DEPLOYMENT_PROXY} on chain {chain}",
                guard.id
            )
        })?;
    Ok(())
}

/// Refuses a computed `count` of `what` below its `floor`.
fn check_floor(what: &str, count: usize, floor: usize) -> Result<(), String> {
    if count < floor {
        return Err(format!(
            "{count} {what}, fewer than the floor of {floor}: an entry was lost"
        ));
    }
    Ok(())
}

fn collect_json_files(
    dir: &Path,
    contracts_root: &Path,
    out: &mut BTreeSet<String>,
) -> Result<(), String> {
    let entries =
        fs::read_dir(dir).map_err(|e| format!("failed reading {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
        let path: PathBuf = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("metadata error at {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "symlink forbidden under contracts/abis: {}",
                path.display()
            ));
        }
        if meta.is_dir() {
            collect_json_files(&path, contracts_root, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("json") {
            let rel_path = path
                .strip_prefix(contracts_root)
                .map_err(|e| format!("strip_prefix failed: {e}"))?;
            let mut parts = Vec::new();
            for comp in rel_path.components() {
                let Component::Normal(os) = comp else {
                    return Err(format!(
                        "unexpected non-normal path component in {}",
                        path.display()
                    ));
                };
                let seg = os.to_str().ok_or_else(|| {
                    format!(
                        "non-UTF-8 ABI path forbidden under contracts/abis: {}",
                        path.display()
                    )
                })?;
                if seg.contains('\\') {
                    return Err(format!(
                        "backslash forbidden in ABI filename under contracts/abis: {}",
                        path.display()
                    ));
                }
                parts.push(seg);
            }
            let rel = parts.join("/");
            if out.contains(&rel) {
                return Err(format!(
                    "duplicate normalized ABI path under contracts/abis: {rel}"
                ));
            }
            out.insert(rel);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use alloy_primitives::{Address, B256};
    use hpm_execution_ir::guard_artifact::{
        DETERMINISTIC_DEPLOYMENT_PROXY, HPM_POST_CONDITION_GUARD_INITCODE_KECCAK,
        HPM_POST_CONDITION_GUARD_SALT, HPM_POST_CONDITION_GUARD_V2_INITCODE_KECCAK,
        HPM_POST_CONDITION_GUARD_V2_SALT,
    };
    use hpm_registry::manifest::DeploymentRecipe;
    use hpm_registry::{ContractEntry, ContractRegistry, ManifestFile};

    use super::{
        MIN_CONTRACTS, MIN_DISK_ABIS, ManifestCounts, check_floor, check_guard_pins,
        check_guard_v2_pins, manifest_counts, run,
    };

    const BASE: u64 = 8453;

    fn contracts_dir() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../contracts")
    }

    /// Guard-and-deployer subset of the workspace manifest, parsed once per test process.
    ///
    /// Every caller of [`edited_registry`] exercises [`check_guard_pins`] or
    /// [`check_guard_v2_pins`], which inspect only `PostConditionGuard`, `PostConditionGuardV2`,
    /// and `DeterministicDeployer` entries. Retaining only those archetypes skips re-hashing and
    /// JSON-parsing ~77 unrelated protocol ABIs per mutation while still running full
    /// [`ContractRegistry::from_manifest`] validation (EIP-55, CREATE2, ABI SHA-256 & `JsonAbi`)
    /// on every guard/deployer entry. Full-manifest coverage remains intact in
    /// `verify_contracts_passes_on_the_workspace_manifest`,
    /// `verify_contracts_guard_pins_equal_the_artifact`, and
    /// `verify_contracts_guard_v2_pins_cover_all_four_chains`.
    fn guard_manifest_template() -> &'static ManifestFile {
        static TEMPLATE: std::sync::OnceLock<ManifestFile> = std::sync::OnceLock::new();
        TEMPLATE.get_or_init(|| {
            let raw = std::fs::read_to_string(contracts_dir().join("manifest.toml")).unwrap();
            let mut manifest = ManifestFile::from_toml_str(&raw).unwrap();
            manifest.standards.clear();
            manifest.contracts.retain(|c| {
                matches!(
                    c.archetype.as_str(),
                    "PostConditionGuard" | "PostConditionGuardV2" | "DeterministicDeployer"
                )
            });
            manifest
        })
    }

    /// The workspace manifest's guard/deployer entries with `edit` applied, loaded as a verified
    /// registry.
    fn edited_registry(edit: impl Fn(&mut Vec<ContractEntry>)) -> ContractRegistry {
        let mut manifest = guard_manifest_template().clone();
        edit(&mut manifest.contracts);
        ContractRegistry::from_manifest(&contracts_dir(), &manifest).unwrap()
    }

    fn is_guard(entry: &ContractEntry) -> bool {
        entry.archetype == "PostConditionGuard"
    }

    /// A self-consistent manifest CREATE2 recipe of `initcode_keccak` (the registry loads it) and
    /// the address it deploys to.
    fn create2_entry(
        factory: Address,
        salt: B256,
        initcode_keccak: B256,
    ) -> (String, Option<DeploymentRecipe>) {
        let recipe = DeploymentRecipe::Create2 {
            factory: factory.to_checksum(None),
            salt: salt.to_string(),
            initcode_keccak: initcode_keccak.to_string(),
        };
        let address = factory.create2(salt, initcode_keccak);
        (address.to_checksum(None), Some(recipe))
    }

    fn base_entry<'c>(contracts: &'c [ContractEntry], archetype: &str) -> &'c ContractEntry {
        contracts
            .iter()
            .find(|c| c.chain_id == BASE && c.archetype == archetype)
            .unwrap()
    }

    #[test]
    fn verify_contracts_guard_pins_equal_the_artifact() {
        let registry = ContractRegistry::load_from_dir(&contracts_dir()).unwrap();
        assert_eq!(check_guard_pins(&registry), Ok(2), "Base and Ethereum");
    }

    #[test]
    fn verify_contracts_refuses_a_guard_codehash_that_is_not_the_artifacts() {
        let registry = edited_registry(|contracts| {
            for c in contracts.iter_mut().filter(|c| is_guard(c)) {
                c.codehash = B256::repeat_byte(0x42).to_string();
            }
        });
        let err = check_guard_pins(&registry).unwrap_err();
        assert!(err.contains("is not the guard artifact's"), "{err}");
    }

    #[test]
    fn verify_contracts_refuses_a_guard_address_that_is_not_the_artifacts_create2() {
        // A self-consistent recipe (the registry loads it) for other init code: its CREATE2
        // address is not where the artifact deploys.
        let registry = edited_registry(|contracts| {
            for c in contracts.iter_mut().filter(|c| is_guard(c)) {
                (c.address, c.deployment) = create2_entry(
                    DETERMINISTIC_DEPLOYMENT_PROXY,
                    HPM_POST_CONDITION_GUARD_SALT,
                    B256::repeat_byte(0x1c),
                );
            }
        });
        let err = check_guard_pins(&registry).unwrap_err();
        assert!(
            err.contains("CREATE2 recipe") && err.contains("is not the guard artifact's"),
            "{err}"
        );
    }

    #[test]
    fn verify_contracts_refuses_a_guard_deployed_through_another_pinned_deployer() {
        // The artifact's init code and salt through a second factory that the manifest pins as a
        // DeterministicDeployer: self-consistent, but `ensure_guard` deploys from the proxy only.
        let other_factory = Address::repeat_byte(0xfa);
        let registry = edited_registry(|contracts| {
            let mut deployer = base_entry(contracts, "DeterministicDeployer").clone();
            deployer.id = "second_deterministic_deployer_base".to_owned();
            deployer.address = other_factory.to_checksum(None);
            contracts.push(deployer);
            let guard = contracts
                .iter_mut()
                .find(|c| c.chain_id == BASE && is_guard(c))
                .unwrap();
            (guard.address, guard.deployment) = create2_entry(
                other_factory,
                HPM_POST_CONDITION_GUARD_SALT,
                HPM_POST_CONDITION_GUARD_INITCODE_KECCAK,
            );
        });
        let err = check_guard_pins(&registry).unwrap_err();
        assert!(
            err.starts_with(&format!(
                "hpm_post_condition_guard_v1_base: its CREATE2 recipe (factory {other_factory}, "
            )),
            "{err}"
        );
    }

    #[test]
    fn verify_contracts_refuses_two_guard_pins_on_one_chain() {
        let registry = edited_registry(|contracts| {
            let mut second = base_entry(contracts, "PostConditionGuard").clone();
            second.id = "hpm_post_condition_guard_v1_base_second".to_owned();
            (second.address, second.deployment) = create2_entry(
                DETERMINISTIC_DEPLOYMENT_PROXY,
                B256::repeat_byte(0x5a),
                HPM_POST_CONDITION_GUARD_INITCODE_KECCAK,
            );
            contracts.push(second);
        });
        let err = check_guard_pins(&registry).unwrap_err();
        assert!(
            err.starts_with("chain 8453: the manifest pins more than one PostConditionGuard"),
            "{err}"
        );
    }

    #[test]
    fn verify_contracts_refuses_a_guard_pin_without_a_recipe() {
        let registry = edited_registry(|contracts| {
            for c in contracts.iter_mut().filter(|c| is_guard(c)) {
                c.status = hpm_registry::manifest::DeploymentStatus::Deployed;
                c.deployment = None;
            }
        });
        let err = check_guard_pins(&registry).unwrap_err();
        assert!(
            err.ends_with("a guard pin needs its CREATE2 recipe"),
            "{err}"
        );
    }

    #[test]
    fn verify_contracts_refuses_a_guard_whose_factory_is_not_pinned() {
        let registry = edited_registry(|contracts| {
            contracts.retain(|c| c.archetype != "DeterministicDeployer");
        });
        let err = check_guard_pins(&registry).unwrap_err();
        assert!(
            err.contains("the manifest pins no DeterministicDeployer at"),
            "{err}"
        );
    }

    #[test]
    fn verify_contracts_refuses_a_manifest_without_a_guard_pin() {
        let registry = edited_registry(|contracts| contracts.retain(|c| !is_guard(c)));
        assert_eq!(
            check_guard_pins(&registry),
            Err("the manifest pins no PostConditionGuard".to_owned())
        );
    }

    #[test]
    fn verify_contracts_floors_accept_growth_and_refuse_loss() {
        assert!(check_floor("contracts", MIN_CONTRACTS, MIN_CONTRACTS).is_ok());
        assert!(check_floor("contracts", MIN_CONTRACTS + 4, MIN_CONTRACTS).is_ok());
        let err = check_floor("contracts", MIN_CONTRACTS - 1, MIN_CONTRACTS).unwrap_err();
        assert!(
            err.contains("117 contracts") && err.contains("floor of 118"),
            "{err}"
        );
    }

    #[test]
    fn verify_contracts_counts_contracts_predicted_entries_and_distinct_abis() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let counts = manifest_counts(&root).unwrap();
        assert!(counts.contracts >= MIN_CONTRACTS, "{counts:?}");
        assert!(counts.abis >= MIN_DISK_ABIS, "{counts:?}");
        assert!(
            counts.predicted >= 2,
            "the guard is predicted on Base and Ethereum until owner action O3: {counts:?}"
        );
        assert!(counts.predicted < counts.contracts, "{counts:?}");
    }

    #[test]
    fn verify_contracts_counts_a_shared_abi_once() {
        let manifest = ManifestFile::from_toml_str(
            r#"
schema_version = "1.0.0"
hash_algorithm = "sha256"
codehash_algorithm = "keccak256"
verification_policy = "rpc-only-codehash-plus-sourcify-abi"
verified_blocks = {}

[[standards]]
id = "erc20"
abi_path = "abis/standards/ERC20.json"
abi_sha256 = "00"
abi_entries = 1

[[contracts]]
id = "a"
protocol = "p"
version = "1"
tier = 1
archetype = "PostConditionGuard"
chain_id = 1
chain_name = "ethereum"
address = "0x0000000000000000000000000000000000000001"
abi_path = "abis/standards/ERC20.json"
abi_sha256 = "00"
abi_entries = 1
abi_source = "test"
codehash = "0x01"
proxy_kind = "None"
verified_at_block = 1
verified_rpc = "test"
source_repo = "test"
status = "predicted"
"#,
        )
        .unwrap();
        assert_eq!(
            ManifestCounts::of(&manifest),
            ManifestCounts {
                contracts: 1,
                predicted: 1,
                abis: 1,
            }
        );
    }

    #[test]
    fn verify_contracts_passes_on_the_workspace_manifest() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let summary_a = run(&root).unwrap();
        let summary_b = run(&root).unwrap();
        assert!(
            summary_a.starts_with("verify-contracts PASS"),
            "{summary_a}"
        );
        assert_eq!(
            summary_a, summary_b,
            "parallel verify-contracts summary must be byte-identical across runs"
        );
    }

    #[test]
    fn verify_contracts_reports_manifest_divergence_before_registry_errors() {
        let scratch = crate::scratch::Scratch::new("verify-contracts-diverge");
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let toml_raw = std::fs::read_to_string(root.join("contracts/manifest.toml")).unwrap();
        let mut json_manifest = ManifestFile::from_toml_str(&toml_raw).unwrap();
        json_manifest.standards.clear();
        let json_raw = serde_json::to_string_pretty(&json_manifest).unwrap();
        scratch.write("contracts/manifest.toml", &toml_raw);
        scratch.write("contracts/manifest.json", &json_raw);
        std::fs::create_dir_all(scratch.root().join("contracts/abis")).unwrap();

        let err = run(scratch.root()).unwrap_err();
        assert_eq!(
            err,
            "manifest.toml and manifest.json diverge (parity check failed!)"
        );
    }

    #[test]
    fn verify_contracts_reports_abi_hash_tamper_through_parallel_prewarm() {
        let scratch = crate::scratch::Scratch::new("verify-contracts-abi-tamper");
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let toml_raw = std::fs::read_to_string(root.join("contracts/manifest.toml")).unwrap();
        let json_raw = std::fs::read_to_string(root.join("contracts/manifest.json")).unwrap();
        scratch.write("contracts/manifest.toml", &toml_raw);
        scratch.write("contracts/manifest.json", &json_raw);
        let manifest = ManifestFile::from_toml_str(&toml_raw).unwrap();
        let first_abi = &manifest.standards.first().unwrap().abi_path;
        scratch.write(&format!("contracts/{first_abi}"), "[]");

        let err = run(scratch.root()).unwrap_err();
        assert!(
            err.starts_with("ContractRegistry verification failed:"),
            "{err}"
        );
    }

    #[test]
    fn streaming_abi_validator_rejects_duplicate_constructor_bad_count_and_trailing_bytes() {
        use alloy_primitives::B256;
        use sha2::{Digest as _, Sha256};

        let sha = |b: &[u8]| B256::from_slice(&Sha256::digest(b));
        let valid = br#"[{"type":"constructor","inputs":[],"stateMutability":"nonpayable"},{"type":"function","name":"foo","inputs":[],"outputs":[],"stateMutability":"view"}]"#;
        assert!(super::verify_abi_bytes_streaming(valid, sha(valid), 2));
        assert!(!super::verify_abi_bytes_streaming(valid, sha(valid), 1));
        assert!(!super::verify_abi_bytes_streaming(valid, B256::ZERO, 2));

        let dup_ctor = br#"[{"type":"constructor","inputs":[],"stateMutability":"nonpayable"},{"type":"constructor","inputs":[],"stateMutability":"nonpayable"}]"#;
        assert!(!super::verify_abi_bytes_streaming(
            dup_ctor,
            sha(dup_ctor),
            2
        ));

        let trailing = br#"[{"type":"receive","stateMutability":"payable"}] trailing"#;
        assert!(!super::verify_abi_bytes_streaming(
            trailing,
            sha(trailing),
            1
        ));
    }

    #[test]
    fn verify_contracts_guard_v2_pins_cover_all_four_chains() {
        let registry = ContractRegistry::load_from_dir(&contracts_dir()).unwrap();
        assert_eq!(
            check_guard_v2_pins(&registry),
            Ok(4),
            "Ethereum, Optimism, Base, and Arbitrum"
        );
    }

    #[test]
    fn verify_contracts_refuses_tampered_or_missing_guard_v2_pins() {
        let bad_hash = edited_registry(|contracts| {
            for c in contracts
                .iter_mut()
                .filter(|c| c.archetype == "PostConditionGuardV2")
            {
                c.codehash = B256::repeat_byte(0x99).to_string();
            }
        });
        let err = check_guard_v2_pins(&bad_hash).unwrap_err();
        assert!(err.contains("is not the v2 guard artifact's"), "{err}");

        let bad_recipe = edited_registry(|contracts| {
            for c in contracts
                .iter_mut()
                .filter(|c| c.archetype == "PostConditionGuardV2")
            {
                (c.address, c.deployment) = create2_entry(
                    DETERMINISTIC_DEPLOYMENT_PROXY,
                    HPM_POST_CONDITION_GUARD_V2_SALT,
                    B256::repeat_byte(0x2d),
                );
            }
        });
        let err = check_guard_v2_pins(&bad_recipe).unwrap_err();
        assert!(
            err.contains("CREATE2 recipe") && err.contains("is not the v2 guard artifact's"),
            "{err}"
        );

        let missing_chain = edited_registry(|contracts| {
            contracts.retain(|c| c.id != "hpm_post_condition_guard_v2_arb");
        });
        let err = check_guard_v2_pins(&missing_chain).unwrap_err();
        assert!(
            err.contains("chain 42161: the manifest pins no PostConditionGuardV2"),
            "{err}"
        );

        let duplicate = edited_registry(|contracts| {
            let mut second = base_entry(contracts, "PostConditionGuardV2").clone();
            second.id = "hpm_post_condition_guard_v2_base_second".to_owned();
            (second.address, second.deployment) = create2_entry(
                DETERMINISTIC_DEPLOYMENT_PROXY,
                B256::repeat_byte(0x7e),
                HPM_POST_CONDITION_GUARD_V2_INITCODE_KECCAK,
            );
            contracts.push(second);
        });
        let err = check_guard_v2_pins(&duplicate).unwrap_err();
        assert!(
            err.starts_with("chain 8453: the manifest pins more than one PostConditionGuardV2"),
            "{err}"
        );
    }

    #[test]
    fn fast_swar_abi_validator_matches_serde_across_all_workspace_abis_and_edge_cases() {
        use std::fs;
        use std::path::PathBuf;

        use serde::de::Deserializer as _;
        use sha2::{Digest as _, Sha256};

        use super::{
            MIN_DISK_ABIS, StreamingAbiValidator, collect_unique_abi_specs, read_manifest,
            try_validate_abi_json_fast, verify_abi_bytes_streaming,
        };

        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
        let contracts_dir = root.join("contracts");
        let manifest = read_manifest(&contracts_dir.join("manifest.toml")).unwrap();
        let specs = collect_unique_abi_specs(&manifest).unwrap();
        assert!(specs.len() >= MIN_DISK_ABIS);

        let mut fast_hits = 0usize;
        for (rel_path, expected_sha, expected_entries) in specs {
            let raw = fs::read(contracts_dir.join(rel_path)).unwrap();
            let fast = try_validate_abi_json_fast(&raw);
            assert_eq!(
                fast,
                Some(expected_entries),
                "workspace ABI {rel_path} should hit zero-alloc SWAR fast path with exact count"
            );
            fast_hits += 1;

            let mut de = serde_json::Deserializer::from_slice(&raw);
            let serde_count = de.deserialize_seq(StreamingAbiValidator).unwrap();
            assert!(de.end().is_ok());
            assert_eq!(fast, Some(serde_count));
            assert!(verify_abi_bytes_streaming(
                &raw,
                expected_sha,
                expected_entries
            ));
        }
        assert!(fast_hits >= MIN_DISK_ABIS);

        // Valid edge cases: empty ABI, fixed-size arrays, legacy constant/payable, fallback+receive.
        let valid_cases = [
            b"[]".as_slice(),
            br#"[{"type":"constructor","inputs":[{"name":"a","type":"uint256[2]"}],"payable":false},{"type":"fallback","stateMutability":"payable"},{"type":"receive","stateMutability":"payable"},{"type":"function","name":"f","inputs":[{"name":"x","type":"tuple[]","components":[{"name":"v","type":"bytes32[4]"}]}],"outputs":[],"constant":true,"payable":false},{"type":"event","name":"E","inputs":[{"name":"who","type":"address","indexed":true}],"anonymous":false},{"type":"error","name":"Err","inputs":[]}]"#,
        ];
        for raw in valid_cases {
            let mut de = serde_json::Deserializer::from_slice(raw);
            let expected = de.deserialize_seq(StreamingAbiValidator).unwrap();
            assert!(de.end().is_ok());
            assert_eq!(try_validate_abi_json_fast(raw), Some(expected));
        }

        // Fallback-valid cases: custom/exotic type specifiers or escapes decline fast path and
        // delegate seamlessly to `StreamingAbiValidator` with identical acceptance.
        let fallback_valid_cases = [
            br#"[{"type":"function","name":"f","inputs":[{"name":"x","type":"uint7"}],"outputs":[]}]"#.as_slice(),
            br#"[{"type":"function","name":"f","inputs":[{"name":"x","type":"bytes33"}],"outputs":[]}]"#,
            br#"[{"type":"function","name":"f","inputs":[{"name":"x","type":"uint256","internalType":"struct \"A\""}],"outputs":[]}]"#,
        ];
        for raw in fallback_valid_cases {
            assert_eq!(try_validate_abi_json_fast(raw), None);
            let sha = B256::from_slice(&Sha256::digest(raw));
            assert!(verify_abi_bytes_streaming(raw, sha, 1));
        }

        // Invalid cases: fast path must reject (return None) and verify_abi_bytes_streaming must fail.
        let invalid_cases = [
            // indexed on function param
            br#"[{"type":"function","name":"f","inputs":[{"name":"a","type":"address","indexed":true}],"outputs":[]}]"#.as_slice(),
            // indexed inside tuple components of event
            br#"[{"type":"event","name":"E","inputs":[{"name":"t","type":"tuple","indexed":false,"components":[{"name":"x","type":"uint256","indexed":true}]}],"anonymous":false}]"#,
            // payable && constant without stateMutability
            br#"[{"type":"function","name":"f","inputs":[],"outputs":[],"payable":true,"constant":true}]"#,
            // duplicate constructor / fallback / receive
            br#"[{"type":"constructor","inputs":[]},{"type":"constructor","inputs":[]}]"#,
            br#"[{"type":"fallback"},{"type":"fallback"}]"#,
            br#"[{"type":"receive"},{"type":"receive"}]"#,
            // invalid identifier and invalid solidity types
            br#"[{"type":"function","name":"9bad","inputs":[],"outputs":[]}]"#,
            br#"[{"type":"function","name":"f","inputs":[{"name":"x","type":""}],"outputs":[]}]"#,
            br#"[{"type":"function","name":"f","inputs":[{"name":"x","type":"uint256[bad]"}],"outputs":[]}]"#,
            br#"[{"type":"function","name":"f","inputs":[{"name":"x","type":"uint256[0]"}],"outputs":[]}]"#,
            br#"[{"type":"function","name":"f","inputs":[{"name":"x","type":"address","components":[{"name":"a","type":"uint256"}]}],"outputs":[]}]"#,
            // missing required fields and malformed JSON
            br#"[{"type":"function","name":"f","inputs":[]}]"#,
            br#"[{"type":"event","name":"E","inputs":[]}]"#,
            b"[] trailing",
        ];
        for raw in invalid_cases {
            assert_eq!(
                try_validate_abi_json_fast(raw),
                None,
                "fast path must reject invalid ABI: {}",
                String::from_utf8_lossy(raw)
            );
            let sha = B256::from_slice(&Sha256::digest(raw));
            assert!(
                !verify_abi_bytes_streaming(raw, sha, 1),
                "streaming verifier must reject invalid ABI: {}",
                String::from_utf8_lossy(raw)
            );
        }
    }
}
