//! Serde schema for `contracts/manifest.toml` and `contracts/manifest.json` parity verification.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::verify::ProxyKind;

/// Standard ABI entry in `[[standards]]` (e.g., `erc20`, `erc4626`, `erc721`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StandardEntry {
    /// Standard identifier (e.g. `"erc20"`).
    pub id: String,
    /// Relative path beneath `contracts/` (e.g. `"abis/standards/ERC20.json"`).
    pub abi_path: String,
    /// Lowercase hex SHA-256 digest of the ABI JSON file on disk (64 hex chars, no `0x`).
    pub abi_sha256: String,
    /// Exact number of top-level entries in the JSON ABI array.
    pub abi_entries: usize,
}

/// Live-verified contract entry in `[[contracts]]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContractEntry {
    /// Unique contract identifier (e.g., `"weth_eth"`).
    pub id: String,
    /// Protocol family slug (e.g., `"aerodrome"`, `"aave-v4"`, `"pendle"`).
    pub protocol: String,
    /// Protocol version string (e.g., `"v2"`, `"v4"`, `"9"`).
    pub version: String,
    /// Integration priority tier (`1`, `2`, `3`).
    pub tier: u8,
    /// Archetype name matching `hpm_domain::ProtocolArchetype`.
    pub archetype: String,
    /// Numeric EVM chain ID (`1`, `10`, `8453`, `42161`).
    pub chain_id: u64,
    /// Human-readable chain name (`"ethereum"`, `"base"`, `"optimism"`, `"arbitrum"`).
    pub chain_name: String,
    /// Strictly EIP-55 checksummed contract address.
    pub address: String,
    /// Relative path beneath `contracts/` to the verified JSON ABI file.
    pub abi_path: String,
    /// Lowercase hex SHA-256 digest of the ABI JSON file on disk.
    pub abi_sha256: String,
    /// Exact number of top-level entries in the JSON ABI array.
    pub abi_entries: usize,
    /// Provenance tag describing ABI acquisition (e.g., `"sourcify-v2:exact_match"`).
    pub abi_source: String,
    /// `0x`-prefixed `keccak256` hash of live runtime bytecode at `address`.
    pub codehash: String,
    /// Proxy delegation classification.
    pub proxy_kind: ProxyKind,
    /// Optional EIP-55 checksummed implementation address (when `proxy_kind` != None/Diamond).
    #[serde(default)]
    pub implementation: Option<String>,
    /// Optional `0x`-prefixed `keccak256` hash of runtime bytecode at `implementation`.
    #[serde(default)]
    pub implementation_codehash: Option<String>,
    /// Optional EIP-55 checksummed EIP-1967 beacon contract address (when `proxy_kind == Eip1967Beacon`).
    #[serde(default)]
    pub beacon_address: Option<String>,
    /// Optional `0x`-prefixed `keccak256` hash of runtime bytecode at `beacon_address`.
    #[serde(default)]
    pub beacon_codehash: Option<String>,
    /// Block number at which bytecode and proxy slots were live-verified; for a
    /// [`DeploymentStatus::Predicted`] entry, the block at which its address was seen without code.
    pub verified_at_block: u64,
    /// RPC endpoint used during development-time manifest verification.
    pub verified_rpc: String,
    /// Upstream source repository identifier.
    pub source_repo: String,
    /// Whether the contract is on chain (`"deployed"`, the default) or only predicted
    /// (`"predicted"`, design §5.11).
    #[serde(default, skip_serializing_if = "DeploymentStatus::is_deployed")]
    pub status: DeploymentStatus,
    /// How anyone can deploy the contract at `address` (the guard's CREATE2 recipe, design §11.5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment: Option<DeploymentRecipe>,
    /// First block of an ERC-721 collection that holds bound resources: where the operator scan
    /// starts (DD-45).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_block: Option<u64>,
}

/// Whether a manifest contract exists on chain yet (design §5.11).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed lifecycle of a manifest pin: on chain, or predicted until someone deploys it"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeploymentStatus {
    /// Live-verified on chain at `verified_at_block`.
    #[default]
    Deployed,
    /// The address follows from `deployment`, but no code is there yet: every use verifies the
    /// address live first and fails closed without code.
    Predicted,
}

impl DeploymentStatus {
    /// `true` for [`Self::Deployed`] (the manifest leaves it unstated).
    #[must_use]
    pub const fn is_deployed(&self) -> bool {
        matches!(self, Self::Deployed)
    }
}

/// A recipe that deploys a manifest contract at its address on every chain where the factory
/// exists (`deployment = { kind = "create2", ... }`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed deployment kinds of the manifest; CREATE2 through a factory is the only one"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DeploymentRecipe {
    /// `CREATE2` by `factory` with `salt` over an init code whose `keccak256` is
    /// `initcode_keccak`: the address is `keccak256(0xff ‖ factory ‖ salt ‖ initcode_keccak)[12:]`.
    Create2 {
        /// EIP-55 checksummed factory address (the deterministic deployment proxy).
        factory: String,
        /// `0x`-prefixed 32-byte CREATE2 salt.
        salt: String,
        /// `0x`-prefixed `keccak256` of the init code.
        initcode_keccak: String,
    },
}

/// Root manifest document shared verbatim by `contracts/manifest.toml` and `contracts/manifest.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestFile {
    /// Manifest schema version (`"1.0.0"`).
    pub schema_version: String,
    /// Hash algorithm for ABI digests (`"sha256"`).
    pub hash_algorithm: String,
    /// Hash algorithm for EVM runtime codehashes (`"keccak256"`).
    pub codehash_algorithm: String,
    /// Verification policy identifier.
    pub verification_policy: String,
    /// Per-chain pinned verification block numbers keyed by decimal chain ID string.
    pub verified_blocks: BTreeMap<String, u64>,
    /// Canonical standard ABIs (`erc20`, `erc4626`, `erc721`).
    pub standards: Vec<StandardEntry>,
    /// Every pinned contract, live-verified or predicted.
    pub contracts: Vec<ContractEntry>,
}

impl ManifestFile {
    /// Parses a `manifest.toml` document.
    ///
    /// Uses a strict single-pass fast path for canonical `contracts/manifest.toml` layouts and
    /// falls back to `toml::from_str` on any non-canonical syntax or validation error so valid
    /// TOML and `toml::de::Error` diagnostics stay 100% identical.
    ///
    /// # Errors
    ///
    /// Returns a `toml::de::Error` if the TOML syntax or schema is invalid.
    pub fn from_toml_str(src: &str) -> Result<Self, toml::de::Error> {
        if let Some(parsed) = parse_manifest_toml_fast(src) {
            return Ok(parsed);
        }
        toml::from_str(src)
    }

    /// Parses a `manifest.json` document.
    ///
    /// # Errors
    ///
    /// Returns a `serde_json::Error` if the JSON syntax or schema is invalid.
    pub fn from_json_str(src: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(src)
    }
}

#[derive(Clone, Copy)]
enum FastSection {
    Root,
    VerifiedBlocks,
    Standard,
    Contract,
}

#[derive(Default)]
struct StandardBuilder {
    id: Option<String>,
    abi_path: Option<String>,
    abi_sha256: Option<String>,
    abi_entries: Option<usize>,
}

impl StandardBuilder {
    fn build(self) -> Option<StandardEntry> {
        Some(StandardEntry {
            id: self.id?,
            abi_path: self.abi_path?,
            abi_sha256: self.abi_sha256?,
            abi_entries: self.abi_entries?,
        })
    }
}

#[derive(Default)]
struct ContractBuilder {
    id: Option<String>,
    protocol: Option<String>,
    version: Option<String>,
    tier: Option<u8>,
    archetype: Option<String>,
    chain_id: Option<u64>,
    chain_name: Option<String>,
    address: Option<String>,
    abi_path: Option<String>,
    abi_sha256: Option<String>,
    abi_entries: Option<usize>,
    abi_source: Option<String>,
    codehash: Option<String>,
    proxy_kind: Option<ProxyKind>,
    implementation: Option<String>,
    implementation_codehash: Option<String>,
    beacon_address: Option<String>,
    beacon_codehash: Option<String>,
    verified_at_block: Option<u64>,
    verified_rpc: Option<String>,
    source_repo: Option<String>,
    status: Option<DeploymentStatus>,
    deployment: Option<DeploymentRecipe>,
    first_block: Option<u64>,
}

impl ContractBuilder {
    fn build(self) -> Option<ContractEntry> {
        Some(ContractEntry {
            id: self.id?,
            protocol: self.protocol?,
            version: self.version?,
            tier: self.tier?,
            archetype: self.archetype?,
            chain_id: self.chain_id?,
            chain_name: self.chain_name?,
            address: self.address?,
            abi_path: self.abi_path?,
            abi_sha256: self.abi_sha256?,
            abi_entries: self.abi_entries?,
            abi_source: self.abi_source?,
            codehash: self.codehash?,
            proxy_kind: self.proxy_kind?,
            implementation: self.implementation,
            implementation_codehash: self.implementation_codehash,
            beacon_address: self.beacon_address,
            beacon_codehash: self.beacon_codehash,
            verified_at_block: self.verified_at_block?,
            verified_rpc: self.verified_rpc?,
            source_repo: self.source_repo?,
            status: self.status.unwrap_or(DeploymentStatus::Deployed),
            deployment: self.deployment,
            first_block: self.first_block,
        })
    }
}

#[inline]
fn trim_toml_ws(s: &str) -> &str {
    let bytes = s.as_bytes();
    let (Some(&first), Some(&last)) = (bytes.first(), bytes.last()) else {
        return "";
    };
    if first != b' ' && first != b'\t' && last != b' ' && last != b'\t' {
        return s;
    }
    let Some(start) = bytes.iter().position(|&b| b != b' ' && b != b'\t') else {
        return "";
    };
    let Some(end) = bytes.iter().rposition(|&b| b != b' ' && b != b'\t') else {
        return "";
    };
    s.get(start..=end).unwrap_or("")
}

#[inline]
fn is_valid_toml_comment(comment: &str) -> bool {
    comment
        .bytes()
        .all(|b| b == b'\t' || (b >= 0x20 && b != 0x7f))
}

#[inline]
fn is_plain_basic_str_body(inner: &str) -> bool {
    inner.bytes().fold(0u8, |bad, b| {
        bad | u8::from(b == b'"') | u8::from(b == b'\\') | u8::from(b < 0x20) | u8::from(b == 0x7f)
    }) == 0
}

#[inline]
fn parse_basic_str_exact(raw: &str) -> Option<&str> {
    let inner = raw.strip_prefix('"')?.strip_suffix('"')?;
    is_plain_basic_str_body(inner).then_some(inner)
}

#[inline]
fn parse_basic_str(raw: &str) -> Option<&str> {
    let after_open = raw.strip_prefix('"')?;
    if let Some(inner) = after_open.strip_suffix('"') {
        return is_plain_basic_str_body(inner).then_some(inner);
    }
    let close_offset = after_open.bytes().position(|b| b == b'"')?;
    let inner = after_open.get(..close_offset)?;
    if !is_plain_basic_str_body(inner) {
        return None;
    }
    let trailing = trim_toml_ws(after_open.get(close_offset.checked_add(1)?..)?);
    if trailing.is_empty() || (trailing.starts_with('#') && is_valid_toml_comment(trailing)) {
        Some(inner)
    } else {
        None
    }
}

#[inline]
fn parse_u64_val(raw: &str) -> Option<u64> {
    let digits = if let Some((head, comment)) = raw.split_once('#') {
        if !is_valid_toml_comment(comment) {
            return None;
        }
        trim_toml_ws(head)
    } else {
        raw
    };
    let bytes = digits.as_bytes();
    let first = *bytes.first()?;
    if bytes.len() > 1 && first == b'0' {
        return None;
    }
    let mut val = 0u64;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val
            .checked_mul(10)?
            .checked_add(u64::from(b.wrapping_sub(b'0')))?;
    }
    Some(val)
}

#[inline]
fn set_once<T>(slot: &mut Option<T>, val: T) -> Option<()> {
    if slot.is_some() {
        return None;
    }
    *slot = Some(val);
    Some(())
}

fn parse_deployment_inline(raw: &str) -> Option<DeploymentRecipe> {
    let after_open = raw.strip_prefix('{')?;
    let mut close_offset: Option<usize> = None;
    let mut in_str = false;
    for (idx, b) in after_open.bytes().enumerate() {
        if b == b'\\' || b < 0x20 || b == 0x7f {
            return None;
        }
        if b == b'"' {
            in_str = !in_str;
        } else if !in_str && b == b'}' {
            close_offset = Some(idx);
            break;
        }
    }
    let close = close_offset?;
    let trailing = trim_toml_ws(after_open.get(close.checked_add(1)?..)?);
    if !(trailing.is_empty() || (trailing.starts_with('#') && is_valid_toml_comment(trailing))) {
        return None;
    }
    let inner = after_open.get(..close)?;
    if trim_toml_ws(inner).is_empty() {
        return None;
    }

    let mut kind: Option<&str> = None;
    let mut factory: Option<String> = None;
    let mut salt: Option<String> = None;
    let mut initcode_keccak: Option<String> = None;

    let mut rem = inner;
    loop {
        let mut comma_offset: Option<usize> = None;
        let mut q = false;
        for (idx, b) in rem.bytes().enumerate() {
            if b == b'"' {
                q = !q;
            } else if !q && b == b',' {
                comma_offset = Some(idx);
                break;
            }
        }
        let (part, next_rem) = match comma_offset {
            Some(idx) => (rem.get(..idx)?, Some(rem.get(idx.checked_add(1)?..)?)),
            None => (rem, None),
        };
        let trimmed_part = trim_toml_ws(part);
        let (raw_k, raw_v) = trimmed_part.split_once('=')?;
        let key = trim_toml_ws(raw_k);
        let val = parse_basic_str_exact(trim_toml_ws(raw_v))?;
        match key {
            "kind" => set_once(&mut kind, val)?,
            "factory" => set_once(&mut factory, String::from(val))?,
            "salt" => set_once(&mut salt, String::from(val))?,
            "initcode_keccak" => set_once(&mut initcode_keccak, String::from(val))?,
            _ => return None,
        }
        match next_rem {
            Some(rest) => rem = rest,
            None => break,
        }
    }

    if kind? != "create2" {
        return None;
    }
    Some(DeploymentRecipe::Create2 {
        factory: factory?,
        salt: salt?,
        initcode_keccak: initcode_keccak?,
    })
}

fn parse_verified_block_entry(
    key: &str,
    val: &str,
    verified_blocks: &mut Option<BTreeMap<String, u64>>,
) -> Option<()> {
    let decoded_key = if key.starts_with('"') {
        parse_basic_str_exact(key)?
    } else if !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        key
    } else {
        return None;
    };
    let block_num = parse_u64_val(val)?;
    let map = verified_blocks.as_mut()?;
    if map.insert(String::from(decoded_key), block_num).is_some() {
        return None;
    }
    Some(())
}

fn parse_standard_field(key: &str, val: &str, sb: &mut StandardBuilder) -> Option<()> {
    match key {
        "id" => set_once(&mut sb.id, String::from(parse_basic_str(val)?)),
        "abi_path" => set_once(&mut sb.abi_path, String::from(parse_basic_str(val)?)),
        "abi_sha256" => set_once(&mut sb.abi_sha256, String::from(parse_basic_str(val)?)),
        "abi_entries" => set_once(
            &mut sb.abi_entries,
            usize::try_from(parse_u64_val(val)?).ok()?,
        ),
        _ => None,
    }
}

fn parse_proxy_kind(val: &str) -> Option<ProxyKind> {
    match parse_basic_str(val)? {
        "None" => Some(ProxyKind::None),
        "Eip1967" => Some(ProxyKind::Eip1967),
        "Eip1967Beacon" => Some(ProxyKind::Eip1967Beacon),
        "Eip1167Clone" => Some(ProxyKind::Eip1167Clone),
        "Eip2535Diamond" => Some(ProxyKind::Eip2535Diamond),
        "CompoundUnitroller" => Some(ProxyKind::CompoundUnitroller),
        "CompoundMTokenDelegator" => Some(ProxyKind::CompoundMTokenDelegator),
        "NativePrecompile" => Some(ProxyKind::NativePrecompile),
        _ => None,
    }
}

fn parse_contract_field(key: &str, val: &str, cb: &mut ContractBuilder) -> Option<()> {
    match key {
        "id" => set_once(&mut cb.id, String::from(parse_basic_str(val)?)),
        "protocol" => set_once(&mut cb.protocol, String::from(parse_basic_str(val)?)),
        "version" => set_once(&mut cb.version, String::from(parse_basic_str(val)?)),
        "tier" => set_once(&mut cb.tier, u8::try_from(parse_u64_val(val)?).ok()?),
        "archetype" => set_once(&mut cb.archetype, String::from(parse_basic_str(val)?)),
        "chain_id" => set_once(&mut cb.chain_id, parse_u64_val(val)?),
        "chain_name" => set_once(&mut cb.chain_name, String::from(parse_basic_str(val)?)),
        "address" => set_once(&mut cb.address, String::from(parse_basic_str(val)?)),
        "abi_path" => set_once(&mut cb.abi_path, String::from(parse_basic_str(val)?)),
        "abi_sha256" => set_once(&mut cb.abi_sha256, String::from(parse_basic_str(val)?)),
        "abi_entries" => set_once(
            &mut cb.abi_entries,
            usize::try_from(parse_u64_val(val)?).ok()?,
        ),
        "abi_source" => set_once(&mut cb.abi_source, String::from(parse_basic_str(val)?)),
        "codehash" => set_once(&mut cb.codehash, String::from(parse_basic_str(val)?)),
        "proxy_kind" => set_once(&mut cb.proxy_kind, parse_proxy_kind(val)?),
        "implementation" => set_once(&mut cb.implementation, String::from(parse_basic_str(val)?)),
        "implementation_codehash" => set_once(
            &mut cb.implementation_codehash,
            String::from(parse_basic_str(val)?),
        ),
        "beacon_address" => set_once(&mut cb.beacon_address, String::from(parse_basic_str(val)?)),
        "beacon_codehash" => set_once(&mut cb.beacon_codehash, String::from(parse_basic_str(val)?)),
        "verified_at_block" => set_once(&mut cb.verified_at_block, parse_u64_val(val)?),
        "verified_rpc" => set_once(&mut cb.verified_rpc, String::from(parse_basic_str(val)?)),
        "source_repo" => set_once(&mut cb.source_repo, String::from(parse_basic_str(val)?)),
        "status" => {
            let status = match parse_basic_str(val)? {
                "deployed" => DeploymentStatus::Deployed,
                "predicted" => DeploymentStatus::Predicted,
                _ => return None,
            };
            set_once(&mut cb.status, status)
        }
        "deployment" => set_once(&mut cb.deployment, parse_deployment_inline(val)?),
        "first_block" => set_once(&mut cb.first_block, parse_u64_val(val)?),
        _ => None,
    }
}

struct FastManifestParser {
    section: FastSection,
    schema_version: Option<String>,
    hash_algorithm: Option<String>,
    codehash_algorithm: Option<String>,
    verification_policy: Option<String>,
    verified_blocks: Option<BTreeMap<String, u64>>,
    standards: Vec<StandardEntry>,
    explicit_empty_standards: bool,
    contracts: Vec<ContractEntry>,
    cur_std: Option<StandardBuilder>,
    cur_contract: Option<ContractBuilder>,
}

impl FastManifestParser {
    fn new(src_len: usize) -> Self {
        Self {
            section: FastSection::Root,
            schema_version: None,
            hash_algorithm: None,
            codehash_algorithm: None,
            verification_policy: None,
            verified_blocks: None,
            standards: Vec::with_capacity(4),
            explicit_empty_standards: false,
            contracts: Vec::with_capacity(src_len / 700),
            cur_std: None,
            cur_contract: None,
        }
    }

    fn flush_active_entry(&mut self) -> Option<()> {
        if let Some(sb) = self.cur_std.take() {
            self.standards.push(sb.build()?);
        }
        if let Some(cb) = self.cur_contract.take() {
            self.contracts.push(cb.build()?);
        }
        Some(())
    }

    fn parse_header(&mut self, line: &str) -> Option<()> {
        let header = if let Some((head, comment)) = line.split_once('#') {
            if !is_valid_toml_comment(comment) {
                return None;
            }
            trim_toml_ws(head)
        } else {
            line
        };
        self.flush_active_entry()?;
        match header {
            "[verified_blocks]" => {
                if self.verified_blocks.is_some() {
                    return None;
                }
                self.verified_blocks = Some(BTreeMap::new());
                self.section = FastSection::VerifiedBlocks;
            }
            "[[standards]]" if !self.explicit_empty_standards => {
                self.cur_std = Some(StandardBuilder::default());
                self.section = FastSection::Standard;
            }
            "[[contracts]]" => {
                self.cur_contract = Some(ContractBuilder::default());
                self.section = FastSection::Contract;
            }
            _ => return None,
        }
        Some(())
    }

    fn parse_kv(&mut self, line: &str) -> Option<()> {
        let (raw_key, raw_val) = line.split_once('=')?;
        if raw_key.contains('#') {
            return None;
        }
        let key = trim_toml_ws(raw_key);
        let val = trim_toml_ws(raw_val);
        match self.section {
            FastSection::Root => match key {
                // Registries with only deployment-specific ABIs use an empty array.
                // TOML forbids later extending that array with [[standards]].
                "standards" if val == "[]" && !self.explicit_empty_standards => {
                    self.explicit_empty_standards = true;
                    Some(())
                }
                "schema_version" => set_once(
                    &mut self.schema_version,
                    String::from(parse_basic_str(val)?),
                ),
                "hash_algorithm" => set_once(
                    &mut self.hash_algorithm,
                    String::from(parse_basic_str(val)?),
                ),
                "codehash_algorithm" => set_once(
                    &mut self.codehash_algorithm,
                    String::from(parse_basic_str(val)?),
                ),
                "verification_policy" => set_once(
                    &mut self.verification_policy,
                    String::from(parse_basic_str(val)?),
                ),
                _ => None,
            },
            FastSection::VerifiedBlocks => {
                parse_verified_block_entry(key, val, &mut self.verified_blocks)
            }
            FastSection::Standard => parse_standard_field(key, val, self.cur_std.as_mut()?),
            FastSection::Contract => parse_contract_field(key, val, self.cur_contract.as_mut()?),
        }
    }

    fn finish(mut self) -> Option<ManifestFile> {
        self.flush_active_entry()?;
        if (self.standards.is_empty() && !self.explicit_empty_standards)
            || self.contracts.is_empty()
        {
            return None;
        }
        Some(ManifestFile {
            schema_version: self.schema_version?,
            hash_algorithm: self.hash_algorithm?,
            codehash_algorithm: self.codehash_algorithm?,
            verification_policy: self.verification_policy?,
            verified_blocks: self.verified_blocks?,
            standards: self.standards,
            contracts: self.contracts,
        })
    }
}

fn parse_manifest_toml_fast(src: &str) -> Option<ManifestFile> {
    let mut parser = FastManifestParser::new(src.len());
    let mut rest = src;
    while !rest.is_empty() {
        let raw_line = if let Some((line, tail)) = rest.split_once('\n') {
            rest = tail;
            line.strip_suffix('\r').unwrap_or(line)
        } else {
            let line = rest;
            rest = "";
            line
        };

        let line = trim_toml_ws(raw_line);
        if line.is_empty() {
            continue;
        }
        if let Some(comment) = line.strip_prefix('#') {
            if !is_valid_toml_comment(comment) {
                return None;
            }
            continue;
        }
        if line.starts_with('[') {
            parser.parse_header(line)?;
        } else {
            parser.parse_kv(line)?;
        }
    }
    parser.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_valid_toml() -> String {
        String::from(
            "schema_version = \"1.0.0\"\n\
             hash_algorithm = \"sha256\"\n\
             codehash_algorithm = \"keccak256\"\n\
             verification_policy = \"rpc-only\"\n\
             \n\
             [verified_blocks]\n\
             \"1\" = 26514793\n\
             8453 = 0\n\
             \n\
             [[standards]]\n\
             id = \"erc20\"\n\
             abi_path = \"abis/standards/ERC20.json\"\n\
             abi_sha256 = \"aaaa\"\n\
             abi_entries = 11\n\
             \n\
             [[contracts]]\n\
             id = \"weth_eth\"\n\
             protocol = \"weth\"\n\
             version = \"9\"\n\
             tier = 1\n\
             archetype = \"WrappedNative\"\n\
             chain_id = 1\n\
             chain_name = \"ethereum\"\n\
             address = \"0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2\"\n\
             abi_path = \"abis/weth/WETH9.json\"\n\
             abi_sha256 = \"bbbb\"\n\
             abi_entries = 16\n\
             abi_source = \"sourcify-v2:match\"\n\
             codehash = \"0xcccc\"\n\
             proxy_kind = \"None\"\n\
             verified_at_block = 26514793\n\
             verified_rpc = \"https://ethereum-rpc.publicnode.com\"\n\
             source_repo = \"gnosis/canonical-weth\"\n\
             status = \"predicted\"\n\
             first_block = 42\n\
             deployment = { kind = \"create2\", factory = \"0x1111\", salt = \"0x2222\", initcode_keccak = \"0x3333\" }\n",
        )
    }

    #[test]
    fn fast_manifest_accepts_explicit_empty_standards_only_once() {
        let base = minimal_valid_toml();
        let (head, rest) = base.split_once("[[standards]]").unwrap();
        let (_, contracts) = rest.split_once("[[contracts]]").unwrap();
        let without = format!("{head}[[contracts]]{contracts}");
        let empty = format!("standards = []\n{without}");
        for text in [&empty, &empty.replace('\n', "\r\n")] {
            let expected: ManifestFile = toml::from_str(text).unwrap();
            assert_eq!(parse_manifest_toml_fast(text).unwrap(), expected);
        }

        for invalid in [
            without,
            format!("standards = []\n{empty}"),
            format!("standards = []\n{base}"),
            empty.replace("[]", "[] extra"),
        ] {
            assert!(parse_manifest_toml_fast(&invalid).is_none());
            let expected = toml::from_str::<ManifestFile>(&invalid).unwrap_err();
            let actual = ManifestFile::from_toml_str(&invalid).unwrap_err();
            assert_eq!(actual.to_string(), expected.to_string());
        }
    }

    #[test]
    fn fast_toml_parser_matches_toml_crate_on_workspace_manifest_and_crlf() {
        let workspace_manifest =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts/manifest.toml");
        let raw = std::fs::read_to_string(&workspace_manifest).expect("read manifest.toml");
        let expected: ManifestFile = toml::from_str(&raw).expect("toml reference parse");
        let fast =
            parse_manifest_toml_fast(&raw).expect("fast path must handle canonical manifest");
        assert_eq!(fast, expected);
        assert_eq!(
            ManifestFile::from_toml_str(&raw).expect("public from_toml_str"),
            expected
        );

        let crlf = raw.replace('\n', "\r\n");
        let fast_crlf = parse_manifest_toml_fast(&crlf).expect("fast path must handle CRLF");
        assert_eq!(fast_crlf, expected);
    }

    #[test]
    fn fast_toml_parser_preserves_exact_parity_on_adversarial_edge_cases() {
        let base = minimal_valid_toml();
        assert!(parse_manifest_toml_fast(&base).is_some());
        assert_eq!(
            ManifestFile::from_toml_str(&base).expect("base"),
            toml::from_str::<ManifestFile>(&base).expect("toml base")
        );

        // Non-canonical valid TOML cases must fall back seamlessly and match toml::from_str.
        let valid_fallbacks = [
            base.replace("\"1.0.0\"", "'1.0.0'"),
            base.replace("\"1.0.0\"", "\"\"\"1.0.0\"\"\""),
            base.replace("\"1.0.0\"", "\"1\\u002e0.0\""),
            base.replace("26514793", "26_514_793"),
            base.replace("[verified_blocks]", "[ verified_blocks ]"),
            base.replace("\"1.0.0\"", "\"1.0.0\" # comment with \"quotes\""),
            format!("{base}\n# trailing comment without newline"),
        ];
        for sample in &valid_fallbacks {
            let want: ManifestFile = toml::from_str(sample).expect("reference valid fallback");
            let got = ManifestFile::from_toml_str(sample).expect("from_toml_str valid fallback");
            assert_eq!(got, want);
        }

        // Invalid / adversarial TOML cases MUST reject identically to toml::from_str.
        let invalid_cases = [
            // Bare CR inside line or at EOF
            format!("\r{base}"),
            format!("{base}\r"),
            // Invalid control char inside comment
            format!("# bad \x07 comment\n{base}"),
            // Comment containing '=' before key
            base.replace("\"1\" = 26514793", "\"1\" # = 26514793"),
            // Missing required standards / contracts tables
            base.split("[[standards]]").next().unwrap_or("").to_owned(),
            base.split("[[contracts]]").next().unwrap_or("").to_owned(),
            // Duplicate keys across every section
            format!("schema_version = \"1.0.0\"\n{base}"),
            base.replace("\"1\" = 26514793", "\"1\" = 1\n\"1\" = 2"),
            base.replace("id = \"erc20\"", "id = \"erc20\"\nid = \"erc20\""),
            base.replace("tier = 1", "tier = 1\ntier = 2"),
            base.replace(
                "kind = \"create2\"",
                "kind = \"create2\", kind = \"create2\"",
            ),
            // Unknown fields (deny_unknown_fields)
            format!("extra = \"nope\"\n{base}"),
            base.replace("abi_entries = 11", "abi_entries = 11\nextra = \"x\""),
            base.replace("tier = 1", "tier = 1\nextra = \"x\""),
            base.replace("kind = \"create2\"", "kind = \"create2\", extra = \"x\""),
            // Numeric edge cases: leading zero, overflow, negative
            base.replace("tier = 1", "tier = 01"),
            base.replace("tier = 1", "tier = 256"),
            base.replace("chain_id = 1", "chain_id = -1"),
            // Unknown proxy_kind / status / deployment kind
            base.replace("proxy_kind = \"None\"", "proxy_kind = \"Unknown\""),
            base.replace("status = \"predicted\"", "status = \"bogus\""),
            base.replace("kind = \"create2\"", "kind = \"create3\""),
        ];
        for bad in &invalid_cases {
            assert!(
                parse_manifest_toml_fast(bad).is_none(),
                "fast path MUST reject invalid/adversarial TOML:\n{bad}"
            );
            let want_err = toml::from_str::<ManifestFile>(bad).unwrap_err().to_string();
            let got_err = ManifestFile::from_toml_str(bad).unwrap_err().to_string();
            assert_eq!(got_err, want_err);
        }
    }
}
