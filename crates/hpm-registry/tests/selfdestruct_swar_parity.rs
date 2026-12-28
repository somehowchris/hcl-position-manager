//! Differential parity tests for `scan_evm_bytecode_for_selfdestruct` verifying the 64-byte SWAR
//! reverse `0xFF` pre-scan, CBOR-split disassembly, and 33-byte no-PUSH CBOR tail proof against
//! the reference byte-at-a-time EVM disassembly decoder.

use alloy_primitives::Keccak256;
use hpm_registry::scan_evm_bytecode_for_selfdestruct;

/// Reference byte-at-a-time Solidity CBOR + PUSH-aware `SELFDESTRUCT` (`0xFF`) scanner.
fn reference_scan_evm_bytecode_for_selfdestruct(runtime_bytecode: &[u8]) -> bool {
    let candidate_meta_start = reference_candidate_solidity_cbor_metadata_start(runtime_bytecode);
    let mut pc: usize = 0;
    let mut last_opcode: Option<u8> = None;
    while let Some(&opcode) = runtime_bytecode.get(pc) {
        if let Some(meta_start) = candidate_meta_start
            && pc == meta_start
            && matches!(last_opcode, Some(0x00 | 0x56 | 0xf3 | 0xfd | 0xfe))
        {
            return false;
        }
        if opcode == 0xFF {
            return true;
        }
        last_opcode = Some(opcode);
        let step: usize = if (0x60..=0x7F).contains(&opcode) {
            usize::from(opcode.wrapping_sub(0x60)).saturating_add(2)
        } else {
            1
        };
        pc = pc.saturating_add(step);
    }
    false
}

fn reference_candidate_solidity_cbor_metadata_start(runtime_bytecode: &[u8]) -> Option<usize> {
    let meta_end = runtime_bytecode.len().checked_sub(2)?;
    let [hi, lo] = runtime_bytecode.get(meta_end..)? else {
        return None;
    };
    let meta_len = usize::from(u16::from_be_bytes([*hi, *lo]));
    if meta_len < 4 {
        return None;
    }
    let meta_start = meta_end.checked_sub(meta_len)?;
    if meta_start == 0 {
        return None;
    }
    let meta = runtime_bytecode.get(meta_start..meta_end)?;
    if !reference_is_valid_solidity_cbor_metadata(meta) {
        return None;
    }
    Some(meta_start)
}

fn reference_read_cbor_head(bytes: &[u8], pos: &mut usize) -> Option<(u8, usize)> {
    let &first = bytes.get(*pos)?;
    *pos = pos.checked_add(1)?;
    let major = first >> 5;
    let info = first & 0x1f;
    let arg = match info {
        0..=23 => usize::from(info),
        24 => {
            let &b = bytes.get(*pos)?;
            *pos = pos.checked_add(1)?;
            usize::from(b)
        }
        25 => {
            let end = pos.checked_add(2)?;
            let [hi, lo] = bytes.get(*pos..end)? else {
                return None;
            };
            *pos = end;
            usize::from(u16::from_be_bytes([*hi, *lo]))
        }
        _ => return None,
    };
    Some((major, arg))
}

fn reference_is_valid_solidity_cbor_metadata(meta: &[u8]) -> bool {
    let mut pos: usize = 0;
    let Some((major, map_len)) = reference_read_cbor_head(meta, &mut pos) else {
        return false;
    };
    if major != 5 || map_len == 0 || map_len > 6 {
        return false;
    }
    for _ in 0..map_len {
        let Some((key_major, key_len)) = reference_read_cbor_head(meta, &mut pos) else {
            return false;
        };
        if key_major != 3 {
            return false;
        }
        let Some(key_end) = pos.checked_add(key_len) else {
            return false;
        };
        let Some(key_bytes) = meta.get(pos..key_end) else {
            return false;
        };
        let Ok(key) = core::str::from_utf8(key_bytes) else {
            return false;
        };
        pos = key_end;

        let Some((val_major, val_arg)) = reference_read_cbor_head(meta, &mut pos) else {
            return false;
        };
        match key {
            "ipfs" => {
                if val_major != 2 || val_arg != 34 {
                    return false;
                }
                let Some(val_end) = pos.checked_add(val_arg) else {
                    return false;
                };
                if meta.get(pos..val_end).is_none() {
                    return false;
                }
                pos = val_end;
            }
            "bzzr0" | "bzzr1" => {
                if val_major != 2 || val_arg != 32 {
                    return false;
                }
                let Some(val_end) = pos.checked_add(val_arg) else {
                    return false;
                };
                if meta.get(pos..val_end).is_none() {
                    return false;
                }
                pos = val_end;
            }
            "solc" => {
                let valid = (val_major == 2 && val_arg == 3)
                    || (val_major == 3 && (1..=32).contains(&val_arg));
                if !valid {
                    return false;
                }
                let Some(val_end) = pos.checked_add(val_arg) else {
                    return false;
                };
                let Some(val_bytes) = meta.get(pos..val_end) else {
                    return false;
                };
                if val_major == 3 && core::str::from_utf8(val_bytes).is_err() {
                    return false;
                }
                pos = val_end;
            }
            "experimental" => {
                if val_major != 7 || (val_arg != 20 && val_arg != 21) {
                    return false;
                }
            }
            _ => return false,
        }
    }
    pos == meta.len()
}

#[derive(Clone, Copy)]
enum CborFfMode {
    Clean,
    WithFf,
}

/// Builds a valid Solidity-style CBOR metadata trailer (`{"ipfs": <34B CIDv0>, "solc": <3B>}` + len u16).
fn build_cbor_trailer(mode: CborFfMode) -> Vec<u8> {
    let include_ff = matches!(mode, CborFfMode::WithFf);
    let mut meta = Vec::new();
    meta.push(0xa2); // map(2)
    meta.push(0x64); // text(4)
    meta.extend_from_slice(b"ipfs");
    meta.push(0x58); // bytes(34)
    meta.push(0x22);
    meta.extend_from_slice(&[0x12, 0x20]); // SHA-256 multihash prefix
    for i in 0..32u8 {
        if include_ff && (i == 5 || i == 29) {
            meta.push(0xFF);
        } else {
            meta.push(0x10u8.wrapping_add(i));
        }
    }
    meta.push(0x64); // text(4)
    meta.extend_from_slice(b"solc");
    meta.push(0x43); // bytes(3)
    meta.extend_from_slice(&[0x00, 0x08, 0x1c]);
    let len_u16 = u16::try_from(meta.len()).unwrap_or(0);
    meta.extend_from_slice(&len_u16.to_be_bytes());
    meta
}

#[test]
fn clean_bytecodes_across_swar_boundaries_and_24kb_return_false() {
    for len in (0..=132usize).chain([512, 4_096, 16_384, 24_576]) {
        let buf = vec![0x5bu8; len];
        assert!(!scan_evm_bytecode_for_selfdestruct(&buf));
        assert_eq!(
            scan_evm_bytecode_for_selfdestruct(&buf),
            reference_scan_evm_bytecode_for_selfdestruct(&buf),
            "clean bytecode len={len}"
        );
    }

    // Single executable 0xFF at every position across a 132-byte SWAR boundary sweep.
    for pos in 0..132usize {
        let mut buf = vec![0x5bu8; 132];
        if let Some(slot) = buf.get_mut(pos) {
            *slot = 0xFF;
        }
        assert!(scan_evm_bytecode_for_selfdestruct(&buf));
        assert_eq!(
            scan_evm_bytecode_for_selfdestruct(&buf),
            reference_scan_evm_bytecode_for_selfdestruct(&buf),
            "executable 0xFF at pos={pos}"
        );
    }
}

#[test]
fn push1_through_push32_immediates_and_truncated_eof_parity() {
    for push_op in 0x60u8..=0x7Fu8 {
        let imm_len = usize::from(push_op.wrapping_sub(0x60)).saturating_add(1);

        // 0xFF strictly inside immediate data -> false.
        let mut inside = vec![0x5b, push_op];
        inside.resize(inside.len().saturating_add(imm_len), 0xFF);
        inside.push(0x00);
        assert!(!scan_evm_bytecode_for_selfdestruct(&inside));
        assert_eq!(
            scan_evm_bytecode_for_selfdestruct(&inside),
            reference_scan_evm_bytecode_for_selfdestruct(&inside),
            "PUSH {push_op:#04x} immediate-only 0xFF"
        );

        // Executable 0xFF immediately after PUSH immediate -> true.
        let mut after = vec![0x5b, push_op];
        after.resize(after.len().saturating_add(imm_len), 0xAA);
        after.push(0xFF);
        assert!(scan_evm_bytecode_for_selfdestruct(&after));
        assert_eq!(
            scan_evm_bytecode_for_selfdestruct(&after),
            reference_scan_evm_bytecode_for_selfdestruct(&after),
            "PUSH {push_op:#04x} followed by executable 0xFF"
        );

        // Truncated PUSH at EOF filled with 0xFF -> false.
        let trunc_len = imm_len.saturating_sub(1);
        let mut truncated = vec![0x5b, push_op];
        truncated.resize(truncated.len().saturating_add(trunc_len), 0xFF);
        assert!(!scan_evm_bytecode_for_selfdestruct(&truncated));
        assert_eq!(
            scan_evm_bytecode_for_selfdestruct(&truncated),
            reference_scan_evm_bytecode_for_selfdestruct(&truncated),
            "truncated PUSH {push_op:#04x} at EOF"
        );
    }
}

#[test]
fn cbor_metadata_with_and_without_push_in_33_byte_tail_matches_reference() {
    let cbor_with_ff = build_cbor_trailer(CborFfMode::WithFf);
    let cbor_clean = build_cbor_trailer(CborFfMode::Clean);

    for trailer in [&cbor_with_ff, &cbor_clean] {
        // 1. No PUSH bytes in 33-byte tail `[meta_start-33..meta_start]` (triggers O(1) proof).
        for term in [0x00u8, 0x56, 0xf3, 0xfd, 0xfe, 0x5b, 0x01] {
            for prefix_len in [0usize, 1, 16, 32, 33, 64, 200] {
                let mut buf = vec![0x5bu8; prefix_len];
                buf.push(term);
                buf.extend_from_slice(trailer);
                let got = scan_evm_bytecode_for_selfdestruct(&buf);
                let expected = reference_scan_evm_bytecode_for_selfdestruct(&buf);
                assert_eq!(
                    got, expected,
                    "no-PUSH tail mismatch term={term:#04x} prefix_len={prefix_len}"
                );
            }
        }

        // 2. PUSH byte inside 33-byte tail (both aligned onto meta_start and crossing meta_start).
        for push_op in [0x60u8, 0x61, 0x65, 0x70, 0x7F] {
            for dist in 1..=35usize {
                let mut buf = vec![0x5bu8; 64];
                buf.push(push_op);
                buf.resize(buf.len().saturating_add(dist.saturating_sub(1)), 0x00);
                buf.push(0xfe); // halting terminator immediately before CBOR
                buf.extend_from_slice(trailer);
                let got = scan_evm_bytecode_for_selfdestruct(&buf);
                let expected = reference_scan_evm_bytecode_for_selfdestruct(&buf);
                assert_eq!(
                    got, expected,
                    "PUSH-in-tail mismatch push={push_op:#04x} dist={dist}"
                );
            }
        }
    }
}

#[test]
fn differential_parity_across_4000_deterministic_randomized_bytecodes() {
    let cbor_ff = build_cbor_trailer(CborFfMode::WithFf);
    let terminators = [0x00u8, 0x56, 0xf3, 0xfd, 0xfe, 0x01, 0x5b, 0x60, 0x64];
    let mut state: u64 = 0xD1FF_5EA1_C100_4000;
    let mut next_u64 = || -> u64 {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        state
    };

    let mut hash_ref = Keccak256::new();
    let mut hash_fast = Keccak256::new();

    for case in 0..4_000usize {
        let len = usize::try_from(next_u64() % 512).unwrap_or(0);
        let mut buf = Vec::with_capacity(len.saturating_add(64));
        for _ in 0..len {
            let r = u8::try_from((next_u64() >> 32) & 0xFF).unwrap_or(0);
            let byte = if r.trailing_zeros() >= 6 { 0xFF } else { r };
            buf.push(byte);
        }
        if case.trailing_zeros() >= 2
            && let Some(&term) = terminators.get(case % terminators.len())
        {
            buf.push(term);
            buf.extend_from_slice(&cbor_ff);
        }
        let expected = reference_scan_evm_bytecode_for_selfdestruct(&buf);
        let got = scan_evm_bytecode_for_selfdestruct(&buf);
        assert_eq!(got, expected, "differential mismatch at case={case}");
        hash_ref.update([u8::from(expected)]);
        hash_fast.update([u8::from(got)]);
    }

    assert_eq!(hash_ref.finalize(), hash_fast.finalize());
}
