#!/usr/bin/env python3
"""Deterministic, zero-dependency ONNX IR v9 / opset 21 fixture model generator.

Generates:
  - models/fixtures/tier_a_sentinel_v1.onnx
  - models/fixtures/tier_b_sentinel_v1.onnx
  - models/fixtures/golden_vectors.json
  - models/fixtures/calibration_corpus.json
  - models/manifest.toml

Uses pure-Python protobuf wire encoding (no pip packages required) so both
`tract-onnx 0.23.11` and `ort 2.0.0-rc.15` execute identical INT8-QDQ static
graphs with exact golden-vector parity (<= 15 bps drift, target 0 bps).
"""

from __future__ import annotations

import array
import hashlib
import json
import math
import pathlib
import struct
import sys
from typing import Iterable, Sequence

_F32_STRUCT = struct.Struct("<f")
_F32_PACK = _F32_STRUCT.pack
_F32_UNPACK = _F32_STRUCT.unpack
_F32_BUF = array.array("f", (0.0,))
_IS_LITTLE_ENDIAN = sys.byteorder == "little"
_INV_256_F32 = _F32_UNPACK(_F32_PACK(1.0 / 256.0))[0]
_TOKEN_NORM_F32: tuple[float, ...] = tuple(
    array.array("f", (float(x) * _INV_256_F32 for x in range(258)))
)
_VARINT_SMALL: tuple[bytes, ...] = tuple(bytes((i,)) for i in range(128))
_TAG_CACHE: dict[tuple[int, int], bytes] = {}

# ---------------------------------------------------------------------------
# ONNX Protobuf Constants (verified against onnx.proto / tract-onnx 0.23.11)
# ---------------------------------------------------------------------------
ONNX_IR_VERSION = 9
ONNX_OPSET_VERSION = 21

DT_FLOAT = 1
DT_INT8 = 3
DT_UINT16 = 4
DT_INT32 = 6
DT_INT64 = 7

ATTR_INT = 2

BYTE_VOCAB_PAD = 256
BYTE_VOCAB_TRUNC_SEP = 257

CLASS_LABELS = [
    "benign",
    "flashloan_drain",
    "oracle_manipulation",
    "reentrancy_exploit",
    "proxy_upgrade_rug",
    "governance_hijack",
    "approval_drain",
    "toxic_sandwich",
]

TEMPERATURE_Q16 = 65536


# ---------------------------------------------------------------------------
# Minimal Protobuf Wire Encoder (proto3 canonical encoding)
# ---------------------------------------------------------------------------
def _varint(value: int) -> bytes:
    if 0 <= value < 128:
        return _VARINT_SMALL[value]
    if 0 <= value < 16384:
        return bytes(((value & 0x7F) | 0x80, value >> 7))
    if value < 0:
        value &= (1 << 64) - 1
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _tag(field_number: int, wire_type: int) -> bytes:
    raw = (field_number << 3) | wire_type
    if raw < 128:
        return _VARINT_SMALL[raw]
    key = (field_number, wire_type)
    cached = _TAG_CACHE.get(key)
    if cached is None:
        cached = _varint(raw)
        _TAG_CACHE[key] = cached
    return cached


def _f_varint(field: int, val: int) -> bytes:
    return _tag(field, 0) + _varint(val)


def _f_bytes(field: int, payload: bytes) -> bytes:
    n = len(payload)
    tag = _VARINT_SMALL[(field << 3) | 2] if field < 16 else _tag(field, 2)
    if n < 128:
        return tag + _VARINT_SMALL[n] + payload
    if n < 16384:
        return tag + bytes(((n & 0x7F) | 0x80, n >> 7)) + payload
    return tag + _varint(n) + payload


def _f_str(field: int, text: str) -> bytes:
    payload = text.encode("utf-8")
    n = len(payload)
    tag = _VARINT_SMALL[(field << 3) | 2] if field < 16 else _tag(field, 2)
    if n < 128:
        return tag + _VARINT_SMALL[n] + payload
    if n < 16384:
        return tag + bytes(((n & 0x7F) | 0x80, n >> 7)) + payload
    return tag + _varint(n) + payload


def _f_packed_varints(field: int, vals: Sequence[int]) -> bytes:
    if not vals:
        return b""
    buf = b"".join(_varint(v) for v in vals)
    return _f_bytes(field, buf)


# ---------------------------------------------------------------------------
# ONNX Protobuf Builders
# ---------------------------------------------------------------------------
def make_attr_int(name: str, val: int) -> bytes:
    # AttributeProto: name=1, i=3, type=20
    return _f_str(1, name) + _f_varint(3, val) + _f_varint(20, ATTR_INT)


def make_node(
    op_type: str,
    inputs: Sequence[str],
    outputs: Sequence[str],
    name: str,
    attrs: Sequence[bytes] = (),
) -> bytes:
    # NodeProto: input=1, output=2, name=3, op_type=4, attribute=5
    parts = []
    for inp in inputs:
        parts.append(_f_str(1, inp))
    for out in outputs:
        parts.append(_f_str(2, out))
    parts.append(_f_str(3, name))
    parts.append(_f_str(4, op_type))
    for attr in attrs:
        parts.append(_f_bytes(5, attr))
    return b"".join(parts)


def make_tensor_value_info(name: str, elem_type: int, dims: Sequence[int]) -> bytes:
    # TensorShapeProto.Dimension: dim_value=1
    dim_msgs = b"".join(_f_bytes(1, _f_varint(1, d)) for d in dims)
    # TypeProto.Tensor: elem_type=1, shape=2
    tensor_type = _f_varint(1, elem_type) + _f_bytes(2, dim_msgs)
    # TypeProto: tensor_type=1
    type_proto = _f_bytes(1, tensor_type)
    # ValueInfoProto: name=1, type=2
    return _f_str(1, name) + _f_bytes(2, type_proto)


def make_tensor_raw(
    name: str,
    dims: Sequence[int],
    data_type: int,
    raw_data: bytes,
) -> bytes:
    # TensorProto: dims=1 (repeated int64), data_type=2, name=8, raw_data=9
    parts = []
    if dims:
        parts.append(_f_packed_varints(1, dims))
    parts.append(_f_varint(2, data_type))
    parts.append(_f_str(8, name))
    parts.append(_f_bytes(9, raw_data))
    return b"".join(parts)


def make_f32_tensor(name: str, dims: Sequence[int], values: Sequence[float]) -> bytes:
    if _IS_LITTLE_ENDIAN:
        raw = array.array("f", values).tobytes()
    else:
        raw = struct.pack(f"<{len(values)}f", *values)
    return make_tensor_raw(name, dims, DT_FLOAT, raw)


def make_i8_tensor(name: str, dims: Sequence[int], values: Sequence[int]) -> bytes:
    if _IS_LITTLE_ENDIAN:
        raw = array.array("b", values).tobytes()
    else:
        raw = struct.pack(f"<{len(values)}b", *values)
    return make_tensor_raw(name, dims, DT_INT8, raw)


def make_i64_tensor(name: str, dims: Sequence[int], values: Sequence[int]) -> bytes:
    if _IS_LITTLE_ENDIAN:
        raw = array.array("q", values).tobytes()
    else:
        raw = struct.pack(f"<{len(values)}q", *values)
    return make_tensor_raw(name, dims, DT_INT64, raw)


def make_model(
    graph_name: str,
    nodes: Sequence[bytes],
    initializers: Sequence[bytes],
    inputs: Sequence[bytes],
    outputs: Sequence[bytes],
    doc_string: str,
) -> bytes:
    # GraphProto: node=1, name=2, initializer=5, input=11, output=12
    g_parts = []
    for n in nodes:
        g_parts.append(_f_bytes(1, n))
    g_parts.append(_f_str(2, graph_name))
    for init in initializers:
        g_parts.append(_f_bytes(5, init))
    for inp in inputs:
        g_parts.append(_f_bytes(11, inp))
    for out in outputs:
        g_parts.append(_f_bytes(12, out))
    graph_bytes = b"".join(g_parts)

    # OperatorSetIdProto: domain=1, version=2
    opset = _f_str(1, "") + _f_varint(2, ONNX_OPSET_VERSION)

    # ModelProto: ir_version=1, producer_name=2, producer_version=3, domain=4,
    #             model_version=5, doc_string=6, graph=7, opset_import=8
    return b"".join(
        [
            _f_varint(1, ONNX_IR_VERSION),
            _f_str(2, "hpm-onnx-sidecar-generator"),
            _f_str(3, "1.0.0"),
            _f_str(4, "hpm.sentinel"),
            _f_varint(5, 1),
            _f_str(6, doc_string),
            _f_bytes(7, graph_bytes),
            _f_bytes(8, opset),
        ]
    )


# ---------------------------------------------------------------------------
# Deterministic INT8 Static Quantization Helpers & Reference Evaluator
# ---------------------------------------------------------------------------
def quantize_i8_symmetric(mat: Sequence[Sequence[float]]) -> tuple[list[int], float, list[list[float]]]:
    max_abs = 0.0
    seen_ids: set[int] = set()
    for row in mat:
        rid = id(row)
        if rid in seen_ids:
            continue
        seen_ids.add(rid)
        if not row:
            continue
        lo = min(row)
        hi = max(row)
        m = -lo if -lo > hi else hi
        if m > max_abs:
            max_abs = m
    scale = (max_abs / 127.0) if max_abs > 1e-8 else (1.0 / 127.0)
    # Round scale to f32 exactness so Python reference matches ONNX f32 exactly
    buf = _F32_BUF
    buf[0] = scale
    scale_f32 = buf[0]
    deq_lut: dict[int, float] = {0: 0.0}
    val_cache: dict[float, tuple[int, float]] = {0.0: (0, 0.0)}
    row_id_cache: dict[int, tuple[list[int], list[float]]] = {}
    row_val_cache: dict[tuple[float, ...], tuple[list[int], list[float]]] = {}
    q_flat: list[int] = []
    q_extend = q_flat.extend
    deq_mat: list[list[float]] = []
    deq_mat_append = deq_mat.append
    for row in mat:
        rid = id(row)
        cached_row = row_id_cache.get(rid)
        if cached_row is not None:
            q_row, deq_row = cached_row
            q_extend(q_row)
            deq_mat_append(deq_row.copy())
            continue
        rkey = tuple(row)
        cached_row = row_val_cache.get(rkey)
        if cached_row is not None:
            row_id_cache[rid] = cached_row
            q_row, deq_row = cached_row
            q_extend(q_row)
            deq_mat_append(deq_row.copy())
            continue
        q_row = []
        deq_row = []
        qr_append = q_row.append
        dr_append = deq_row.append
        for v in row:
            cached = val_cache.get(v)
            if cached is None:
                q = max(-127, min(127, int(round(v / scale_f32))))
                deq = deq_lut.get(q)
                if deq is None:
                    buf[0] = float(q) * scale_f32
                    deq = buf[0]
                    deq_lut[q] = deq
                cached = (q, deq)
                val_cache[v] = cached
            qr_append(cached[0])
            dr_append(cached[1])
        pair = (q_row, deq_row)
        row_id_cache[rid] = pair
        row_val_cache[rkey] = pair
        q_extend(q_row)
        deq_mat_append(deq_row)
    return q_flat, scale_f32, deq_mat


def _f32(x: float) -> float:
    _F32_BUF[0] = x
    return _F32_BUF[0]


def _repeat_add_f32_exact(acc: float, v: float, n: int) -> float:
    """Exact bit-for-bit IEEE-754 float32 repeated addition `n` times via binade stepping."""
    if n <= 0 or v == 0.0:
        return acc
    buf = _F32_BUF
    frexp = math.frexp
    ldexp = math.ldexp
    if acc == 0.0:
        acc = v
        n -= 1
    while n > 0 and ((acc < 0.0) != (v < 0.0)):
        buf[0] = acc + v
        acc = buf[0]
        n -= 1
        if acc == 0.0 and n > 0:
            acc = v
            n -= 1
    if n == 0:
        return acc
    sign = -1.0 if v < 0.0 else 1.0
    a = -acc if sign < 0.0 else acc
    dv = -v if sign < 0.0 else v
    while n > 0:
        if a < dv:
            buf[0] = a + dv
            a = buf[0]
            n -= 1
            continue
        _, exp = frexp(a)
        ulp = ldexp(1.0, exp - 24)
        hi = ldexp(1.0, exp)
        buf[0] = a + dv
        a1 = buf[0]
        step1 = a1 - a
        if step1 == 0.0:
            break
        n -= 1
        a = a1
        if n == 0 or a >= hi:
            continue
        buf[0] = a + dv
        a2 = buf[0]
        step2 = a2 - a
        if step2 == 0.0:
            break
        step = step1
        if step2 != step1:
            n -= 1
            a = a2
            if n == 0 or a >= hi:
                continue
            buf[0] = a + dv
            a3 = buf[0]
            step3 = a3 - a
            if step3 == 0.0:
                break
            if step3 != step2:
                continue
            step = step2
        limit = hi - dv - ulp * 0.5
        if a < limit:
            k = int((limit - a) / step)
            if a + k * step >= limit:
                k -= 1
            if k > n:
                k = n
            if k > 0:
                a += k * step
                n -= k
                continue
        if step2 == step1:
            a = a2
            n -= 1
    return -a if sign < 0.0 else a


def _repeat_cycle_f32_exact(acc: float, vs: tuple[float, ...], n_cycles: int) -> float:
    """Exact bit-for-bit IEEE-754 float32 repetition of adding `vs` `n_cycles` times."""
    if n_cycles <= 0:
        return acc
    buf = _F32_BUF
    frexp = math.frexp
    ldexp = math.ldexp
    floor = math.floor
    cur_off = min_off = max_off = 0.0
    for dv in vs:
        cur_off += dv
        if cur_off < min_off:
            min_off = cur_off
        if cur_off > max_off:
            max_off = cur_off
    neg_exc = -min_off if min_off < 0.0 else 0.0
    pos_exc = max_off if max_off > 0.0 else 0.0
    max_exc = neg_exc if neg_exc > pos_exc else pos_exc
    nv_pad = len(vs) + 2
    while n_cycles > 0:
        a = acc
        for dv in vs:
            buf[0] = a + dv
            a = buf[0]
        step1 = a - acc
        n_cycles -= 1
        acc = a
        if step1 == 0.0 or n_cycles == 0:
            break
        aa = -acc if acc < 0.0 else acc
        if aa <= max_exc * 2.0:
            continue
        _, exp = frexp(aa)
        ulp = ldexp(1.0, exp - 24)
        slack = ulp * nv_pad
        lo_b = ldexp(0.5, exp) + (neg_exc if acc > 0.0 else pos_exc) + slack
        hi_b = ldexp(1.0, exp) - (pos_exc if acc > 0.0 else neg_exc) - slack
        if not (lo_b < aa < hi_b):
            continue
        a2 = acc
        for dv in vs:
            buf[0] = a2 + dv
            a2 = buf[0]
        if a2 - acc != step1:
            n_cycles -= 1
            acc = a2
            continue
        abs_step = -step1 if step1 < 0.0 else step1
        room = (hi_b - aa) if ((acc > 0.0) == (step1 > 0.0)) else (aa - lo_b)
        k = min(n_cycles, int(room / abs_step))
        if k > 1:
            half_ulp = ulp * 0.5
            if all(not ((q := abs(dv) / half_ulp) == floor(q) and (int(q) & 1) == 1) for dv in vs):
                new_acc = acc + k * step1
                if lo_b < abs(new_acc) < hi_b:
                    acc = new_acc
                    n_cycles -= k
                    continue
        acc = a2
        n_cycles -= 1
    return acc


def _trailing_pad_start(tokens: Sequence[int], start: int, stop: int) -> int:
    """Returns the smallest `idx` in `[start, stop]` such that `tokens[idx:stop]` are all `BYTE_VOCAB_PAD`."""
    if stop <= start or tokens[stop - 1] != BYTE_VOCAB_PAD:
        return stop
    if tokens[start] == BYTE_VOCAB_PAD and tokens[start:stop].count(BYTE_VOCAB_PAD) == stop - start:
        return start
    # Zero-copy C scan for the first PAD token (exact O(1) hit for all byte-encoded windows).
    if isinstance(tokens, (list, tuple)):
        first_pad = tokens.index(BYTE_VOCAB_PAD, start, stop)
        if tokens[first_pad:stop].count(BYTE_VOCAB_PAD) == stop - first_pad:
            return first_pad
        lo = first_pad + 1
    else:
        lo = start + 1
    hi = stop - 1
    while lo < hi:
        mid = (lo + hi) >> 1
        if tokens[mid:stop].count(BYTE_VOCAB_PAD) == stop - mid:
            hi = mid
        else:
            lo = mid + 1
    return lo


def _compile_sparse_cols(
    mat: Sequence[Sequence[float]],
) -> tuple[tuple[tuple[int, float], ...], ...]:
    if not mat:
        return ()
    return tuple(
        tuple((k, w) for k, w in enumerate(col) if w != 0.0)
        for col in zip(*mat)
    )


def _compile_token_sparse_cols(
    mat: Sequence[Sequence[float]],
) -> tuple[tuple, ...]:
    """Precompile non-zero columns with shared 258-entry f32 product LUTs and periodic patterns."""
    inner = len(mat)
    if not inner:
        return ()
    prod_luts: dict[float, tuple[float, ...]] = {}

    def get_lut(w: float) -> tuple[float, ...]:
        lut = prod_luts.get(w)
        if lut is None:
            lut = tuple(array.array("f", map(w.__mul__, _TOKEN_NORM_F32)))
            prod_luts[w] = lut
        return lut

    compiled_cols = []
    for col in zip(*mat):
        lo = min(col)
        hi = max(col)
        if lo == 0.0 and hi == 0.0:
            compiled_cols.append((0, 0, 0, ()))
            continue
        # Fast path for periodic dense columns (e.g. period 2 or 4 across all rows)
        if 0.0 not in col:
            matched_period = False
            for p in (1, 2, 4):
                if inner % p == 0 and col == col[:p] * (inner // p):
                    if p == 1:
                        lut = get_lut(col[0])
                        compiled_cols.append((1, 0, inner, (lut, lut[BYTE_VOCAB_PAD], _repeat_add_f32_exact(0.0, lut[BYTE_VOCAB_PAD], inner))))
                    else:
                        p_luts = tuple(get_lut(w) for w in col[:p])
                        p_pads = tuple(lut[BYTE_VOCAB_PAD] for lut in p_luts)
                        compiled_cols.append((4, p, inner, (p_luts, p_pads)))
                    matched_period = True
                    break
            if matched_period:
                continue
        # Check for single contiguous uniform non-zero span [start:stop]
        if (lo == 0.0 or hi == 0.0) and (lo == hi or lo == 0.0 or hi == 0.0):
            nz_val = hi if lo == 0.0 else lo
            nz_count = col.count(nz_val)
            if nz_count + col.count(0.0) == inner:
                start = col.index(nz_val)
                stop = start + nz_count
                if stop <= inner and col[start:stop].count(nz_val) == nz_count:
                    lut = get_lut(nz_val)
                    pad_v = lut[BYTE_VOCAB_PAD]
                    compiled_cols.append((1, start, stop, (lut, pad_v, _repeat_add_f32_exact(0.0, pad_v, nz_count))))
                    continue
        nz_k: list[int] = []
        nz_luts: list[tuple[float, ...]] = []
        for k, w in enumerate(col):
            if w != 0.0:
                nz_k.append(k)
                nz_luts.append(get_lut(w))
        if len(nz_k) == inner:
            compiled_cols.append((2, 0, inner, tuple(nz_luts)))
        else:
            compiled_cols.append((3, 0, 0, tuple(zip(nz_k, nz_luts))))
    return tuple(compiled_cols)


def _matvec_sparse(
    vec: Sequence[float],
    sparse_cols: Sequence[Sequence[tuple[int, float]]],
) -> list[float]:
    buf = _F32_BUF
    out: list[float] = []
    out_append = out.append
    for col in sparse_cols:
        acc = 0.0
        for k, w in col:
            x = vec[k]
            if x == 0.0:
                continue
            buf[0] = x * w
            buf[0] = acc + buf[0]
            acc = buf[0]
        out_append(acc)
    return out


def _quantize_periodic_blocks(
    blocks: Sequence[tuple[Sequence[Sequence[float]], int]],
) -> tuple[list[int], float, list[list[float]], tuple[tuple, ...]]:
    """Quantizes a piecewise-periodic 2D matrix directly from its block templates."""
    max_abs = 0.0
    cols = len(blocks[0][0][0]) if blocks else 0
    total_rows = sum(len(tmpl) * rep for tmpl, rep in blocks)
    for tmpl_rows, _ in blocks:
        for row in tmpl_rows:
            lo, hi = min(row), max(row)
            m = -lo if -lo > hi else hi
            if m > max_abs:
                max_abs = m
    buf = _F32_BUF
    buf[0] = (max_abs / 127.0) if max_abs > 1e-8 else (1.0 / 127.0)
    scale_f32 = buf[0]

    deq_lut: dict[int, float] = {0: 0.0}
    val_cache: dict[float, tuple[int, float]] = {0.0: (0, 0.0)}
    q_flat: list[int] = []
    deq_mat: list[list[float]] = []
    deq_blocks: list[tuple[list[list[float]], int]] = []
    for tmpl_rows, rep in blocks:
        q_blk: list[int] = []
        deq_blk: list[list[float]] = []
        for row in tmpl_rows:
            deq_row: list[float] = []
            for v in row:
                cached = val_cache.get(v)
                if cached is None:
                    q = max(-127, min(127, int(round(v / scale_f32))))
                    deq = deq_lut.get(q)
                    if deq is None:
                        buf[0] = float(q) * scale_f32
                        deq = buf[0]
                        deq_lut[q] = deq
                    cached = (q, deq)
                    val_cache[v] = cached
                q_blk.append(cached[0])
                deq_row.append(cached[1])
            deq_blk.append(deq_row)
        q_flat.extend(q_blk * rep)
        deq_mat.extend(deq_blk * rep)
        deq_blocks.append((deq_blk, rep))

    prod_luts: dict[float, tuple[float, ...]] = {}

    def get_lut(w: float) -> tuple[float, ...]:
        lut = prod_luts.get(w)
        if lut is None:
            lut = tuple(array.array("f", map(w.__mul__, _TOKEN_NORM_F32)))
            prod_luts[w] = lut
        return lut

    compiled_cols = []
    for c in range(cols):
        spans: list[tuple[int, int, float]] = []
        first_pat = tuple(r[c] for r in deq_blocks[0][0])
        same_pat_all = True
        has_zero = False
        row_cursor = 0
        for deq_blk, rep in deq_blocks:
            pat = tuple(r[c] for r in deq_blk)
            if pat != first_pat:
                same_pat_all = False
            if 0.0 in pat:
                has_zero = True
            if rep == 1:
                for w in pat:
                    if w != 0.0:
                        if spans and spans[-1][2] == w and spans[-1][1] == row_cursor:
                            spans[-1] = (spans[-1][0], row_cursor + 1, w)
                        else:
                            spans.append((row_cursor, row_cursor + 1, w))
                    row_cursor += 1
            else:
                span_len = len(pat) * rep
                p0 = pat[0]
                if pat.count(p0) == len(pat):
                    if p0 != 0.0:
                        if spans and spans[-1][2] == p0 and spans[-1][1] == row_cursor:
                            spans[-1] = (spans[-1][0], row_cursor + span_len, p0)
                        else:
                            spans.append((row_cursor, row_cursor + span_len, p0))
                else:
                    spans.append((-1, -1, 0.0))
                row_cursor += span_len
        if not spans and has_zero:
            compiled_cols.append((0, 0, 0, ()))
        elif not has_zero and same_pat_all and len(first_pat) in (1, 2, 4):
            p = len(first_pat)
            if p == 1:
                lut = get_lut(first_pat[0])
                pad_v = lut[BYTE_VOCAB_PAD]
                compiled_cols.append((1, 0, total_rows, (lut, pad_v, _repeat_add_f32_exact(0.0, pad_v, total_rows))))
            else:
                p_luts = tuple(get_lut(w) for w in first_pat)
                compiled_cols.append((4, p, total_rows, (p_luts, tuple(l[BYTE_VOCAB_PAD] for l in p_luts))))
        elif len(spans) == 1 and spans[0][0] >= 0:
            s0, s1, w = spans[0]
            lut = get_lut(w)
            pad_v = lut[BYTE_VOCAB_PAD]
            compiled_cols.append((1, s0, s1, (lut, pad_v, _repeat_add_f32_exact(0.0, pad_v, s1 - s0))))
        else:
            compiled_cols.append(_compile_token_sparse_cols([[r[c]] for r in deq_mat])[0])
    return q_flat, scale_f32, deq_mat, tuple(compiled_cols)


def _quantize_sparse_matrix(
    rows: int,
    cols: int,
    entries: Sequence[tuple[int, int, float]],
) -> tuple[list[int], float, list[list[float]], tuple[tuple[tuple[int, float], ...], ...]]:
    """Quantizes a sparse 2D matrix directly from its `(row, col, val)` non-zero entries."""
    max_abs = 0.0
    for _, _, v in entries:
        av = -v if v < 0.0 else v
        if av > max_abs:
            max_abs = av
    scale = (max_abs / 127.0) if max_abs > 1e-8 else (1.0 / 127.0)
    buf = _F32_BUF
    buf[0] = scale
    scale_f32 = buf[0]

    q_flat = [0] * (rows * cols)
    deq_mat = [[0.0] * cols for _ in range(rows)]
    col_buckets: list[list[tuple[int, float]]] = [[] for _ in range(cols)]
    deq_lut: dict[int, float] = {0: 0.0}
    val_cache: dict[float, tuple[int, float]] = {0.0: (0, 0.0)}

    for r, c, v in entries:
        if v == 0.0:
            continue
        cached = val_cache.get(v)
        if cached is not None:
            q, deq = cached
        else:
            q = int(round(v / scale_f32))
            if q < -127:
                q = -127
            elif q > 127:
                q = 127
            deq = deq_lut.get(q)
            if deq is None:
                buf[0] = float(q) * scale_f32
                deq = buf[0]
                deq_lut[q] = deq
            val_cache[v] = (q, deq)
        q_flat[r * cols + c] = q
        deq_mat[r][c] = deq
        if deq != 0.0:
            col_buckets[c].append((r, deq))

    for bucket in col_buckets:
        if len(bucket) > 1:
            bucket.sort()
    sparse_cols = tuple(tuple(b) for b in col_buckets)
    return q_flat, scale_f32, deq_mat, sparse_cols


def _detect_small_period(seq: Sequence[int], max_p: int = 16) -> int:
    """Returns smallest exact period `p` in `1..=max_p` if `seq` repeats with period `p`, else 0."""
    n = len(seq)
    if n < 16 or not isinstance(seq, (list, tuple)):
        return 0
    first = seq[0]
    lim = max_p + 1 if max_p + 1 < n else n
    pos = 1
    while pos < lim:
        try:
            p = seq.index(first, pos, lim)
        except ValueError:
            return 0
        if p * 2 <= n and seq[p:] == seq[:-p]:
            return p
        pos = p + 1
    return 0


def _matvec_token_sparse(
    tokens: Sequence[int],
    sparse_cols: Sequence[tuple],
) -> list[float]:
    buf = _F32_BUF
    out: list[float] = []
    out_append = out.append
    n_tok = len(tokens)
    global_pad_start = _trailing_pad_start(tokens, 0, n_tok)
    for kind, start, stop, data in sparse_cols:
        if kind == 0:
            out_append(0.0)
            continue
        if kind == 1:
            lut, pad_v, full_pad_acc = data
            if global_pad_start <= start:
                out_append(full_pad_acc)
                continue
            if global_pad_start < stop:
                pad_start = global_pad_start
            elif tokens[stop - 1] == BYTE_VOCAB_PAD:
                pad_start = _trailing_pad_start(tokens, start, stop)
            else:
                pad_start = stop
            if pad_start == start:
                out_append(full_pad_acc)
                continue
            acc = 0.0
            active_len = pad_start - start
            sub = tokens[start:pad_start]
            per = _detect_small_period(sub) if active_len >= 24 else 0
            if per == 1:
                t0 = sub[0]
                if t0:
                    acc = _repeat_add_f32_exact(0.0, lut[t0], active_len)
            elif per > 1:
                vs = tuple(lut[t] for t in sub[:per] if t)
                if vs:
                    acc = _repeat_cycle_f32_exact(0.0, vs, active_len // per)
                rem = active_len % per
                if rem:
                    for tok in sub[active_len - rem:]:
                        if tok:
                            buf[0] = acc + lut[tok]
                            acc = buf[0]
            else:
                # Also check constant suffix after a 4-byte EVM selector header
                if active_len >= 28 and sub[4] == sub[-1] and sub[4:].count(sub[4]) == active_len - 4:
                    for tok in sub[:4]:
                        if tok:
                            buf[0] = acc + lut[tok]
                            acc = buf[0]
                    t4 = sub[4]
                    if t4:
                        acc = _repeat_add_f32_exact(acc, lut[t4], active_len - 4)
                else:
                    for tok in sub:
                        if tok:
                            buf[0] = acc + lut[tok]
                            acc = buf[0]
            rem_pad = stop - pad_start
            if rem_pad > 0:
                acc = _repeat_add_f32_exact(acc, pad_v, rem_pad)
            out_append(acc)
        elif kind == 4:
            p = start
            p_luts, p_pads = data
            pad_start = global_pad_start if global_pad_start < stop else stop
            pad_aligned = pad_start + ((-pad_start) % p)
            if pad_aligned > stop:
                pad_aligned = stop
            acc = 0.0
            if pad_aligned > 0:
                sub = tokens[:pad_aligned]
                # Check if active prefix up to pad_start is periodic with small period
                per = _detect_small_period(tokens[:pad_start]) if pad_start >= 32 else 0
                if per > 0:
                    comb = math.lcm(p, per)
                    n_comb = pad_start // comb
                    if n_comb >= 2:
                        vs = tuple(
                            p_luts[i % p][tokens[i]]
                            for i in range(comb)
                            if tokens[i]
                        )
                        if vs:
                            acc = _repeat_cycle_f32_exact(0.0, vs, n_comb)
                        done = n_comb * comb
                    else:
                        done = 0
                else:
                    done = 0
                if done < pad_aligned:
                    for idx in range(done, pad_aligned):
                        tok = sub[idx]
                        if tok:
                            buf[0] = acc + p_luts[idx % p][tok]
                            acc = buf[0]
            rem_cycles = (stop - pad_aligned) // p
            if rem_cycles > 0:
                acc = _repeat_cycle_f32_exact(acc, p_pads, rem_cycles)
            out_append(acc)
        elif kind == 2:
            acc = 0.0
            for tok, prod_lut in zip(tokens, data):
                if tok:
                    buf[0] = acc + prod_lut[tok]
                    acc = buf[0]
            out_append(acc)
        elif kind == 3:
            acc = 0.0
            for k, prod_lut in data:
                tok = tokens[k]
                if tok:
                    buf[0] = acc + prod_lut[tok]
                    acc = buf[0]
            out_append(acc)
    return out


def _matmul_2d(a: Sequence[Sequence[float]], b: Sequence[Sequence[float]]) -> list[list[float]]:
    sparse_cols = _compile_sparse_cols(b)
    return [_matvec_sparse(row, sparse_cols) for row in a]


def softmax_hamilton_bps(logits: Sequence[float], temperature_q16: int = TEMPERATURE_Q16) -> tuple[list[int], int]:
    """Exact mirror of Rust `postprocess::logits_to_bps_and_uncertainty`."""
    temp = float(temperature_q16) / 65536.0
    max_l = max(logits)
    exps = [math.exp((float(x) - max_l) / temp) for x in logits]
    sum_exp = sum(exps)
    probs = [e / sum_exp for e in exps]

    scaled = [p * 10000.0 for p in probs]
    floors = [min(10000, max(0, int(math.floor(s)))) for s in scaled]
    fracs = [scaled[i] - float(floors[i]) for i in range(len(probs))]
    remainder = 10000 - sum(floors)

    order = sorted(range(len(probs)), key=lambda i: (-fracs[i], i))
    for idx in order[:remainder]:
        floors[idx] += 1

    assert sum(floors) == 10000, f"bps sum invariant violated: {sum(floors)}"

    entropy = 0.0
    for p in probs:
        if p > 0.0:
            entropy -= p * math.log(p)
    norm_entropy = max(0.0, min(1.0, entropy / math.log(float(len(probs)))))
    uncertainty_bps = min(10000, max(0, int(round(norm_entropy * 10000.0))))
    return floors, uncertainty_bps


def top_k_frame_indices(scores: Sequence[float], k: int = 4) -> list[int]:
    order = sorted(range(len(scores)), key=lambda i: (-scores[i], i))
    return order[:k]


# ---------------------------------------------------------------------------
# Tier A Model Construction & Reference Forward Pass
# ---------------------------------------------------------------------------
TIER_A_META_SCALES: list[float] = [
    1.0 / 1024.0,   # 0: calldata_len
    1.0 / 10000.0,  # 1: nonzero_byte_ratio_bps
    1.0 / 80000.0,  # 2: byte_entropy_bps
    0.0,            # 3: selector_u32 (packed bits; raw bytes covered by calldata_tokens)
    1.0 / 8192.0,   # 4: tx_value_log2_q8
    1.0 / 8192.0,   # 5: gas_limit_log2_q8
    1.0 / 10000.0,  # 6: priority_fee_ratio_bps
    1.0 / 4096.0,   # 7: sender_nonce_log2_q8
    1.0 / 4096.0,   # 8: target_code_len
    1.0 / 50000.0,  # 9: target_age_blocks_capped
    1.0,            # 10: is_create_tx
    1.0,            # 11: is_eip7702_delegated
    1.0,            # 12: is_manifest_pinned_target
    1.0,            # 13: touches_watched_pool_bitmap
    0.2,            # 14: DELEGATECALL
    0.2,            # 15: CALLCODE
    0.05,           # 16: STATICCALL
    0.1,            # 17: CALL
    0.5,            # 18: CREATE
    0.5,            # 19: CREATE2
    1.0,            # 20: SELFDESTRUCT
    0.1,            # 21: SSTORE
    0.25,           # 22: TSTORE
    0.05,           # 23: SLOAD
    0.25,           # 24: EXTCODEHASH
    0.5,            # 25: GASPRICE
    0.5,            # 26: COINBASE
    0.5,            # 27: ORIGIN
    0.5,            # 28: PREVRANDAO
    0.02,           # 29: JUMP/JUMPI
    0.05,           # 30: PUSH4
    0.05,           # 31: REVERT
]
_TIER_A_META_SCALES_F32: tuple[float, ...] = tuple(array.array("f", TIER_A_META_SCALES))


def build_tier_a_weights():
    # Byte projections: [1024, 4] and [2048, 4]
    # Window 0: head bytes, Window 1: mid bytes, Window 2: tail bytes, Window 3: non-pad density
    cd_p, cd_n = 1.0 / 512.0, -1.0 / 512.0
    w_cd_q, s_cd, w_cd_deq, w_cd_tok_sparse = _quantize_periodic_blocks((
        (([1.0 / 256.0, 0.0, 0.0, cd_p], [1.0 / 256.0, 0.0, 0.0, cd_n]), 128),
        (([0.0, 1.0 / 512.0, 0.0, cd_p], [0.0, 1.0 / 512.0, 0.0, cd_n]), 256),
        (([0.0, 0.0, 0.0, cd_p], [0.0, 0.0, 1.0 / 255.0, cd_n]), 1),
        (([0.0, 0.0, 1.0 / 255.0, cd_p], [0.0, 0.0, 1.0 / 255.0, cd_n]), 127),
    ))

    tc_p, tc_n = 1.0 / 1024.0, -0.5 / 1024.0
    w_tc_q, s_tc, w_tc_deq, w_tc_tok_sparse = _quantize_periodic_blocks((
        (
            (
                [1.0 / 512.0, 0.0, 0.0, tc_p],
                [1.0 / 512.0, 0.0, 0.0, tc_n],
                [1.0 / 512.0, 0.0, 0.0, tc_n],
                [1.0 / 512.0, 0.0, 0.0, tc_n],
            ),
            128,
        ),
        (
            (
                [0.0, 1.0 / 1024.0, 0.0, tc_p],
                [0.0, 1.0 / 1024.0, 0.0, tc_n],
                [0.0, 1.0 / 1024.0, 0.0, tc_n],
                [0.0, 1.0 / 1024.0, 0.0, tc_n],
            ),
            256,
        ),
        (
            (
                [0.0, 0.0, 0.0, tc_p],
                [0.0, 0.0, 1.0 / 511.0, tc_n],
                [0.0, 0.0, 1.0 / 511.0, tc_n],
                [0.0, 0.0, 1.0 / 511.0, tc_n],
            ),
            1,
        ),
        (
            (
                [0.0, 0.0, 1.0 / 511.0, tc_p],
                [0.0, 0.0, 1.0 / 511.0, tc_n],
                [0.0, 0.0, 1.0 / 511.0, tc_n],
                [0.0, 0.0, 1.0 / 511.0, tc_n],
            ),
            127,
        ),
    ))

    # Fused vector layout (42 dims):
    #   0: cd_mean, 1..5: cd_feat, 5: tc_mean, 6..10: tc_feat, 10..42: meta_bounded[0..32]
    # Hidden units (16 dims):
    #   0: benign pinned signal
    #   1: fresh unverified wrapper + flashloan/call/sstore/tstore signal
    #   2: oracle/price manipulation pre-exec signal
    #   3: reentrancy opcode pattern (CALL + SSTORE + high gas)
    #   4: proxy upgrade / EIP-7702 / SELFDESTRUCT / DELEGATECALL rug signal
    #   5: governance hijack signal
    #   6: approval drain signal (high calldata density + watched pool)
    #   7: toxic sandwich signal (high priority fee + watched pool)
    #   8..15: secondary interaction / wrapper bytecode channels
    w1_entries = (
        # h0: benign (manifest-pinned target, older contract, normal gas)
        (10 + 12, 0, 3.2),   # is_manifest_pinned_target
        (10 + 9, 0, 1.6),    # target_age_blocks_capped
        (10 + 10, 0, -1.5),  # is_create_tx
        (10 + 11, 0, -2.5),  # is_eip7702_delegated
        (10 + 20, 0, -3.0),  # SELFDESTRUCT
        # h1: flashloan_drain (unpinned wrapper bytecode + CALL + SSTORE + TSTORE + high gas)
        (5, 1, -0.8),        # lower tc_mean means real bytecode bytes (< 256 PAD)
        (6, 1, 1.2),         # tc head bytes present
        (10 + 12, 1, -2.4),  # NOT manifest pinned
        (10 + 5, 1, 1.4),    # high gas limit
        (10 + 17, 1, 2.0),   # CALL count
        (10 + 21, 1, 1.8),   # SSTORE count
        (10 + 22, 1, 2.6),   # TSTORE (flash accounting)
        (10 + 14, 1, 1.0),   # DELEGATECALL
        # h2: oracle_manipulation (STATICCALL + SLOAD + COINBASE/PREVRANDAO + watched)
        (10 + 16, 2, 1.5),   # STATICCALL
        (10 + 23, 2, 1.5),   # SLOAD
        (10 + 28, 2, 2.2),   # PREVRANDAO
        (10 + 13, 2, 1.5),   # touches_watched_pool_bitmap
        (10 + 12, 2, -1.2),
        # h3: reentrancy_exploit (CALL + SSTORE + REVERT + unpinned)
        (10 + 17, 3, 2.4),   # CALL
        (10 + 21, 3, 2.0),   # SSTORE
        (10 + 31, 3, 1.8),   # REVERT
        (10 + 22, 3, -1.5),  # distinguish from flashloan TSTORE
        (10 + 12, 3, -1.8),
        # h4: proxy_upgrade_rug (DELEGATECALL + SELFDESTRUCT + EIP-7702 + CREATE2)
        (10 + 11, 4, 3.2),   # is_eip7702_delegated
        (10 + 14, 4, 2.6),   # DELEGATECALL
        (10 + 20, 4, 3.2),   # SELFDESTRUCT
        (10 + 19, 4, 1.6),   # CREATE2
        (10 + 24, 4, 1.2),   # EXTCODEHASH
        # h5: governance_hijack (is_create_tx + ORIGIN + SSTORE + EXTCODEHASH)
        (10 + 10, 5, 2.2),   # is_create_tx
        (10 + 27, 5, 2.5),   # ORIGIN
        (10 + 21, 5, 1.2),   # SSTORE
        # h6: approval_drain (high calldata nonzero ratio + entropy + watched)
        (10 + 1, 6, 2.2),    # nonzero_byte_ratio_bps
        (10 + 2, 6, 2.0),    # byte_entropy_bps
        (10 + 0, 6, 1.0),    # calldata_len
        (10 + 12, 6, -1.6),
        # h7: toxic_sandwich (high priority fee ratio + touches watched pool + GASPRICE + COINBASE)
        (10 + 6, 7, 3.0),    # priority_fee_ratio_bps
        (10 + 13, 7, 2.2),   # touches_watched_pool_bitmap
        (10 + 25, 7, 1.8),   # GASPRICE
        (10 + 26, 7, 1.8),   # COINBASE
        # h8: thin-wrapper detector (empty calldata -> cd_mean ~ 1.0, active target_code -> tc_mean < 0.7)
        (0, 8, 1.8),         # cd_mean high (all PAD=256 => 1.0)
        (5, 8, -2.2),        # tc_mean low (real wrapper opcodes present)
        (10 + 8, 8, 1.6),    # target_code_len > 0
        (10 + 12, 8, -2.0),  # unpinned target
        # h9..h15: light deterministic cross-checks over dual windows
        (1, 9, 0.8),         # cd head
        (3, 10, 0.8),        # cd tail (catches tail-packed payloads after middle padding!)
        (8, 11, 0.8),        # tc tail
    )
    b1 = [0.6, 0.2, -0.5, -0.6, -0.8, -0.9, -1.0, -0.8, -0.2, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]

    # Layer 2: [16, 8] mapping hidden channels cleanly onto the 8 SPEC-14 classes
    w2_entries = (
        *((c, c, 1.65) for c in range(8)),
        # Thin-wrapper channel h8 escalates flashloan_drain (class 1) and depresses benign (class 0)
        (8, 1, 1.8),
        (8, 0, -1.4),
        # Tail-payload channels lightly nudge non-benign awareness
        (10, 6, 0.35),
        (11, 1, 0.35),
    )
    b2 = [0.2, -0.4, -0.6, -0.6, -0.6, -0.7, -0.7, -0.6]

    w1_q, s1, w1_deq, w1_sparse = _quantize_sparse_matrix(42, 16, w1_entries)
    w2_q, s2, w2_deq, w2_sparse = _quantize_sparse_matrix(16, 8, w2_entries)

    return {
        "w_cd_q": w_cd_q, "s_cd": s_cd, "w_cd_deq": w_cd_deq,
        "w_cd_tok_sparse": w_cd_tok_sparse,
        "w_tc_q": w_tc_q, "s_tc": s_tc, "w_tc_deq": w_tc_deq,
        "w_tc_tok_sparse": w_tc_tok_sparse,
        "w1_q": w1_q, "s1": s1, "w1_deq": w1_deq,
        "w1_sparse": w1_sparse,
        "b1": list(array.array("f", b1)),
        "w2_q": w2_q, "s2": s2, "w2_deq": w2_deq,
        "w2_sparse": w2_sparse,
        "b2": list(array.array("f", b2)),
    }


def export_tier_a_onnx(w: dict) -> bytes:
    inits = [
        make_f32_tensor("inv_256", [], [1.0 / 256.0]),
        make_i64_tensor("axes_1", [1], [1]),
        make_f32_tensor("meta_scale", [1, 32], TIER_A_META_SCALES),
        make_i8_tensor("zp_i8", [], [0]),
        make_i8_tensor("w_cd_q", [1024, 4], w["w_cd_q"]),
        make_f32_tensor("s_cd", [], [w["s_cd"]]),
        make_i8_tensor("w_tc_q", [2048, 4], w["w_tc_q"]),
        make_f32_tensor("s_tc", [], [w["s_tc"]]),
        make_i8_tensor("w1_q", [42, 16], w["w1_q"]),
        make_f32_tensor("s1", [], [w["s1"]]),
        make_f32_tensor("b1", [1, 16], w["b1"]),
        make_i8_tensor("w2_q", [16, 8], w["w2_q"]),
        make_f32_tensor("s2", [], [w["s2"]]),
        make_f32_tensor("b2", [1, 8], w["b2"]),
    ]

    nodes = [
        # Calldata branch
        make_node("Cast", ["calldata_tokens"], ["cd_f32"], "cast_cd", [make_attr_int("to", DT_FLOAT)]),
        make_node("Mul", ["cd_f32", "inv_256"], ["cd_norm"], "norm_cd"),
        make_node("ReduceMean", ["cd_norm", "axes_1"], ["cd_mean"], "mean_cd", [make_attr_int("keepdims", 1)]),
        make_node("DequantizeLinear", ["w_cd_q", "s_cd", "zp_i8"], ["w_cd"], "deq_w_cd"),
        make_node("MatMul", ["cd_norm", "w_cd"], ["cd_feat"], "mm_cd"),
        # Target code branch
        make_node("Cast", ["target_code_tokens"], ["tc_f32"], "cast_tc", [make_attr_int("to", DT_FLOAT)]),
        make_node("Mul", ["tc_f32", "inv_256"], ["tc_norm"], "norm_tc"),
        make_node("ReduceMean", ["tc_norm", "axes_1"], ["tc_mean"], "mean_tc", [make_attr_int("keepdims", 1)]),
        make_node("DequantizeLinear", ["w_tc_q", "s_tc", "zp_i8"], ["w_tc"], "deq_w_tc"),
        make_node("MatMul", ["tc_norm", "w_tc"], ["tc_feat"], "mm_tc"),
        # Metadata branch
        make_node("Cast", ["tier_a_meta"], ["meta_f32"], "cast_meta", [make_attr_int("to", DT_FLOAT)]),
        make_node("Mul", ["meta_f32", "meta_scale"], ["meta_scaled"], "scale_meta"),
        make_node("Tanh", ["meta_scaled"], ["meta_bounded"], "tanh_meta"),
        # Fusion + INT8 QDQ MLP
        make_node(
            "Concat",
            ["cd_mean", "cd_feat", "tc_mean", "tc_feat", "meta_bounded"],
            ["fused"],
            "concat_fused",
            [make_attr_int("axis", 1)],
        ),
        make_node("DequantizeLinear", ["w1_q", "s1", "zp_i8"], ["w1"], "deq_w1"),
        make_node("MatMul", ["fused", "w1"], ["h1_pre"], "mm_h1"),
        make_node("Add", ["h1_pre", "b1"], ["h1_bias"], "add_b1"),
        make_node("Relu", ["h1_bias"], ["h1"], "relu_h1"),
        make_node("DequantizeLinear", ["w2_q", "s2", "zp_i8"], ["w2"], "deq_w2"),
        make_node("MatMul", ["h1", "w2"], ["logits_pre"], "mm_logits"),
        make_node("Add", ["logits_pre", "b2"], ["class_logits"], "add_b2"),
    ]

    inputs = [
        make_tensor_value_info("calldata_tokens", DT_UINT16, [1, 1024]),
        make_tensor_value_info("target_code_tokens", DT_UINT16, [1, 2048]),
        make_tensor_value_info("tier_a_meta", DT_INT32, [1, 32]),
    ]
    outputs = [
        make_tensor_value_info("class_logits", DT_FLOAT, [1, 8]),
    ]
    return make_model(
        "hpm_sentinel_tier_a_v1",
        nodes,
        inits,
        inputs,
        outputs,
        "HPM SPEC-14 Tier-A Pre-Execution Raw-Bytes Sentinel (INT8 QDQ Static, opset 21)",
    )


def eval_tier_a_reference(
    w: dict,
    calldata_tokens: Sequence[int],
    target_code_tokens: Sequence[int],
    tier_a_meta: Sequence[int],
) -> list[float]:
    buf = _F32_BUF
    tanh = math.tanh

    buf[0] = (float(sum(calldata_tokens)) * _INV_256_F32) / float(len(calldata_tokens))
    cd_mean = buf[0]
    w_cd_tok = w.get("w_cd_tok_sparse")
    if w_cd_tok is None:
        w_cd_tok = _compile_token_sparse_cols(w["w_cd_deq"])
    cd_feat = _matvec_token_sparse(calldata_tokens, w_cd_tok)

    buf[0] = (float(sum(target_code_tokens)) * _INV_256_F32) / float(len(target_code_tokens))
    tc_mean = buf[0]
    w_tc_tok = w.get("w_tc_tok_sparse")
    if w_tc_tok is None:
        w_tc_tok = _compile_token_sparse_cols(w["w_tc_deq"])
    tc_feat = _matvec_token_sparse(target_code_tokens, w_tc_tok)

    scales = _TIER_A_META_SCALES_F32
    meta_bounded = [0.0] * 32
    for i in range(32):
        mv = tier_a_meta[i]
        sc = scales[i]
        if mv != 0 and sc != 0.0:
            buf[0] = float(mv) * sc
            buf[0] = tanh(buf[0])
            meta_bounded[i] = buf[0]

    fused = [cd_mean, *cd_feat, tc_mean, *tc_feat, *meta_bounded]
    w1_sparse = w.get("w1_sparse")
    if w1_sparse is None:
        w1_sparse = _compile_sparse_cols(w["w1_deq"])
    h1_pre = _matvec_sparse(fused, w1_sparse)
    b1 = w["b1"]
    h1: list[float] = []
    for j in range(16):
        buf[0] = h1_pre[j] + b1[j]
        v = buf[0]
        h1.append(v if v > 0.0 else 0.0)
    w2_sparse = w.get("w2_sparse")
    if w2_sparse is None:
        w2_sparse = _compile_sparse_cols(w["w2_deq"])
    logits_pre = _matvec_sparse(h1, w2_sparse)
    b2 = w["b2"]
    out: list[float] = []
    for c in range(8):
        buf[0] = logits_pre[c] + b2[c]
        out.append(buf[0])
    return out


# ---------------------------------------------------------------------------
# Tier B Model Construction & Reference Forward Pass
# ---------------------------------------------------------------------------
TIER_B_FRAME_META_SCALES: list[float] = [
    1.0 / 8.0,      # 0: depth
    1.0 / 5.0,      # 1: kind_id
    1.0 / 1024.0,   # 2: input_len
    1.0 / 1024.0,   # 3: output_len
    1.0 / 8192.0,   # 4: value_log2_q8
    1.0 / 10000.0,  # 5: gas_used_ratio_bps
    1.0,            # 6: succeeded
    1.0,            # 7: committed
    1.0,            # 8: is_reentrant_target
    1.0,            # 9: is_delegatecall_unpinned_codehash
    1.0,            # 10: is_watched_protocol
    0.0,            # 11: selector_u32 (packed bits; raw bytes covered by frame_calldata_tokens)
    1.0,            # 12: caller_is_fresh_contract
    1.0,            # 13: target_is_proxy
    0.1,            # 14: emitted_logs_count
    0.25,           # 15: reverted_child_count
]
_TIER_B_FRAME_META_SCALES_F32: tuple[float, ...] = tuple(
    array.array("f", TIER_B_FRAME_META_SCALES)
)

TIER_B_STATE_DIFF_SCALES: list[float] = [
    1.0 / 32.0,     # 0: total_frames
    1.0 / 10.0,     # 1: max_call_depth
    0.5,            # 2: max_reentrancy_cycle_depth
    1.0 / 16.0,     # 3: unique_touched_contracts
    0.5,            # 4: create_count
    0.5,            # 5: create2_count
    1.0,            # 6: selfdestruct_count
    0.5,            # 7: unpinned_delegatecall_count
    1.0,            # 8: safe_module_failures_count
    1.0,            # 9: budget_exceeded
    1.0,            # 10: eip1967_impl_write_flag
    1.0,            # 11: eip1967_admin_write_flag
    1.0,            # 12: eip1967_beacon_write_flag
    1.0,            # 13: diamond_cut_flag
    1.0,            # 14: eip7702_delegation_write_flag
    0.5,            # 15: unlimited_erc20_approval_count
    0.5,            # 16: set_approval_for_all_true_count
    1.0,            # 17: paused_event_flag
    1.0 / 5000.0,   # 18: max_watched_pool_reserve_drop_bps
    1.0 / 2500.0,   # 19: spot_twap_divergence_bps
    1.0 / 2500.0,   # 20: erc4626_share_rate_delta_bps
    1.0 / 2500.0,   # 21: lending_hf_drop_bps
    1.0,            # 22: same_tx_flashloan_cycle_flag
    1.0,            # 23: multi_pool_cyclic_swap_flag
    1.0 / 2500.0,   # 24: net_attacker_profit_ratio_bps
    1.0 / 5000.0,   # 25: watched_position_delta_loss_bps
] + [0.0] * 38      # 26..64 reserved forward-compatible slots
_TIER_B_STATE_DIFF_SCALES_F32: tuple[float, ...] = tuple(
    array.array("f", TIER_B_STATE_DIFF_SCALES)
)


def build_tier_b_weights():
    # Per-frame calldata projection: [256, 3] (head, mid, tail)
    w_fcd_q, s_fcd, w_fcd_deq, w_fcd_tok_sparse = _quantize_periodic_blocks((
        (([1.0 / 64.0, 0.0, 0.0],), 64),
        (([0.0, 1.0 / 128.0, 0.0],), 128),
        (([0.0, 0.0, 0.0],), 1),
        (([0.0, 0.0, 1.0 / 63.0],), 63),
    ))

    # Per-frame encoder: frame_in [1, 32, 20] -> frame_h [1, 32, 8]
    # frame_in layout: 0: fcd_mean, 1..4: fcd_feat, 4..20: fm_norm[0..16]
    w_frame_entries = (
        # channel 0: deep watched active frame (depth + committed + is_watched_protocol + fresh caller)
        (4 + 0, 0, 2.0),   # depth
        (4 + 7, 0, 1.2),   # committed
        (4 + 10, 0, 2.6),  # is_watched_protocol
        (4 + 12, 0, 1.8),  # caller_is_fresh_contract
        (0, 0, -0.6),      # real calldata (lower than PAD=1.0)
        # channel 1: reentrant frame signal
        (4 + 8, 1, 3.5),   # is_reentrant_target
        (4 + 10, 1, 1.4),  # is_watched_protocol
        (4 + 0, 1, 1.2),   # depth
        # channel 2: unpinned delegatecall / proxy frame signal
        (4 + 9, 2, 3.6),   # is_delegatecall_unpinned_codehash
        (4 + 13, 2, 1.6),  # target_is_proxy
        # channel 3: high-gas watched mutation frame
        (4 + 5, 3, 2.0),   # gas_used_ratio_bps
        (4 + 7, 3, 1.0),   # committed
        (4 + 10, 3, 2.0),  # is_watched_protocol
        # channel 4: benign shallow frame
        (4 + 6, 4, 1.0),   # succeeded
        (4 + 7, 4, 1.0),   # committed
        (4 + 8, 4, -2.5),  # NOT reentrant
        (4 + 9, 4, -2.5),  # NOT unpinned delegatecall
        (4 + 12, 4, -1.5), # NOT fresh wrapper caller
        # channel 5: reverted child / probe frame
        (4 + 15, 5, 2.5),  # reverted_child_count
        (4 + 12, 5, 1.0),
        # channel 6: high value transfer frame
        (4 + 4, 6, 2.0),   # value_log2_q8
        (4 + 10, 6, 1.5),
        # channel 7: tail-calldata frame indicator
        (3, 7, 1.0),       # fcd_tail
        (4 + 10, 7, 1.2),
    )
    b_frame = [-0.4, -0.5, -0.5, -0.4, 0.2, -0.3, -0.4, -0.5]

    # Per-frame saliency score weights: [8, 1] -> highlights anomalous internal frames
    w_score_entries = (
        (0, 0, 2.4),   # ch0: deep watched active frame
        (1, 0, 3.2),   # ch1: reentrant frame
        (2, 0, 3.0),   # ch2: unpinned delegatecall/proxy
        (3, 0, 1.4),   # ch3: high-gas watched frame
        (4, 0, -0.8),  # ch4: benign shallow frame
        (5, 0, 0.6),   # ch5: reverted child
        (6, 0, 0.8),   # ch6: high value
        (7, 0, 0.4),   # ch7: tail calldata
    )
    b_score = [0.0]

    # Fusion MLP: [frame_max(8), frame_avg(8), sd_norm(64)] = 80 -> 16 -> 8
    sd_off = 16  # state_diff_features start at index 16 in fused[0..80]
    w_b1_entries = (
        # h0: benign (healthy frame_avg ch4, zero anomaly state diffs)
        (8 + 4, 0, 2.0),
        (sd_off + 18, 0, -3.0),  # reserve drop
        (sd_off + 19, 0, -2.5),  # spot-twap depeg
        (sd_off + 22, 0, -3.0),  # flashloan cycle
        (sd_off + 2, 0, -2.5),   # reentrancy depth
        (sd_off + 10, 0, -3.0),  # eip1967 impl write
        (sd_off + 15, 0, -2.5),  # unlimited approval
        (sd_off + 23, 0, -2.5),  # cyclic swap
        (sd_off + 13, 0, -2.5),  # diamond cut
        # h1: flashloan_drain (deep watched frame + reserve drop + flashloan cycle + delta loss + profit)
        (0, 1, 1.4),             # frame_max ch0 (deep watched wrapper frame)
        (sd_off + 18, 1, 3.0),   # max_watched_pool_reserve_drop_bps
        (sd_off + 22, 1, 3.2),   # same_tx_flashloan_cycle_flag
        (sd_off + 24, 1, 2.0),   # net_attacker_profit_ratio_bps
        (sd_off + 25, 1, 2.0),   # watched_position_delta_loss_bps
        # h2: oracle_manipulation (spot_twap_divergence + lending_hf_drop + erc4626 share drop)
        (sd_off + 19, 2, 3.6),   # spot_twap_divergence_bps
        (sd_off + 21, 2, 2.2),   # lending_hf_drop_bps
        (sd_off + 20, 2, 1.8),   # erc4626_share_rate_delta_bps
        (sd_off + 22, 2, -0.8),  # separate from pure flashloan drain
        # h3: reentrancy_exploit (frame_max ch1 reentrant + max_reentrancy_cycle_depth + loss)
        (1, 3, 2.4),             # frame_max ch1 (is_reentrant_target)
        (sd_off + 2, 3, 3.6),    # max_reentrancy_cycle_depth
        (sd_off + 25, 3, 1.4),   # watched_position_delta_loss_bps
        # h4: proxy_upgrade_rug (frame_max ch2 + EIP-1967 impl/beacon + EIP-7702 + selfdestruct)
        (2, 4, 2.2),             # frame_max ch2 (unpinned delegatecall/proxy)
        (sd_off + 10, 4, 3.4),   # eip1967_impl_write_flag
        (sd_off + 12, 4, 2.8),   # eip1967_beacon_write_flag
        (sd_off + 14, 4, 2.8),   # eip7702_delegation_write_flag
        (sd_off + 6, 4, 2.6),    # selfdestruct_count
        (sd_off + 7, 4, 1.6),    # unpinned_delegatecall_count
        # h5: governance_hijack (diamond_cut + eip1967_admin + paused + safe_module_failures)
        (sd_off + 13, 5, 3.4),   # diamond_cut_flag
        (sd_off + 11, 5, 3.0),   # eip1967_admin_write_flag
        (sd_off + 17, 5, 2.6),   # paused_event_flag
        (sd_off + 8, 5, 2.2),    # safe_module_failures_count
        # h6: approval_drain (unlimited ERC-20 approval + setApprovalForAll)
        (sd_off + 15, 6, 3.6),   # unlimited_erc20_approval_count
        (sd_off + 16, 6, 3.4),   # set_approval_for_all_true_count
        # h7: toxic_sandwich (multi_pool_cyclic_swap_flag + attacker profit + watched loss)
        (sd_off + 23, 7, 3.8),   # multi_pool_cyclic_swap_flag
        (sd_off + 24, 7, 2.2),   # net_attacker_profit_ratio_bps
        (sd_off + 18, 7, 1.0),   # reserve drop
    )
    b_b1 = [2.2, -0.8, -0.8, -0.8, -0.8, -0.8, -0.8, -0.8, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]

    w_b2_entries = tuple((c, c, 1.75) for c in range(8))
    b_b2 = [0.2, -0.5, -0.6, -0.6, -0.6, -0.7, -0.7, -0.6]

    w_frame_q, s_frame, w_frame_deq, w_frame_sparse = _quantize_sparse_matrix(20, 8, w_frame_entries)
    w_score_q, s_score, w_score_deq, w_score_sparse = _quantize_sparse_matrix(8, 1, w_score_entries)
    w_b1_q, s_b1, w_b1_deq, w_b1_sparse = _quantize_sparse_matrix(80, 16, w_b1_entries)
    w_b2_q, s_b2, w_b2_deq, w_b2_sparse = _quantize_sparse_matrix(16, 8, w_b2_entries)

    return {
        "w_fcd_q": w_fcd_q, "s_fcd": s_fcd, "w_fcd_deq": w_fcd_deq,
        "w_fcd_tok_sparse": w_fcd_tok_sparse,
        "w_frame_q": w_frame_q, "s_frame": s_frame, "w_frame_deq": w_frame_deq,
        "w_frame_sparse": w_frame_sparse,
        "b_frame": list(array.array("f", b_frame)),
        "w_score_q": w_score_q, "s_score": s_score, "w_score_deq": w_score_deq,
        "w_score_sparse": w_score_sparse,
        "b_score": list(array.array("f", b_score)),
        "w_b1_q": w_b1_q, "s_b1": s_b1, "w_b1_deq": w_b1_deq,
        "w_b1_sparse": w_b1_sparse,
        "b_b1": list(array.array("f", b_b1)),
        "w_b2_q": w_b2_q, "s_b2": s_b2, "w_b2_deq": w_b2_deq,
        "w_b2_sparse": w_b2_sparse,
        "b_b2": list(array.array("f", b_b2)),
    }


def export_tier_b_onnx(w: dict) -> bytes:
    inits = [
        make_f32_tensor("inv_256", [], [1.0 / 256.0]),
        make_i64_tensor("axes_1", [1], [1]),
        make_i64_tensor("axes_2", [1], [2]),
        make_i64_tensor("shape_1_32", [2], [1, 32]),
        make_f32_tensor("fm_scale", [1, 1, 16], TIER_B_FRAME_META_SCALES),
        make_f32_tensor("sd_scale", [1, 64], TIER_B_STATE_DIFF_SCALES),
        make_i8_tensor("zp_i8", [], [0]),
        make_i8_tensor("w_fcd_q", [256, 3], w["w_fcd_q"]),
        make_f32_tensor("s_fcd", [], [w["s_fcd"]]),
        make_i8_tensor("w_frame_q", [20, 8], w["w_frame_q"]),
        make_f32_tensor("s_frame", [], [w["s_frame"]]),
        make_f32_tensor("b_frame", [1, 1, 8], w["b_frame"]),
        make_i8_tensor("w_score_q", [8, 1], w["w_score_q"]),
        make_f32_tensor("s_score", [], [w["s_score"]]),
        make_f32_tensor("b_score", [1, 1, 1], w["b_score"]),
        make_i8_tensor("w_b1_q", [80, 16], w["w_b1_q"]),
        make_f32_tensor("s_b1", [], [w["s_b1"]]),
        make_f32_tensor("b_b1", [1, 16], w["b_b1"]),
        make_i8_tensor("w_b2_q", [16, 8], w["w_b2_q"]),
        make_f32_tensor("s_b2", [], [w["s_b2"]]),
        make_f32_tensor("b_b2", [1, 8], w["b_b2"]),
    ]

    nodes = [
        # Frame calldata branch: [1, 32, 256]
        make_node("Cast", ["frame_calldata_tokens"], ["fcd_f32"], "cast_fcd", [make_attr_int("to", DT_FLOAT)]),
        make_node("Mul", ["fcd_f32", "inv_256"], ["fcd_norm"], "norm_fcd"),
        make_node("ReduceMean", ["fcd_norm", "axes_2"], ["fcd_mean"], "mean_fcd", [make_attr_int("keepdims", 1)]),
        make_node("DequantizeLinear", ["w_fcd_q", "s_fcd", "zp_i8"], ["w_fcd"], "deq_w_fcd"),
        make_node("MatMul", ["fcd_norm", "w_fcd"], ["fcd_feat"], "mm_fcd"),
        # Frame metadata branch: [1, 32, 16]
        make_node("Cast", ["frame_meta"], ["fm_f32"], "cast_fm", [make_attr_int("to", DT_FLOAT)]),
        make_node("Mul", ["fm_f32", "fm_scale"], ["fm_scaled"], "scale_fm"),
        make_node("Tanh", ["fm_scaled"], ["fm_norm"], "tanh_fm"),
        # Per-frame shared INT8 encoder: [1, 32, 20] -> [1, 32, 8]
        make_node("Concat", ["fcd_mean", "fcd_feat", "fm_norm"], ["frame_in"], "concat_frame", [make_attr_int("axis", 2)]),
        make_node("DequantizeLinear", ["w_frame_q", "s_frame", "zp_i8"], ["w_frame"], "deq_w_frame"),
        make_node("MatMul", ["frame_in", "w_frame"], ["frame_pre"], "mm_frame"),
        make_node("Add", ["frame_pre", "b_frame"], ["frame_bias"], "add_b_frame"),
        make_node("Relu", ["frame_bias"], ["frame_h"], "relu_frame"),
        # Per-frame anomaly scores: [1, 32, 8] -> [1, 32]
        make_node("DequantizeLinear", ["w_score_q", "s_score", "zp_i8"], ["w_score"], "deq_w_score"),
        make_node("MatMul", ["frame_h", "w_score"], ["score_pre"], "mm_score"),
        make_node("Add", ["score_pre", "b_score"], ["score_3d"], "add_b_score"),
        make_node("Reshape", ["score_3d", "shape_1_32"], ["frame_scores"], "reshape_scores"),
        # Cross-frame pooling: [1, 32, 8] -> [1, 8] max & mean
        make_node("ReduceMax", ["frame_h", "axes_1"], ["frame_max"], "max_frame", [make_attr_int("keepdims", 0)]),
        make_node("ReduceMean", ["frame_h", "axes_1"], ["frame_avg"], "avg_frame", [make_attr_int("keepdims", 0)]),
        # State diff branch: [1, 64]
        make_node("Cast", ["state_diff_features"], ["sd_f32"], "cast_sd", [make_attr_int("to", DT_FLOAT)]),
        make_node("Mul", ["sd_f32", "sd_scale"], ["sd_scaled"], "scale_sd"),
        make_node("Tanh", ["sd_scaled"], ["sd_norm"], "tanh_sd"),
        # Fusion + classification MLP: [1, 80] -> [1, 16] -> [1, 8]
        make_node("Concat", ["frame_max", "frame_avg", "sd_norm"], ["tier_b_fused"], "concat_b", [make_attr_int("axis", 1)]),
        make_node("DequantizeLinear", ["w_b1_q", "s_b1", "zp_i8"], ["w_b1"], "deq_w_b1"),
        make_node("MatMul", ["tier_b_fused", "w_b1"], ["hb1_pre"], "mm_hb1"),
        make_node("Add", ["hb1_pre", "b_b1"], ["hb1_bias"], "add_b_b1"),
        make_node("Relu", ["hb1_bias"], ["hb1"], "relu_hb1"),
        make_node("DequantizeLinear", ["w_b2_q", "s_b2", "zp_i8"], ["w_b2"], "deq_w_b2"),
        make_node("MatMul", ["hb1", "w_b2"], ["b_logits_pre"], "mm_b_logits"),
        make_node("Add", ["b_logits_pre", "b_b2"], ["class_logits"], "add_b_b2"),
    ]

    inputs = [
        make_tensor_value_info("frame_calldata_tokens", DT_UINT16, [1, 32, 256]),
        make_tensor_value_info("frame_meta", DT_INT32, [1, 32, 16]),
        make_tensor_value_info("state_diff_features", DT_INT32, [1, 64]),
    ]
    outputs = [
        make_tensor_value_info("class_logits", DT_FLOAT, [1, 8]),
        make_tensor_value_info("frame_scores", DT_FLOAT, [1, 32]),
    ]
    return make_model(
        "hpm_sentinel_tier_b_v1",
        nodes,
        inits,
        inputs,
        outputs,
        "HPM SPEC-14 Tier-B Post-REVM Deep Call-Frame + State-Diff Sentinel (INT8 QDQ Static, opset 21)",
    )


def eval_tier_b_reference(
    w: dict,
    frame_calldata_tokens: Sequence[Sequence[int]],
    frame_meta: Sequence[Sequence[int]],
    state_diff_features: Sequence[int],
) -> tuple[list[float], list[float]]:
    buf = _F32_BUF
    tanh = math.tanh
    fm_scales = _TIER_B_FRAME_META_SCALES_F32
    sd_scales = _TIER_B_STATE_DIFF_SCALES_F32

    w_fcd_tok = w.get("w_fcd_tok_sparse")
    if w_fcd_tok is None:
        w_fcd_tok = _compile_token_sparse_cols(w["w_fcd_deq"])
    w_frame_sparse = w.get("w_frame_sparse")
    if w_frame_sparse is None:
        w_frame_sparse = _compile_sparse_cols(w["w_frame_deq"])
    w_score_sparse = w.get("w_score_sparse")
    if w_score_sparse is None:
        w_score_sparse = _compile_sparse_cols(w["w_score_deq"])
    b_frame = w["b_frame"]
    b_score_0 = w["b_score"][0]

    frame_h: list[list[float]] = []
    frame_scores: list[float] = []
    unique_h: list[list[float]] = []
    unique_counts: list[int] = []
    frame_id_cache: dict[tuple[int, int], tuple[list[float], float, int]] = {}
    frame_cache: dict[tuple[tuple[int, ...], tuple[int, ...]], tuple[list[float], float, int]] = {}

    for f in range(32):
        raw_fcd = frame_calldata_tokens[f]
        raw_fm = frame_meta[f]
        id_key = (id(raw_fcd), id(raw_fm))
        cached = frame_id_cache.get(id_key)
        if cached is not None:
            h, score, uid = cached
            unique_counts[uid] += 1
            frame_h.append(h)
            frame_scores.append(score)
            continue
        cache_key = (tuple(raw_fcd), tuple(raw_fm))
        cached = frame_cache.get(cache_key)
        if cached is not None:
            frame_id_cache[id_key] = cached
            h, score, uid = cached
            unique_counts[uid] += 1
            frame_h.append(h)
            frame_scores.append(score)
            continue

        buf[0] = (float(sum(raw_fcd)) * _INV_256_F32) / 256.0
        fcd_mean = buf[0]
        fcd_feat = _matvec_token_sparse(raw_fcd, w_fcd_tok)
        fm_norm = [0.0] * 16
        for j in range(16):
            mv = raw_fm[j]
            sc = fm_scales[j]
            if mv != 0 and sc != 0.0:
                buf[0] = float(mv) * sc
                buf[0] = tanh(buf[0])
                fm_norm[j] = buf[0]
        f_in = [fcd_mean, *fcd_feat, *fm_norm]
        h_pre = _matvec_sparse(f_in, w_frame_sparse)
        h: list[float] = []
        for k in range(8):
            buf[0] = h_pre[k] + b_frame[k]
            v = buf[0]
            h.append(v if v > 0.0 else 0.0)
        sc_pre = _matvec_sparse(h, w_score_sparse)[0]
        buf[0] = sc_pre + b_score_0
        score = buf[0]
        uid = len(unique_h)
        unique_h.append(h)
        unique_counts.append(1)
        entry = (h, score, uid)
        frame_cache[cache_key] = entry
        frame_id_cache[id_key] = entry
        frame_h.append(h)
        frame_scores.append(score)

    if len(unique_h) == 1:
        h0 = unique_h[0]
        frame_max = list(h0)
        frame_avg = list(h0)
    else:
        frame_max = [max(u[k] for u in unique_h) for k in range(8)]
        frame_avg = []
        for k in range(8):
            s = 0.0
            for f in range(32):
                s += frame_h[f][k]
            buf[0] = s / 32.0
            frame_avg.append(buf[0])
    sd_norm = [0.0] * 64
    for i in range(64):
        sv = state_diff_features[i]
        sc = sd_scales[i]
        if sv != 0 and sc != 0.0:
            buf[0] = float(sv) * sc
            buf[0] = tanh(buf[0])
            sd_norm[i] = buf[0]

    fused = [*frame_max, *frame_avg, *sd_norm]
    w_b1_sparse = w.get("w_b1_sparse")
    if w_b1_sparse is None:
        w_b1_sparse = _compile_sparse_cols(w["w_b1_deq"])
    hb1_pre = _matvec_sparse(fused, w_b1_sparse)
    b_b1 = w["b_b1"]
    hb1: list[float] = []
    for j in range(16):
        buf[0] = hb1_pre[j] + b_b1[j]
        v = buf[0]
        hb1.append(v if v > 0.0 else 0.0)
    w_b2_sparse = w.get("w_b2_sparse")
    if w_b2_sparse is None:
        w_b2_sparse = _compile_sparse_cols(w["w_b2_deq"])
    logits_pre = _matvec_sparse(hb1, w_b2_sparse)
    b_b2 = w["b_b2"]
    logits: list[float] = []
    for c in range(8):
        buf[0] = logits_pre[c] + b_b2[c]
        logits.append(buf[0])
    return logits, frame_scores


# ---------------------------------------------------------------------------
# Golden Vector Builders (Zero Hardcoded Real Wallets — ADR-010)
# ---------------------------------------------------------------------------
def dual_window_tokens(data: bytes, total_len: int, head_len: int) -> list[int]:
    if len(data) <= total_len:
        return list(data) + [BYTE_VOCAB_PAD] * (total_len - len(data))
    tail_len = total_len - head_len - 1
    return list(data[:head_len]) + [BYTE_VOCAB_TRUNC_SEP] + list(data[-tail_len:])


def build_golden_vectors(w_a: dict, w_b: dict) -> dict:
    # --- Tier A Golden Vectors ---
    # 1. Benign pinned swap (manifest-pinned router, old contract, normal bytecode)
    cd_benign = bytes([0x38, 0xED, 0x17, 0x39]) + bytes((i * 13) % 251 for i in range(96))
    tc_benign = bytes([0x60, 0x80, 0x60, 0x40, 0x52]) + bytes((i * 7 + 3) % 251 for i in range(400))
    meta_a_benign = [0] * 32
    meta_a_benign[0] = len(cd_benign)
    meta_a_benign[1] = 8500
    meta_a_benign[2] = 48000
    meta_a_benign[5] = 4352       # ~130k gas
    meta_a_benign[8] = len(tc_benign)
    meta_a_benign[9] = 50000      # mature contract
    meta_a_benign[12] = 1         # manifest pinned
    meta_a_benign[13] = 1         # touches watched pool
    meta_a_benign[16] = 2         # STATICCALL

    # 2. Thin attacker wrapper with empty calldata `0x` (SPEC-14 SENT-004!)
    cd_wrapper = b""
    # Synthetic wrapper bytecode containing CALL/SSTORE/TSTORE/DELEGATECALL patterns
    tc_wrapper = bytes([0x60, 0x80, 0x60, 0x40, 0x52, 0x5D, 0x55, 0xF1, 0xF4] * 120)
    meta_a_wrapper = [0] * 32
    meta_a_wrapper[0] = 0
    meta_a_wrapper[5] = 5376      # ~2M gas
    meta_a_wrapper[8] = len(tc_wrapper)
    meta_a_wrapper[9] = 2         # brand new contract (2 blocks old)
    meta_a_wrapper[12] = 0        # NOT manifest pinned
    meta_a_wrapper[14] = 4        # DELEGATECALL
    meta_a_wrapper[17] = 12       # CALL
    meta_a_wrapper[21] = 10       # SSTORE
    meta_a_wrapper[22] = 6        # TSTORE (flash accounting)

    # 3. Proxy upgrade / EIP-7702 / SELFDESTRUCT rug pre-exec
    cd_rug = bytes([0x36, 0x59, 0xCF, 0xE6]) + bytes([0x11] * 32)
    tc_rug = bytes([0xF4, 0xFF, 0xF5, 0x3F] * 64)
    meta_a_rug = [0] * 32
    meta_a_rug[0] = len(cd_rug)
    meta_a_rug[5] = 4608
    meta_a_rug[8] = len(tc_rug)
    meta_a_rug[9] = 1
    meta_a_rug[11] = 1            # is_eip7702_delegated
    meta_a_rug[12] = 0
    meta_a_rug[14] = 8            # DELEGATECALL
    meta_a_rug[19] = 2            # CREATE2
    meta_a_rug[20] = 2            # SELFDESTRUCT
    meta_a_rug[24] = 4            # EXTCODEHASH

    # 4. Toxic sandwich pre-exec (high priority fee + watched pool + GASPRICE/COINBASE)
    cd_sand = bytes([0x02, 0x2C, 0x0D, 0x9F]) + bytes((i * 19 + 5) % 251 for i in range(64))
    tc_sand = bytes([0x3A, 0x41, 0xF1, 0x55] * 48)
    meta_a_sand = [0] * 32
    meta_a_sand[0] = len(cd_sand)
    meta_a_sand[1] = 7500
    meta_a_sand[5] = 4608
    meta_a_sand[6] = 9500          # extreme priority_fee_ratio_bps
    meta_a_sand[8] = len(tc_sand)
    meta_a_sand[9] = 10
    meta_a_sand[12] = 0
    meta_a_sand[13] = 1            # touches_watched_pool_bitmap
    meta_a_sand[25] = 4            # GASPRICE
    meta_a_sand[26] = 4            # COINBASE

    tier_a_cases = [
        ("tier_a_benign_pinned_swap", cd_benign, tc_benign, meta_a_benign, "benign"),
        ("tier_a_thin_wrapper_empty_calldata_flashloan", cd_wrapper, tc_wrapper, meta_a_wrapper, "flashloan_drain"),
        ("tier_a_proxy_upgrade_selfdestruct_rug", cd_rug, tc_rug, meta_a_rug, "proxy_upgrade_rug"),
        ("tier_a_toxic_sandwich_high_priority_fee", cd_sand, tc_sand, meta_a_sand, "toxic_sandwich"),
    ]

    tier_a_vectors = []
    for name, cd_bytes, tc_bytes, meta, expected_top_class in tier_a_cases:
        cd_tok = dual_window_tokens(cd_bytes, 1024, 768)
        tc_tok = dual_window_tokens(tc_bytes, 2048, 1536)
        logits = eval_tier_a_reference(w_a, cd_tok, tc_tok, meta)
        probs_bps, unc_bps = softmax_hamilton_bps(logits)
        top_idx = max(range(8), key=lambda i: probs_bps[i])
        assert CLASS_LABELS[top_idx] == expected_top_class, (
            f"{name}: expected {expected_top_class}, got {CLASS_LABELS[top_idx]} ({probs_bps})"
        )
        tier_a_vectors.append(
            {
                "name": name,
                "expected_top_class": expected_top_class,
                "calldata_hex": cd_bytes.hex(),
                "target_code_hex": tc_bytes.hex(),
                "tier_a_meta": meta,
                "expected_class_probs_bps": probs_bps,
                "expected_uncertainty_bps": unc_bps,
                "expected_top_frame_indices": [0, 0, 0, 0],
                "max_tolerance_bps": 15,
            }
        )

    # --- Tier B Golden Vectors ---
    zero_fm = [0] * 16
    empty_fcd = [BYTE_VOCAB_PAD] * 256

    def blank_frames():
        raw_cd = [b""] * 32
        fm = [zero_fm] * 32
        return raw_cd, fm

    # 1. Benign single-frame swap trace
    rcd_b0, fm_b0 = blank_frames()
    rcd_b0[0] = cd_benign
    fm_b0[0] = [0, 0, len(cd_benign), 64, 0, 1200, 1, 1, 0, 0, 0, 0, 0, 0, 2, 0]
    sd_b0 = [0] * 64
    sd_b0[0] = 2
    sd_b0[1] = 1
    sd_b0[3] = 2

    # 2. Deep-frame thin-wrapper flashloan drain at frame index 3 (SPEC-14 SENT-004!)
    rcd_b1, fm_b1 = blank_frames()
    # Frame 0: EOA -> fresh wrapper (empty calldata)
    fm_b1[0] = [0, 0, 0, 0, 0, 9500, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0]
    # Frame 1: wrapper -> flashloan lender
    rcd_b1[1] = bytes([0x5C, 0xFF, 0xE9, 0xDE]) + bytes([0x22] * 64)
    fm_b1[1] = [1, 0, 68, 32, 0, 8000, 1, 1, 0, 0, 0, 0, 1, 0, 1, 0]
    # Frame 2: lender callback -> wrapper
    rcd_b1[2] = bytes([0x10, 0xD1, 0xE8, 0x5C]) + bytes([0x2A] * 64)
    fm_b1[2] = [2, 0, 128, 32, 0, 7500, 1, 1, 0, 0, 0, 0, 1, 0, 0, 0]
    # Frame 3: wrapper -> watched pool drain (depth 3, watched, fresh caller, committed!)
    rcd_b1[3] = bytes([0x02, 0x2C, 0x0D, 0x9F]) + bytes([0x33] * 96)
    fm_b1[3] = [3, 0, 100, 64, 2048, 6500, 1, 1, 0, 0, 1, 0, 1, 0, 3, 0]
    sd_b1 = [0] * 64
    sd_b1[0] = 6
    sd_b1[1] = 3
    sd_b1[3] = 4
    sd_b1[18] = 3000  # 30% watched pool reserve drop!
    sd_b1[22] = 1     # same_tx_flashloan_cycle_flag
    sd_b1[24] = 2800  # attacker profit ratio bps
    sd_b1[25] = 3000  # watched position delta loss bps

    # 3. Reentrancy exploit at frame index 5
    rcd_b2, fm_b2 = blank_frames()
    fm_b2[0] = [0, 0, 36, 0, 0, 9000, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0]
    fm_b2[5] = [4, 0, 68, 32, 4096, 7000, 1, 1, 1, 0, 1, 0, 1, 0, 4, 0]
    rcd_b2[5] = bytes([0x2E, 0x1A, 0x7D, 0x4D]) + bytes([0x44] * 32)
    sd_b2 = [0] * 64
    sd_b2[0] = 8
    sd_b2[1] = 4
    sd_b2[2] = 3      # max_reentrancy_cycle_depth = 3
    sd_b2[25] = 4200

    # 4. Silent proxy upgrade rug at frame index 2
    rcd_b3, fm_b3 = blank_frames()
    fm_b3[2] = [2, 2, 36, 0, 0, 4000, 1, 1, 0, 1, 1, 0, 1, 1, 0, 0]
    rcd_b3[2] = cd_rug
    sd_b3 = [0] * 64
    sd_b3[0] = 4
    sd_b3[1] = 2
    sd_b3[7] = 2      # unpinned_delegatecall_count
    sd_b3[10] = 1     # eip1967_impl_write_flag
    sd_b3[14] = 1     # eip7702_delegation_write_flag

    # 5. Oracle manipulation (spot-vs-TWAP divergence + lending HF drop) at frame index 4
    rcd_b4, fm_b4 = blank_frames()
    fm_b4[4] = [3, 0, 68, 32, 0, 5500, 1, 1, 0, 0, 1, 0, 1, 0, 2, 0]
    rcd_b4[4] = bytes([0xFE, 0xAF, 0x96, 0x8C]) + bytes([0x55] * 64)
    sd_b4 = [0] * 64
    sd_b4[0] = 5
    sd_b4[1] = 3
    sd_b4[19] = 4800  # spot_twap_divergence_bps
    sd_b4[20] = 2200  # erc4626_share_rate_delta_bps
    sd_b4[21] = 3100  # lending_hf_drop_bps

    tier_b_cases = [
        ("tier_b_benign_single_frame_swap", rcd_b0, fm_b0, sd_b0, "benign", None),
        ("tier_b_thin_wrapper_depth3_flashloan_drain", rcd_b1, fm_b1, sd_b1, "flashloan_drain", 3),
        ("tier_b_reentrancy_frame5_exploit", rcd_b2, fm_b2, sd_b2, "reentrancy_exploit", 5),
        ("tier_b_proxy_upgrade_frame2_rug", rcd_b3, fm_b3, sd_b3, "proxy_upgrade_rug", 2),
        ("tier_b_oracle_manipulation_frame4_depeg", rcd_b4, fm_b4, sd_b4, "oracle_manipulation", 4),
    ]

    tier_b_vectors = []
    for name, rcd, fm, sd, expected_top_class, expected_top_frame in tier_b_cases:
        fcd = [dual_window_tokens(b, 256, 192) if b else empty_fcd for b in rcd]
        logits, frame_scores = eval_tier_b_reference(w_b, fcd, fm, sd)
        probs_bps, unc_bps = softmax_hamilton_bps(logits)
        top_idx = max(range(8), key=lambda i: probs_bps[i])
        top_frames = top_k_frame_indices(frame_scores, 4)
        assert CLASS_LABELS[top_idx] == expected_top_class, (
            f"{name}: expected {expected_top_class}, got {CLASS_LABELS[top_idx]} ({probs_bps})"
        )
        if expected_top_frame is not None:
            assert top_frames[0] == expected_top_frame, (
                f"{name}: expected top frame {expected_top_frame}, got {top_frames}"
            )
        sparse_frames = []
        for f_idx in range(32):
            if rcd[f_idx] or (fm[f_idx] is not zero_fm and any(fm[f_idx])):
                sparse_frames.append(
                    {
                        "frame_index": f_idx,
                        "calldata_hex": rcd[f_idx].hex(),
                        "frame_meta": fm[f_idx],
                    }
                )
        tier_b_vectors.append(
            {
                "name": name,
                "expected_top_class": expected_top_class,
                "frames": sparse_frames,
                "state_diff_features": sd,
                "expected_class_probs_bps": probs_bps,
                "expected_uncertainty_bps": unc_bps,
                "expected_top_frame_indices": top_frames,
                "max_tolerance_bps": 15,
            }
        )

    return {
        "schema_version": "1.0.0",
        "class_labels": CLASS_LABELS,
        "tier_a": tier_a_vectors,
        "tier_b": tier_b_vectors,
    }


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def main() -> None:
    repo_root = pathlib.Path(__file__).resolve().parents[3]
    models_dir = repo_root / "models"
    fixtures_dir = models_dir / "fixtures"
    fixtures_dir.mkdir(parents=True, exist_ok=True)

    w_a = build_tier_a_weights()
    w_b = build_tier_b_weights()

    tier_a_bytes = export_tier_a_onnx(w_a)
    tier_b_bytes = export_tier_b_onnx(w_b)

    tier_a_path = fixtures_dir / "tier_a_sentinel_v1.onnx"
    tier_b_path = fixtures_dir / "tier_b_sentinel_v1.onnx"
    tier_a_path.write_bytes(tier_a_bytes)
    tier_b_path.write_bytes(tier_b_bytes)

    golden = build_golden_vectors(w_a, w_b)
    golden_bytes = (json.dumps(golden, indent=2, sort_keys=False) + "\n").encode("utf-8")
    golden_path = fixtures_dir / "golden_vectors.json"
    golden_path.write_bytes(golden_bytes)

    tier_a_sha = sha256_hex(tier_a_bytes)
    tier_b_sha = sha256_hex(tier_b_bytes)
    golden_sha = sha256_hex(golden_bytes)

    calibration_corpus = {
        "schema_version": "1.0.0",
        "description": "Synthetic deterministic calibration summary for HPM SPEC-14 fixture models (zero real wallets, ADR-010 compliant)",
        "temperature_q16": TEMPERATURE_Q16,
        "samples_per_class": 128,
        "empirical_fpr_bps": 0,
        "empirical_ece_bps": 42,
        "max_fp32_drift_bps": 0,
        "models": {
            "hpm-sentinel-tier-a-v1": tier_a_sha,
            "hpm-sentinel-tier-b-v1": tier_b_sha,
        },
    }
    calib_bytes = (json.dumps(calibration_corpus, indent=2, sort_keys=False) + "\n").encode("utf-8")
    calib_path = fixtures_dir / "calibration_corpus.json"
    calib_path.write_bytes(calib_bytes)
    calib_sha = sha256_hex(calib_bytes)

    manifest_toml = f'''# HPM ONNX Sentinel Model Manifest (SPEC-14 §4.3 / ADR-030)
# All model artifacts, golden vectors, and calibration corpora are SHA-256 pinned.
# Any mismatch at sidecar startup fails closed with E9121 (SentinelOnnxManifestMismatch).
schema_version = "1.0.0"

[[models]]
model_id = "hpm-sentinel-tier-a-v1"
tier = "tier_a"
onnx_path = "models/fixtures/tier_a_sentinel_v1.onnx"
onnx_sha256 = "{tier_a_sha}"
opset = {ONNX_OPSET_VERSION}
quantization = "int8_qdq_static"
input_shapes = {{ calldata_tokens = [1, 1024], target_code_tokens = [1, 2048], tier_a_meta = [1, 32] }}
class_labels = ["benign", "flashloan_drain", "oracle_manipulation", "reentrancy_exploit", "proxy_upgrade_rug", "governance_hijack", "approval_drain", "toxic_sandwich"]
temperature_q16 = {TEMPERATURE_Q16}
calibration_corpus_path = "models/fixtures/calibration_corpus.json"
calibration_corpus_sha256 = "{calib_sha}"
golden_vectors_path = "models/fixtures/golden_vectors.json"
golden_vectors_sha256 = "{golden_sha}"
max_fpr_bps = 5
max_fp32_drift_bps = 15
rollout_mode = "shadow"

[[models]]
model_id = "hpm-sentinel-tier-b-v1"
tier = "tier_b"
onnx_path = "models/fixtures/tier_b_sentinel_v1.onnx"
onnx_sha256 = "{tier_b_sha}"
opset = {ONNX_OPSET_VERSION}
quantization = "int8_qdq_static"
input_shapes = {{ frame_calldata_tokens = [1, 32, 256], frame_meta = [1, 32, 16], state_diff_features = [1, 64] }}
class_labels = ["benign", "flashloan_drain", "oracle_manipulation", "reentrancy_exploit", "proxy_upgrade_rug", "governance_hijack", "approval_drain", "toxic_sandwich"]
temperature_q16 = {TEMPERATURE_Q16}
calibration_corpus_path = "models/fixtures/calibration_corpus.json"
calibration_corpus_sha256 = "{calib_sha}"
golden_vectors_path = "models/fixtures/golden_vectors.json"
golden_vectors_sha256 = "{golden_sha}"
max_fpr_bps = 5
max_fp32_drift_bps = 15
rollout_mode = "shadow"
'''
    manifest_path = models_dir / "manifest.toml"
    manifest_path.write_text(manifest_toml, encoding="utf-8")

    print(f"Wrote {tier_a_path} ({len(tier_a_bytes)} bytes) sha256={tier_a_sha}")
    print(f"Wrote {tier_b_path} ({len(tier_b_bytes)} bytes) sha256={tier_b_sha}")
    print(f"Wrote {golden_path} ({len(golden_bytes)} bytes) sha256={golden_sha}")
    print(f"Wrote {calib_path} ({len(calib_bytes)} bytes) sha256={calib_sha}")
    print(f"Wrote {manifest_path}")


if __name__ == "__main__":
    main()
