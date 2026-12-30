/**
 * Plain ES Module Web Worker bridging `/score` CodeMirror 6 LSP requests to the
 * compiled Rust `crates/hpm-wasm` engine (`./hpm_wasm.js`, `./hpm_wasm_bg.wasm.gz`,
 * `./hpm_wasm_bg.wasm`, `./hpm-catalog.gz.bin`).
 *
 * Contract (#779 §3 & #780 §3):
 * - Request:  { id: number, type: "init" | "analyze" | "cursor" | "complete" | "hover" | "definition", payload?: unknown }
 * - Response: { id: number, ok: boolean, data?: unknown, error?: string }
 * - Streams pre-compressed `hpm_wasm_bg.wasm.gz` via `DecompressionStream("gzip")` into
 *   `WebAssembly.instantiateStreaming` with automatic fallback to `hpm_wasm_bg.wasm`.
 * - Uses `analyze_incremental` / `active_node_at_cursor` for ~75 B cursor-only deltas with
 *   automatic fallback to `analyze` if an older WASM binary is loaded.
 * - Zero console.*, zero eval, zero new Function.
 */

let initPromise = null;
let wasmModule = null;
let queryCached = null;
let initResult = null;
let cachedDocVersion = 0;
let cachedFullResponse = null;
let cachedSource = null;

// Reject obviously oversized strings before retaining a reference. Rust enforces the byte limit.
const MAX_SOURCE_CODE_UNITS = 2 * 1024 * 1024;
const MAX_CATALOG_BYTES = 16 * 1024 * 1024;

async function decompressCatalogBytes(buffer) {
  const bytes = new Uint8Array(buffer);
  const isGzip = bytes.length >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b;
  if (!isGzip) {
    if (bytes.byteLength > MAX_CATALOG_BYTES) {
      throw new Error("Catalog payload exceeds 16 MiB safety limit");
    }
    return bytes;
  }
  if (typeof DecompressionStream === "undefined") {
    throw new Error("DecompressionStream unavailable for gzip catalog");
  }
  const stream = new Response(bytes).body.pipeThrough(new DecompressionStream("gzip"));
  const reader = stream.getReader();
  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) {
      break;
    }
    total += value.byteLength;
    if (total > MAX_CATALOG_BYTES) {
      await reader.cancel();
      throw new Error("Decompressed catalog exceeds 16 MiB safety limit");
    }
    chunks.push(value);
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return merged;
}

async function instantiateWasmModule(mod, wasmGzPromise, wasmUrl) {
  if (wasmGzPromise && typeof DecompressionStream !== "undefined") {
    try {
      const gzResp = await wasmGzPromise;
      if (gzResp && gzResp.ok && gzResp.body) {
        const encoding = (gzResp.headers.get("content-encoding") || "").toLowerCase();
        const wasmBody = encoding.includes("gzip")
          ? gzResp.body
          : gzResp.body.pipeThrough(new DecompressionStream("gzip"));
        const streamingResp = new Response(wasmBody, {
          status: 200,
          headers: { "Content-Type": "application/wasm" },
        });
        return await mod.default({ module_or_path: streamingResp });
      }
    } catch {
      // Fall back cleanly to raw uncompressed .wasm below.
    }
  }

  const rawResp = await fetch(wasmUrl);
  if (!rawResp.ok) {
    throw new Error(`WASM fetch failed (${rawResp.status})`);
  }
  const contentType = (rawResp.headers.get("content-type") || "").toLowerCase();
  if (contentType.includes("application/wasm") && typeof WebAssembly.instantiateStreaming === "function") {
    try {
      return await mod.default({ module_or_path: rawResp.clone() });
    } catch {
      // Fall back to arrayBuffer instantiation if streaming fails.
    }
  }
  const wasmBytes = await rawResp.arrayBuffer();
  return mod.default({ module_or_path: wasmBytes });
}

async function ensureInitialized() {
  if (wasmModule && initResult) {
    return initResult;
  }
  if (!initPromise) {
    initPromise = (async () => {
      const wasmUrl = new URL("./hpm_wasm_bg.wasm", import.meta.url);
      const wasmGzUrl = new URL("./hpm_wasm_bg.wasm.gz", import.meta.url);
      const jsUrl = new URL("./hpm_wasm.js", import.meta.url);
      const catalogUrl = new URL("./hpm-catalog.gz.bin", import.meta.url);

      const wasmGzPromise =
        typeof DecompressionStream !== "undefined"
          ? fetch(wasmGzUrl).catch(() => null)
          : null;

      const [mod, catalogResp] = await Promise.all([
        import(jsUrl.href),
        fetch(catalogUrl),
      ]);

      if (!catalogResp.ok) {
        throw new Error(`Catalog fetch failed (${catalogResp.status})`);
      }
      if (typeof mod.default !== "function") {
        throw new Error("Invalid hpm_wasm.js module export");
      }

      const [exports, catalogBuf] = await Promise.all([
        instantiateWasmModule(mod, wasmGzPromise, wasmUrl),
        catalogResp.arrayBuffer(),
      ]);

      const catalogBytes = await decompressCatalogBytes(catalogBuf);
      const rawInit =
        typeof mod.init_catalog_bytes === "function"
          ? mod.init_catalog_bytes(catalogBytes)
          : mod.init_catalog(new TextDecoder("utf-8").decode(catalogBytes));
      const parsedInit = JSON.parse(rawInit);

      if (!parsedInit || parsedInit.ok !== true) {
        throw new Error(
          (parsedInit && typeof parsedInit.error === "string" && parsedInit.error) ||
            "WASM catalog initialization failed",
        );
      }

      wasmModule = mod;
      // The wrapper and binary can be cached independently during a deploy.
      queryCached = typeof exports?.query_cached === "function" ? mod.query_cached : null;
      initResult = parsedInit;
      cachedDocVersion = 0;
      cachedFullResponse = null;
      cachedSource = null;
      return parsedInit;
    })().catch((err) => {
      initPromise = null;
      wasmModule = null;
      queryCached = null;
      initResult = null;
      cachedDocVersion = 0;
      cachedFullResponse = null;
      cachedSource = null;
      throw err;
    });
  }
  return await initPromise;
}

function encodeOptionalBindings(bindings) {
  if (!bindings || typeof bindings !== "object") {
    return undefined;
  }
  for (const key in bindings) {
    if (Object.prototype.hasOwnProperty.call(bindings, key)) {
      return JSON.stringify(bindings);
    }
  }
  return undefined;
}

function handleCursorMessage(payload) {
  const req = payload && typeof payload === "object" ? payload : {};
  const docVersion = typeof req.doc_version === "number" ? req.doc_version >>> 0 : 0;
  const version = typeof req.version === "number" ? req.version >>> 0 : 0;
  const cursorUtf16 = typeof req.cursor_utf16 === "number" ? req.cursor_utf16 : undefined;

  if (typeof wasmModule.active_node_at_cursor === "function" && docVersion !== 0) {
    const rawDelta = wasmModule.active_node_at_cursor(docVersion, version, cursorUtf16);
    const delta = JSON.parse(rawDelta);
    if (delta && delta.unchanged === true && cachedFullResponse && cachedDocVersion === delta.doc_version) {
      cachedFullResponse.version = delta.version;
      cachedFullResponse.active_node_id = delta.active_node_id;
    }
    return delta;
  }

  return {
    unchanged: false,
    version,
    doc_version: 0,
    active_node_id: null,
  };
}

function handleAnalyzeMessage(payload) {
  const req = payload && typeof payload === "object" ? payload : {};
  const hasExplicitClientVersion = typeof req.client_doc_version === "number";

  if (typeof wasmModule.analyze_incremental === "function") {
    const source = typeof req.source === "string" ? req.source : "";
    const cursorUtf16 = typeof req.cursor_utf16 === "number" ? req.cursor_utf16 : undefined;
    const version = typeof req.version === "number" ? req.version >>> 0 : 0;
    const path = typeof req.path === "string" ? req.path : undefined;
    const bindingsJson = encodeOptionalBindings(req.input_bindings);
    const clientVersion = hasExplicitClientVersion
      ? req.client_doc_version >>> 0
      : cachedDocVersion;

    const raw = wasmModule.analyze_incremental(
      source,
      cursorUtf16,
      clientVersion,
      version,
      path,
      bindingsJson,
    );
    const parsed = JSON.parse(raw);

    if (parsed && parsed.unchanged === true) {
      if (cachedFullResponse && cachedDocVersion === parsed.doc_version) {
        cachedFullResponse.version = parsed.version;
        cachedFullResponse.active_node_id = parsed.active_node_id;
      }
      if (hasExplicitClientVersion && clientVersion === parsed.doc_version) {
        return parsed;
      }
      if (cachedFullResponse && cachedDocVersion === parsed.doc_version) {
        return cachedFullResponse;
      }
      // Cache was missing full body for a legacy caller: fetch full response once.
      const fullRaw = wasmModule.analyze_incremental(
        source,
        cursorUtf16,
        0,
        version,
        path,
        bindingsJson,
      );
      const fullParsed = JSON.parse(fullRaw);
      cachedDocVersion = typeof fullParsed.doc_version === "number" ? fullParsed.doc_version >>> 0 : 0;
      cachedFullResponse = fullParsed;
      return fullParsed;
    }

    cachedDocVersion =
      parsed && typeof parsed.doc_version === "number" ? parsed.doc_version >>> 0 : 0;
    cachedFullResponse = parsed;
    return parsed;
  }

  // Graceful fallback for older WASM binaries exporting only `analyze(req_json)`.
  const legacyPayload = {
    version: req.version ?? 0,
    path: req.path,
    source: req.source ?? "",
    cursor_utf16: req.cursor_utf16,
    input_bindings: req.input_bindings,
  };
  const rawRes = wasmModule.analyze(JSON.stringify(legacyPayload));
  const data = JSON.parse(rawRes);
  cachedDocVersion = 0;
  cachedFullResponse = data;
  return data;
}

self.onmessage = async (event) => {
  const msg = event && event.data ? event.data : {};
  const id = typeof msg.id === "number" ? msg.id : 0;
  const type = typeof msg.type === "string" ? msg.type : "";

  try {
    const initialized = await ensureInitialized();
    if (type === "init") {
      self.postMessage({ id, ok: true, data: initialized });
      return;
    }

    if (type === "cursor") {
      const data = handleCursorMessage(msg.payload);
      self.postMessage({ id, ok: true, data });
      return;
    }

    if (type === "analyze") {
      // Never pair a new source with an old version if analysis or JSON decoding throws.
      cachedSource = null;
      const data = handleAnalyzeMessage(msg.payload);
      const source = msg.payload?.source;
      // TextEncoder replaces lone surrogates during analysis. The JSON API rejects them.
      if (
        typeof queryCached === "function" &&
        cachedDocVersion !== 0 &&
        data?.doc_version === cachedDocVersion &&
        typeof source === "string" &&
        source.length <= MAX_SOURCE_CODE_UNITS &&
        source.isWellFormed?.()
      ) {
        cachedSource = source;
      }
      self.postMessage({ id, ok: true, data });
      return;
    }

    if (type !== "complete" && type !== "hover" && type !== "definition") {
      self.postMessage({ id, ok: false, error: `Unknown worker message type: ${type}` });
      return;
    }

    const fn = wasmModule && wasmModule[type];
    if (typeof fn !== "function") {
      self.postMessage({ id, ok: false, error: `WASM export missing: ${type}` });
      return;
    }

    // Only accelerate the two-field Score request. Preserve JSON validation for other shapes.
    const req = msg.payload ?? {};
    const cursor = req.cursor_utf16;
    const matches =
      cachedSource !== null &&
      req.source === cachedSource &&
      Number.isInteger(cursor) &&
      cursor >= 0 &&
      cursor <= 0xffffffff &&
      Object.keys(req).length === 2;
    const cached = matches ? queryCached(type, cachedDocVersion, cursor) : undefined;
    const rawRes = cached ?? fn(JSON.stringify(req));
    const data = JSON.parse(rawRes);
    self.postMessage({ id, ok: true, data });
  } catch (err) {
    const error = err instanceof Error ? err.message : String(err);
    self.postMessage({ id, ok: false, error });
  }
};
