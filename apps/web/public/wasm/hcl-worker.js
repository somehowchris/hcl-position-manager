/**
 * Plain ES Module Web Worker bridging `/score` CodeMirror 6 LSP requests to the
 * compiled Rust `crates/hpm-wasm` engine (`./hpm_wasm.js`, `./hpm_wasm_bg.wasm`,
 * `./hpm-catalog.gz.bin`).
 *
 * Contract (#779 §3 & #780 §3):
 * - Request:  { id: number, type: "init" | "analyze" | "complete" | "hover" | "definition", payload?: unknown }
 * - Response: { id: number, ok: boolean, data?: unknown, error?: string }
 * - Zero console.*, zero eval, zero new Function.
 */

let initPromise = null;
let wasmModule = null;
let initResult = null;

const MAX_CATALOG_BYTES = 16 * 1024 * 1024;

async function decompressCatalogBytes(buffer) {
  const bytes = new Uint8Array(buffer);
  const isGzip = bytes.length >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b;
  if (!isGzip) {
    if (bytes.byteLength > MAX_CATALOG_BYTES) {
      throw new Error("Catalog payload exceeds 16 MiB safety limit");
    }
    return new TextDecoder("utf-8").decode(bytes);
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
  return new TextDecoder("utf-8").decode(merged);
}

async function ensureInitialized() {
  if (wasmModule && initResult) {
    return initResult;
  }
  if (!initPromise) {
    initPromise = (async () => {
      const wasmUrl = new URL("./hpm_wasm_bg.wasm", import.meta.url);
      const jsUrl = new URL("./hpm_wasm.js", import.meta.url);
      const catalogUrl = new URL("./hpm-catalog.gz.bin", import.meta.url);

      const [mod, wasmResp, catalogResp] = await Promise.all([
        import(jsUrl.href),
        fetch(wasmUrl),
        fetch(catalogUrl),
      ]);

      if (!wasmResp.ok) {
        throw new Error(`WASM fetch failed (${wasmResp.status})`);
      }
      if (!catalogResp.ok) {
        throw new Error(`Catalog fetch failed (${catalogResp.status})`);
      }

      const [wasmBytes, catalogBuf] = await Promise.all([
        wasmResp.arrayBuffer(),
        catalogResp.arrayBuffer(),
      ]);

      if (typeof mod.default !== "function") {
        throw new Error("Invalid hpm_wasm.js module export");
      }

      await mod.default({ module_or_path: wasmBytes });
      const catalogJson = await decompressCatalogBytes(catalogBuf);
      const rawInit = mod.init_catalog(catalogJson);
      const parsedInit = JSON.parse(rawInit);

      if (!parsedInit || parsedInit.ok !== true) {
        throw new Error(
          (parsedInit && typeof parsedInit.error === "string" && parsedInit.error) ||
            "WASM catalog initialization failed",
        );
      }

      wasmModule = mod;
      initResult = parsedInit;
      return parsedInit;
    })().catch((err) => {
      initPromise = null;
      wasmModule = null;
      initResult = null;
      throw err;
    });
  }
  return await initPromise;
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

    if (
      type !== "analyze" &&
      type !== "complete" &&
      type !== "hover" &&
      type !== "definition"
    ) {
      self.postMessage({ id, ok: false, error: `Unknown worker message type: ${type}` });
      return;
    }

    const fn = wasmModule && wasmModule[type];
    if (typeof fn !== "function") {
      self.postMessage({ id, ok: false, error: `WASM export missing: ${type}` });
      return;
    }

    const reqJson = JSON.stringify(msg.payload ?? {});
    const rawRes = fn(reqJson);
    const data = JSON.parse(rawRes);
    self.postMessage({ id, ok: true, data });
  } catch (err) {
    const error = err instanceof Error ? err.message : String(err);
    self.postMessage({ id, ok: false, error });
  }
};
