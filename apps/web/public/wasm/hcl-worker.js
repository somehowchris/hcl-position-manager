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

// Deterministically stamped by `scripts/build-wasm.sh` from SHA-256 of the emitted assets so
// `Cache-Control: immutable` on `/wasm/*` remains 100% safe across rebuilds.
const WASM_ASSET_VERSION = "32e2d4dbd311";

let initPromise = null;
let wasmModule = null;
let initResult = null;

const MAX_CATALOG_BYTES = 16 * 1024 * 1024;

function versionedAssetUrl(relativePath) {
  const workerParams = new URL(import.meta.url).searchParams;
  const version = workerParams.get("v") || WASM_ASSET_VERSION;
  const url = new URL(relativePath, import.meta.url);
  if (version) {
    url.searchParams.set("v", version);
  }
  return url;
}

function decodeChunksUtf8(chunks, total) {
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder("utf-8").decode(merged);
}

async function readUtf8StreamWithLimit(reader, limitBytes, limitErrMsg) {
  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) {
      break;
    }
    total += value.byteLength;
    if (total > limitBytes) {
      await reader.cancel();
      throw new Error(limitErrMsg);
    }
    chunks.push(value);
  }
  return decodeChunksUtf8(chunks, total);
}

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
  return readUtf8StreamWithLimit(
    stream.getReader(),
    MAX_CATALOG_BYTES,
    "Decompressed catalog exceeds 16 MiB safety limit",
  );
}

async function decompressCatalogResponse(resp) {
  if (resp.body && typeof DecompressionStream !== "undefined") {
    const reader = resp.body.getReader();
    const bufferedChunks = [];
    let bufferedBytes = 0;
    let sig0 = -1;
    let sig1 = -1;
    let reachedEof = false;

    // Accumulate at least 2 bytes (or until EOF) before inspecting the gzip magic header
    // (`0x1f 0x8b`) so a chunk boundary after byte 0 never misclassifies gzipped input as UTF-8.
    while (bufferedBytes < 2) {
      const { done, value } = await reader.read();
      if (done) {
        reachedEof = true;
        break;
      }
      if (!value || value.byteLength === 0) {
        continue;
      }
      const chunk =
        value instanceof Uint8Array
          ? value
          : new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
      bufferedBytes += chunk.byteLength;
      if (bufferedBytes > MAX_CATALOG_BYTES) {
        await reader.cancel();
        throw new Error("Catalog payload exceeds 16 MiB safety limit");
      }
      for (let i = 0; i < chunk.byteLength && sig1 === -1; i += 1) {
        if (sig0 === -1) {
          sig0 = chunk[i];
        } else {
          sig1 = chunk[i];
        }
      }
      bufferedChunks.push(chunk);
    }

    if (bufferedBytes === 0) {
      return "";
    }

    const isGzip = bufferedBytes >= 2 && sig0 === 0x1f && sig1 === 0x8b;
    if (!isGzip) {
      if (!reachedEof) {
        while (true) {
          const { done, value } = await reader.read();
          if (done) {
            break;
          }
          if (!value || value.byteLength === 0) {
            continue;
          }
          const chunk =
            value instanceof Uint8Array
              ? value
              : new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
          bufferedBytes += chunk.byteLength;
          if (bufferedBytes > MAX_CATALOG_BYTES) {
            await reader.cancel();
            throw new Error("Catalog payload exceeds 16 MiB safety limit");
          }
          bufferedChunks.push(chunk);
        }
      }
      return decodeChunksUtf8(bufferedChunks, bufferedBytes);
    }

    let replayIdx = 0;
    const replayStream = new ReadableStream({
      async pull(controller) {
        if (replayIdx < bufferedChunks.length) {
          controller.enqueue(bufferedChunks[replayIdx]);
          replayIdx += 1;
          return;
        }
        if (reachedEof) {
          controller.close();
          return;
        }
        while (true) {
          const { done, value } = await reader.read();
          if (done) {
            reachedEof = true;
            controller.close();
            return;
          }
          if (value && value.byteLength > 0) {
            controller.enqueue(value);
            return;
          }
        }
      },
      cancel(reason) {
        return reader.cancel(reason);
      },
    });
    const inflated = replayStream.pipeThrough(new DecompressionStream("gzip"));
    return readUtf8StreamWithLimit(
      inflated.getReader(),
      MAX_CATALOG_BYTES,
      "Decompressed catalog exceeds 16 MiB safety limit",
    );
  }
  const catalogBuf = await resp.arrayBuffer();
  return decompressCatalogBytes(catalogBuf);
}

async function ensureInitialized() {
  if (wasmModule && initResult) {
    return initResult;
  }
  if (!initPromise) {
    initPromise = (async () => {
      const jsUrl = versionedAssetUrl("./hpm_wasm.js");
      const wasmUrl = versionedAssetUrl("./hpm_wasm_bg.wasm");
      const catalogUrl = versionedAssetUrl("./hpm-catalog.gz.bin");

      // Launch network fetches immediately on tick 0 so download overlaps with JS import.
      const wasmFetch = fetch(wasmUrl);
      const catalogFetch = fetch(catalogUrl);
      const mod = await import(jsUrl.href);

      if (typeof mod.default !== "function") {
        throw new Error("Invalid hpm_wasm.js module export");
      }

      // Stream-compile WASM directly from the live `Response` via `WebAssembly.instantiateStreaming`
      // while downloading, in parallel with streaming gzip decompression of the catalog bundle.
      const instantiateWasm = (async () => {
        const wasmResp = await wasmFetch;
        if (!wasmResp.ok) {
          throw new Error(`WASM fetch failed (${wasmResp.status})`);
        }
        const contentType = wasmResp.headers ? wasmResp.headers.get("content-type") || "" : "";
        const canStream =
          typeof WebAssembly.instantiateStreaming === "function" &&
          contentType.toLowerCase().includes("application/wasm");
        if (canStream) {
          await mod.default({ module_or_path: wasmResp });
        } else {
          const wasmBytes = await wasmResp.arrayBuffer();
          await mod.default({ module_or_path: wasmBytes });
        }
      })();

      const loadCatalog = (async () => {
        const catalogResp = await catalogFetch;
        if (!catalogResp.ok) {
          throw new Error(`Catalog fetch failed (${catalogResp.status})`);
        }
        return decompressCatalogResponse(catalogResp);
      })();

      const [, catalogJson] = await Promise.all([instantiateWasm, loadCatalog]);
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
