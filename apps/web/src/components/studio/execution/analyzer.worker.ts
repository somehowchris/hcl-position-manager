// The studio forbids fetch/XHR, even to its own static catalog. Bundle the
// production WASM bytes and pinned catalog in this worker at build time.
import init, * as wasm from "../../../../public/wasm/hpm_wasm.js";
import binary from "../../../../public/wasm/hpm_wasm_bg.wasm?url&inline";
import catalog from "../../../../public/wasm/hpm-catalog.gz.bin?url&inline";
import type { LspWorkerRequest } from "@/features/score/lsp/types";
import { decodeBase64DataUrl } from "./base64DataUrl";

async function setup() {
  const wasmBytes = decodeBase64DataUrl(binary);
  const catalogBytes = decodeBase64DataUrl(catalog);
  const [, catalogJson] = await Promise.all([
    init({ module_or_path: wasmBytes }),
    new Response(
      new Blob([catalogBytes]).stream().pipeThrough(new DecompressionStream("gzip")),
    ).text(),
  ]);
  return JSON.parse(wasm.init_catalog(catalogJson)).ok;
}

if (typeof self !== "undefined" && typeof self.postMessage === "function") {
  const ready = setup().catch(() => false);
  self.onmessage = async ({ data, ports }: MessageEvent<LspWorkerRequest>) => {
    const reply = ports[0]!;
    try {
      if (!(await ready) || data.type === "init" || data.type === "cursor") {
        return reply.postMessage(null);
      }
      reply.postMessage(JSON.parse(wasm[data.type](JSON.stringify(data.payload))));
    } catch {
      reply.postMessage(null);
    } finally {
      reply.close();
    }
  };
}
