// The studio forbids fetch/XHR, even to its own static catalog. Bundle the
// production WASM bytes and pinned catalog in this worker at build time.
import init, * as wasm from "../../../../public/wasm/hpm_wasm.js";
import binary from "../../../../public/wasm/hpm_wasm_bg.wasm?url&inline";
import catalog from "../../../../public/wasm/hpm-catalog.gz.bin?url&inline";
import type { LspWorkerRequest } from "@/features/score/lsp/types";

function unpack(dataUrl: string) {
  return Uint8Array.from(atob(dataUrl.slice(dataUrl.indexOf(",") + 1)), (c) => c.charCodeAt(0));
}

async function setup() {
  await init({ module_or_path: unpack(binary) });
  const data = new Blob([unpack(catalog)]).stream().pipeThrough(new DecompressionStream("gzip"));
  return JSON.parse(wasm.init_catalog(await new Response(data).text())).ok;
}

const ready = setup().catch(() => false);
self.onmessage = async ({ data, ports }: MessageEvent<LspWorkerRequest>) => {
  const reply = ports[0]!;
  try {
    if (!(await ready) || data.type === "init" || data.type === "cursor") return reply.postMessage(null);
    reply.postMessage(JSON.parse(wasm[data.type](JSON.stringify(data.payload))));
  } catch {
    reply.postMessage(null);
  } finally {
    reply.close();
  }
};
