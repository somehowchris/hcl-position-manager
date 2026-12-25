declare module "*?url&inline" {
  const url: string;
  export default url;
}
declare module "*/wasm/hpm_wasm.js" {
  export default function init(options: { module_or_path: Uint8Array | Response }): Promise<unknown>;
  export function init_catalog(catalog: string): string;
  export function init_catalog_bytes(catalog: Uint8Array): string;
  export function analyze(source: string): string;
  export function analyze_incremental(
    source: string,
    cursor_utf16: number | undefined,
    client_doc_version: number,
    version?: number,
    path?: string,
    input_bindings_json?: string,
  ): string;
  export function active_node_at_cursor(
    client_doc_version: number,
    version: number,
    cursor_utf16?: number,
  ): string;
  export function complete(source: string): string;
  export function definition(source: string): string;
  export function hover(source: string): string;
}
