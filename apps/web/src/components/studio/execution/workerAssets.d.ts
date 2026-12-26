declare module "*?url&inline" {
  const url: string;
  export default url;
}
declare module "*/wasm/hpm_wasm.js" {
  export default function init(options: { module_or_path: Uint8Array }): Promise<unknown>;
  export function init_catalog(catalog: string): string;
  export function analyze(source: string): string;
  export function complete(source: string): string;
  export function definition(source: string): string;
  export function hover(source: string): string;
}
