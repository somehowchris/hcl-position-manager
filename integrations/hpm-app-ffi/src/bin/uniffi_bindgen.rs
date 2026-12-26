//! Bundled `uniffi-bindgen` CLI wrapper so Swift & Kotlin bindings can be generated
//! directly via `cargo run --bin uniffi-bindgen -- ...` with zero external install.

fn main() {
    uniffi::uniffi_bindgen_main();
}
