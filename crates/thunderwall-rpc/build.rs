//! Build script compiling `proto/thunderwall/v1/engine.proto` with `connectrpc-build`.

fn main() {
    connectrpc_build::Config::new()
        .files(&["../../proto/thunderwall/v1/engine.proto"])
        .includes(&["../../proto"])
        .include_file("_connectrpc.rs")
        .compile()
        .expect("failed to compile proto/thunderwall/v1/engine.proto with connectrpc-build");
}
