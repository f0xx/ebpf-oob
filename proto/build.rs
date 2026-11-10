fn main() {
    prost_build::Config::new()
        .compile_protos(
            &["../core/api/proto/oob/v1/control.proto"],
            &["../core/api/proto"],
        )
        .expect("protoc compiles the control plane");
    println!("cargo:rerun-if-changed=../core/api/proto/oob/v1/control.proto");
}
