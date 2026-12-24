fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto");
    tonic_prost_build::configure()
        .build_client(true)
        .compile_protos(
            &[
                "proto/handler.proto",
                "proto/stats.proto",
                "proto/router.proto",
            ],
            &["proto"],
        )?;
    Ok(())
}
