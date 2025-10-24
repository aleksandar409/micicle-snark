mod cache;
mod conversions;
mod file_wrapper;
mod icicle_helper;
mod proof_helper;
mod zkey;
pub mod service;
pub mod config;
// Witness calculation modules (copied from circom-witnesscalc)
mod field;
mod graph;
mod storage;
mod ast;
mod vm;
mod vm2;
mod parser;
mod witness_calc;

// Protocol buffer generated code
pub mod proto {
    include!(concat!(env!("OUT_DIR"), "/circom_witnesscalc.proto.rs"));
    
    pub mod vm {
        include!(concat!(env!("OUT_DIR"), "/circom_witnesscalc.proto.vm.rs"));
    }
}

use cache::VerificationKey;
pub use cache::{CacheManager, ZKeyCache};
pub use witness_calc::{calc_witness, calc_witness_from_files, calc_witness_from_cached_graph, calc_witness_scalars_from_cached_graph, WitnessResult};
use file_wrapper::FileWrapper;
use icicle_bn254::curve::{CurveCfg, G2CurveCfg, ScalarField};
use icicle_core::curve::{Affine, Projective};
use proof_helper::{groth16_prove_helper, groth16_verify_helper, groth16_prove_helper_from_data, Proof};
use std::time::Instant;
use std::fs;
use serde_json;
use indicatif::{ProgressBar, ProgressStyle};

pub fn progress_bar(n: usize) -> ProgressBar {
    let n: u64 = n.try_into().unwrap();
    let pb = ProgressBar::new(n);
    pb.set_style(
        ProgressStyle::default_bar()
            .template("{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {pos}/{len} ({eta})\n{msg}")
            .unwrap()
            .progress_chars("#>-")
    );
    pb
}

pub type F = ScalarField;
pub type C1 = CurveCfg;
pub type C2 = G2CurveCfg;
pub type G1 = Affine<C1>;
pub type G2 = Affine<C2>;
pub type ProjectiveG1 = Projective<C1>;
pub type ProjectiveG2 = Projective<C2>;

pub fn try_load_and_set_backend_device(device_type: &str) {
    if device_type != "CPU" {
        icicle_runtime::runtime::load_backend_from_env_or_default().unwrap();

        // CUDA memory optimization: Set heap size to avoid fragmentation
        // This helps with large circuits that allocate/deallocate memory frequently
        if device_type == "CUDA" {
            std::env::set_var("CUDA_MALLOC_HEAP_SIZE", "2147483648"); // 2GB
        }
    }
    let device = icicle_runtime::Device::new(device_type, 0 /* =device_id*/);
    icicle_runtime::set_device(&device).unwrap();

    // Ensure device is ready and synchronized
    if device_type == "CUDA" {
        let _ = icicle_runtime::runtime::device_synchronize();
    }
}

pub fn groth16_prove(
    witness: &str,
    zkey: &str,
    proof: &str,
    public: &str,
    device: &str,
    cache_manager: &mut CacheManager,
) -> Result<(), Box<dyn std::error::Error>> {
    let start = Instant::now();
    try_load_and_set_backend_device(device);

    let cache_key = format!("{}_{}", zkey, device);

    if !cache_manager.contains(&cache_key) {
        let computed_cache = cache_manager.compute(zkey)?;
        cache_manager.insert_cache(&cache_key, computed_cache);
    }

    let zkey_cache = cache_manager.get_cache(&cache_key);

    let (proof_data, public_signals) = groth16_prove_helper(witness, zkey_cache)?;

    FileWrapper::save_json_file(proof, &proof_data)?;
    FileWrapper::save_json_file(public, &public_signals)?;

    println!("proof took: {:?}", start.elapsed());

    Ok(())
}

pub fn groth16_verify(
    proof: &str,
    public: &str,
    vk: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let proof_str = std::fs::read_to_string(proof)?;
    let proof: Proof = serde_json::from_str(&proof_str)?;

    let public_str = std::fs::read_to_string(public)?;
    let public: Vec<String> = serde_json::from_str(&public_str)?;

    let vk_str = std::fs::read_to_string(vk)?;
    let vk: VerificationKey = serde_json::from_str(&vk_str)?;

    let pairing_result = groth16_verify_helper(&proof, &public, &vk)?;

    assert!(pairing_result, "Verification failed");

    Ok(())
}

/// Prove directly from witness data in memory (no file I/O)
pub fn groth16_prove_from_witness_data(
    witness_data: &[u8],
    zkey: &str,
    proof: &str,
    public: &str,
    device: &str,
    cache_manager: &mut CacheManager,
) -> Result<(), Box<dyn std::error::Error>> {
    // let start = Instant::now();
    // Backend already loaded by caller - no need to load again

    let start = Instant::now();
    let cache_key = format!("{}_{}", zkey, device);

    if !cache_manager.contains(&cache_key) {
        let computed_cache = cache_manager.compute(zkey)?;
        cache_manager.insert_cache(&cache_key, computed_cache);
    }

    let cache = cache_manager.get_cache(&cache_key);
    println!("  Cache loaded in {:?}", start.elapsed());
    let start = Instant::now();

    let (proof_result, public_inputs) = groth16_prove_helper_from_data(
        witness_data,
        cache,
    )?;

    println!("  Proof generated in {:?}", start.elapsed());
    let start = Instant::now();
    let proof_str = serde_json::to_string(&proof_result)?;
    let public_str = serde_json::to_string(&public_inputs)?;

    println!("  Proof serialized in {:?}", start.elapsed());
    let start = Instant::now();
    std::fs::write(proof, proof_str)?;
    std::fs::write(public, public_str)?;
    println!("  Proof saved in {:?}", start.elapsed());

    // println!("Proof generation completed in {:?}", start.elapsed());
    Ok(())
}

/// Service-optimized proof generation (bypasses file format entirely)
pub fn groth16_prove_from_witness_scalars(
    witness_scalars: Vec<icicle_bn254::curve::ScalarField>,
    zkey: &str,
    proof: &str,
    public: &str,
    device: &str,
    cache_manager: &mut CacheManager,
) -> Result<(), Box<dyn std::error::Error>> {
    let start = Instant::now();
    let cache_key = format!("{}_{}", zkey, device);

    if !cache_manager.contains(&cache_key) {
        let computed_cache = cache_manager.compute(zkey)?;
        cache_manager.insert_cache(&cache_key, computed_cache);
    }

    let cache = cache_manager.get_cache(&cache_key);
    println!("  Cache loaded in {:?}", start.elapsed());
    let start = Instant::now();

    let (proof_result, public_inputs) = proof_helper::groth16_prove_helper_from_scalars(
        witness_scalars,
        cache,
    )?;

    println!("  Proof generated in {:?}", start.elapsed());
    let start = Instant::now();
    let proof_str = serde_json::to_string(&proof_result)?;
    let public_str = serde_json::to_string(&public_inputs)?;

    println!("  Proof serialized in {:?}", start.elapsed());
    let start = Instant::now();
    fs::write(proof, proof_str)?;
    fs::write(public, public_str)?;
    println!("  Files written in {:?}", start.elapsed());

    Ok(())
}