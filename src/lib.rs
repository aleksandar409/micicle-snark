mod cache;
mod conversions;
mod file_wrapper;
mod icicle_helper;
mod proof_helper;
mod zkey;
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
pub use witness_calc::{calc_witness, calc_witness_from_files, WitnessResult, calc_witness_with_cached_data};
use file_wrapper::FileWrapper;
use icicle_bn254::curve::{CurveCfg, G2CurveCfg, ScalarField};
use icicle_core::curve::{Affine, Projective};
use proof_helper::{groth16_prove_helper, groth16_verify_helper, groth16_prove_helper_from_data, Proof};
use std::time::Instant;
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
    }
    let device = icicle_runtime::Device::new(device_type, 0 /* =device_id*/);
    icicle_runtime::set_device(&device).unwrap();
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
    let start = Instant::now();
    // Backend already loaded by caller - no need to load again

    let cache_key = format!("{}_{}", zkey, device);

    if !cache_manager.contains(&cache_key) {
        let computed_cache = cache_manager.compute(zkey)?;
        cache_manager.insert_cache(&cache_key, computed_cache);
    }

    let cache = cache_manager.get_cache(&cache_key);

    let (proof_result, public_inputs) = groth16_prove_helper_from_data(
        witness_data,
        cache,
    )?;

    let proof_str = serde_json::to_string(&proof_result)?;
    let public_str = serde_json::to_string(&public_inputs)?;

    std::fs::write(proof, proof_str)?;
    std::fs::write(public, public_str)?;

    println!("Proof generation completed in {:?}", start.elapsed());
    Ok(())
}

/// Unified function: Calculate witness and prove in one step with centralized caching
pub fn groth16_prove_from_circuit(
    circuit_file: &str,
    inputs_file: &str,
    zkey: &str,
    proof: &str,
    public: &str,
    device: &str,
    cache_manager: &mut CacheManager,
) -> Result<(), Box<dyn std::error::Error>> {
    let start = Instant::now();
    println!("Starting unified witness calculation and proof generation...");

    // Step 1: Calculate witness with deserialized graph data caching
    let witness_data = {
        let deserialized_graph_cache_key = format!("deserialized_graph_{}", circuit_file);
        
        // Check if deserialized graph data is already cached
        let (signals, input_mapping, graph_data) = if cache_manager.contains_deserialized_graph(&deserialized_graph_cache_key) {
            println!("Using cached deserialized graph data for: {}", circuit_file);
            let cached = cache_manager.get_deserialized_graph_cache(&deserialized_graph_cache_key).unwrap();
            (cached.signals.clone(), cached.input_mapping.clone(), cached.graph_data.clone())
        } else {
            println!("Loading and deserializing graph data for: {}", circuit_file);
            let graph_data = std::fs::read(circuit_file)?;
            let (nodes, signals, input_mapping) = crate::storage::proto_deserializer::deserialize_witnesscalc_graph_from_bytes(&graph_data)?;
            
            // Cache the deserialized data
            let deserialized_cache = crate::cache::DeserializedGraphCache {
                signals: signals.clone(),
                input_mapping: input_mapping.clone(),
                graph_data: graph_data.clone(),
            };
            cache_manager.insert_deserialized_graph_cache(&deserialized_graph_cache_key, deserialized_cache);
            
            (signals, input_mapping, graph_data)
        };

        let inputs_json = std::fs::read_to_string(inputs_file)?;
        println!("Inputs loaded in {:?}", start.elapsed());
        
        let witness_start = std::time::Instant::now();
        let witness_data = calc_witness_with_cached_data(&inputs_json, &signals, &input_mapping, &graph_data)?;
        println!("Witness calculation completed in {:?}! Size: {} bytes", witness_start.elapsed(), witness_data.len());
        
        witness_data
    };

    // Step 2: Prove from witness data (with zkey caching)
    let zkey_cache_key = format!("zkey_{}_{}", zkey, device);

    if !cache_manager.contains(&zkey_cache_key) {
        println!("Computing zkey cache...");
        let computed_cache = cache_manager.compute(zkey)?;
        cache_manager.insert_cache(&zkey_cache_key, computed_cache);
    }

    let cache = cache_manager.get_cache(&zkey_cache_key);

    let (proof_result, public_inputs) = groth16_prove_helper_from_data(
        &witness_data,
        cache,
    )?;

    let proof_str = serde_json::to_string(&proof_result)?;
    let public_str = serde_json::to_string(&public_inputs)?;

    std::fs::write(proof, proof_str)?;
    std::fs::write(public, public_str)?;

    println!("Unified proof generation completed in {:?}", start.elapsed());
    Ok(())
}
