// Witness calculation module for icicle-snark
// Copied and adapted from circom-witnesscalc

use std::collections::HashMap;
use std::fs;
use std::sync::{OnceLock, Mutex};
use anyhow::anyhow;
use wtns_file::FieldElement;

// Import the copied modules
use crate::graph::{evaluate, Nodes, NodesStorage, VecNodes};
use crate::field::{Field, FieldOperations, FieldOps, U254};
use crate::storage::proto_deserializer::deserialize_witnesscalc_graph_from_bytes;

pub type InputSignalsInfo = HashMap<String, (usize, usize)>;

// Global cache for witness calculation data
struct WitnessCache {
    nodes: Nodes<U254, VecNodes>,
    signals: Vec<usize>,
    input_mapping: InputSignalsInfo,
    graph_data: Vec<u8>,
}

static GLOBAL_WITNESS_CACHE: OnceLock<Mutex<Option<WitnessCache>>> = OnceLock::new();

/// Witness calculation result
#[derive(Debug, Clone)]
pub struct WitnessResult {
    pub witness_data: Vec<u8>,
    pub public_signals: Vec<String>,
    pub n_witness: usize,
}

/// Main witness calculation function (copied from circom-witnesscalc)
/// This is the exact same function as circom-witnesscalc/src/lib.rs:155
pub fn calc_witness(
    inputs: &str,
    graph_data: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let total_start = std::time::Instant::now();

    // let start = std::time::Instant::now();
    // let inputs = deserialize_inputs(inputs.as_bytes())?;
    // println!("Inputs loaded in {:?}", start.elapsed());

    // Check if we have cached data for this graph
    let start = std::time::Instant::now();
    if let Some(cache) = GLOBAL_WITNESS_CACHE.get() {
        if let Ok(cached) = cache.lock() {
            if let Some(ref cached_data) = *cached {
                if cached_data.graph_data == graph_data {
                    // println!("🚀 Using cached witness data - skipping all deserialization!");
                    // Return cached data directly - no function calls, no cloning!
                    return Ok(calc_witness_from_cached_data(&cached_data.nodes, &cached_data.signals, &cached_data.input_mapping, inputs)?);
                }
            }
        }
    }
    println!("    Graph loaded in {:?}", start.elapsed());
    let start = std::time::Instant::now();
    // First time or different graph - deserialize and cache
    let (nodes, signals, input_mapping) = deserialize_witnesscalc_graph_from_bytes(graph_data).unwrap();
    println!("    Graph deserialized in {:?}", start.elapsed());
    let start = std::time::Instant::now();
    // Cache the results
    let cache = GLOBAL_WITNESS_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(mut cached) = cache.lock() {
        *cached = Some(WitnessCache {
            nodes: nodes.clone(),
            signals: signals.clone(),
            input_mapping: input_mapping.clone(),
            graph_data: graph_data.to_vec(),
        });
        // println!("💾 Cached witness data for future calls");
    }
    println!("    Graph cached in {:?}", start.elapsed());
    let start = std::time::Instant::now();
    // println!("Graph loaded in {:?}", start.elapsed());

    // let start = std::time::Instant::now();
    // let mut inputs_buffer = get_inputs_buffer(nodes.get_inputs_size());
    // populate_inputs(&inputs, &input_mapping, &mut inputs_buffer);
    // println!("Inputs populated in {:?}", start.elapsed());

    // let start = std::time::Instant::now();
    // Since we only support U254 case, we can directly use the nodes
    let result = calc_witness_typed(&nodes, inputs, &input_mapping, &signals)?;
    let vec_witness: Vec<FieldElement<32>> = result
        .iter()
        .map(|a| TryInto::<[u8; 32]>::try_into(a.as_le_slice()).unwrap().into())
        .collect();
    println!("    Witness calculated in {:?}", start.elapsed());
    println!("    Total time: {:?}", total_start.elapsed());
    Ok(wtns_from_witness2(vec_witness, nodes.prime()))
}

/// Calculate raw witness data (returns FieldElement<32> directly, no file format)
pub fn calc_witness_raw(
    inputs: &str,
    graph_data: &[u8]) -> Result<Vec<FieldElement<32>>, Box<dyn std::error::Error>> {
    let total_start = std::time::Instant::now();

    let start = std::time::Instant::now();
    let (nodes, signals, input_mapping) = deserialize_witnesscalc_graph_from_bytes(graph_data).unwrap();
    println!("    Graph deserialized in {:?}", start.elapsed());
    let start = std::time::Instant::now();
    // Cache the results
    let cache = GLOBAL_WITNESS_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(mut cached) = cache.lock() {
        *cached = Some(WitnessCache {
            nodes: nodes.clone(),
            signals: signals.clone(),
            input_mapping: input_mapping.clone(),
            graph_data: graph_data.to_vec(),
        });
        // println!("💾 Cached witness data for future calls");
    }
    println!("    Graph cached in {:?}", start.elapsed());
    let start = std::time::Instant::now();
    // println!("Graph loaded in {:?}", start.elapsed());

    // let start = std::time::Instant::now();
    // let mut inputs_buffer = get_inputs_buffer(nodes.get_inputs_size());
    // populate_inputs(&inputs, &input_mapping, &mut inputs_buffer);
    // println!("Inputs populated in {:?}", start.elapsed());

    // let start = std::time::Instant::now();
    // Since we only support U254 case, we can directly use the nodes
    let result = calc_witness_typed(&nodes, inputs, &input_mapping, &signals)?;
    let vec_witness: Vec<FieldElement<32>> = result
        .iter()
        .map(|a| TryInto::<[u8; 32]>::try_into(a.as_le_slice()).unwrap().into())
        .collect();
    println!("    Witness calculated in {:?}", start.elapsed());
    println!("    Total time: {:?}", total_start.elapsed());
    Ok(vec_witness)
}

/// Helper function to calculate witness from cached data (no deserialization needed)
fn calc_witness_from_cached_data(
    nodes: &Nodes<U254, VecNodes>,
    signals: &[usize],
    input_mapping: &InputSignalsInfo,
    inputs: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    // let start = std::time::Instant::now();
    
    // Since we only support U254 case, we can directly use the nodes
    let result = calc_witness_typed(nodes, inputs, input_mapping, signals)?;

    let start = std::time::Instant::now();
    let vec_witness: Vec<FieldElement<32>> = result
        .iter()
        .map(|a| TryInto::<[u8; 32]>::try_into(a.as_le_slice()).unwrap().into())
        .collect();
    println!("      Cached witness calculated mapping in {:?}", start.elapsed());
    // println!("⚡ Cached witness calculation completed in {:?}", start.elapsed());
    Ok(wtns_from_witness2(vec_witness, nodes.prime()))
}

/// Typed witness calculation (copied from circom-witnesscalc)
/// This is the exact same function as circom-witnesscalc/src/lib.rs:192
fn calc_witness_typed<T: FieldOps, NS: NodesStorage>(
    nodes: &Nodes<T, NS>, inputs: &str, input_mapping: &InputSignalsInfo,
    signals: &[usize]) -> Result<Vec<T>, Box<dyn std::error::Error>> {

    let start = std::time::Instant::now();
    let inputs = deserialize_inputs2(
        inputs.as_bytes(), &nodes.ff)?;
    println!("      Inputs deserialized in {:?}", start.elapsed());
    let start = std::time::Instant::now();

    let inputs = create_inputs(&inputs, input_mapping)?;
    println!("      Inputs created in {:?}", start.elapsed());
    let start = std::time::Instant::now();
    let result = evaluate(
        &nodes.ff, &nodes.nodes, &inputs, signals,
        &nodes.constants);
    println!("      Witness evaluated in {:?}", start.elapsed());
    Ok(result)
}

/// Create inputs from input list (copied from circom-witnesscalc)
/// This is the exact same function as circom-witnesscalc/src/lib.rs:205
fn create_inputs<T: FieldOps>(
    input_list: &HashMap<String, Vec<T>>,
    inputs_info: &InputSignalsInfo) -> Result<Vec<T>, Box<dyn std::error::Error>> {

    let mut max_idx: usize = 0;
    for (offset, len) in inputs_info.values() {
        let idx = offset + len;
        if idx > max_idx {
            max_idx = idx;
        }
    }
    let mut inputs = vec![T::zero(); max_idx + 1];
    inputs[0] = T::one();
    for (key, value) in input_list {
        let (offset, len) = inputs_info[key];
        if len != value.len() {
            return Err(anyhow!("Invalid input length for {}", key).into());
        }

        for (i, v) in value.iter().enumerate() {
            inputs[offset + i] = *v;
        }
    };
    Ok(inputs)
}

/// Flatten array helper function (copied from circom-witnesscalc)
fn calc_len(vs: &Vec<serde_json::Value>) -> usize {
    let mut len = vs.len();

    for v in vs {
        if let serde_json::Value::Array(arr) = v {
            len += calc_len(arr)-1;
        }
    }

    len
}

/// Flatten array helper function (copied from circom-witnesscalc)
fn flatten_array2<T: FieldOps>(
    key: &str,
    vs: &Vec<serde_json::Value>,
    ff: &Field<T>) -> Result<Vec<T>, Box<dyn std::error::Error>> {

    let mut vals: Vec<T> = Vec::with_capacity(calc_len(vs));

    for v in vs {
        match v {
            serde_json::Value::String(s) => {
                let i = ff.parse_str(s)?;
                vals.push(i);
            }
            serde_json::Value::Number(n) => {
                if !n.is_u64() {
                    return Err(anyhow!("signal value is not a positive integer").into());
                }
                let n = n.as_u64().unwrap().to_string();
                let i = ff.parse_str(&n)?;
                vals.push(i);
            }
            serde_json::Value::Array(arr) => {
                vals.extend_from_slice(flatten_array2(key, arr, ff)?.as_slice());
            }
            _ => {
                return Err(anyhow!("inputs must be a string: {}", key).into());
            }
        };

    }
    Ok(vals)
}

/// Deserialize inputs from JSON (copied from circom-witnesscalc)
pub fn deserialize_inputs2<T: FieldOps>(
    inputs_data: &[u8],
    ff: &Field<T>) -> Result<HashMap<String, Vec<T>>, Box<dyn std::error::Error>> {

    let v: serde_json::Value = serde_json::from_slice(inputs_data)?;

    let map = if let serde_json::Value::Object(map) = v {
        map
    } else {
        return Err(anyhow!("inputs must be an object").into());
    };

    let mut inputs: HashMap<String, Vec<T>> = HashMap::new();
    for (k, v) in map {
        match v {
            serde_json::Value::String(s) => {
                let i = ff.parse_str(s.as_str())?;
                inputs.insert(k.clone(), vec![i]);
            }
            serde_json::Value::Number(n) => {
                if !n.is_u64() {
                    return Err(anyhow!("signal value is not a positive integer").into());
                }
                let s = format!("{}", n.as_u64().unwrap());
                let i = ff.parse_str(&s)?;
                inputs.insert(k.clone(), vec![i]);
            }
            serde_json::Value::Array(ss) => {
                let vals: Vec<T> = flatten_array2(k.as_str(), &ss, ff)?;
                inputs.insert(k.clone(), vals);
            }
            _ => {
                return Err(anyhow!(
                    "value for key {} must be an a number as a string, as a number of an array of strings of numbers",
                    k.clone()).into());
            }
        }
    }
    Ok(inputs)
}

/// Generate witness file from witness data (copied from circom-witnesscalc)
pub fn wtns_from_witness2<const FS: usize, T: FieldOps>(
    witness: Vec<FieldElement<FS>>, prime: T) -> Vec<u8> {

    let start = std::time::Instant::now();
    let mut buf = Vec::new();
    let m: [u8; FS] = prime.to_le_bytes().as_slice().try_into().unwrap();
    let mut wtns_f = wtns_file::WtnsFile::from_vec(witness, m.into());
    wtns_f.version = 2;
    // We write into the buffer, so we should not have any errors here.
    // Panic in case of out of memory is fine.
    wtns_f.write(&mut buf).unwrap();
    println!("      Wtns file written in {:?}", start.elapsed());
    buf
}

/// Convert witness data directly to scalars (bypasses file format for service optimization)
pub fn witness_to_scalars<const FS: usize>(
    witness: Vec<FieldElement<FS>>) -> Vec<icicle_bn254::curve::ScalarField> {
    use icicle_bn254::curve::ScalarField;
    use icicle_core::traits::FieldImpl;
    use rayon::prelude::*;
    
    let start = std::time::Instant::now();
    let result = witness.par_iter()
        .map(|elem| {
            // Convert FieldElement<FS> to ScalarField directly
            let bytes: [u8; FS] = elem.as_slice().try_into().unwrap();
            ScalarField::from_bytes_le(&bytes)
        })
        .collect();
    println!("      Parallel witness-to-scalar conversion in {:?}", start.elapsed());
    result
}

/// Optimized witness-to-scalar conversion with batch processing
pub fn witness_to_scalars_optimized<const FS: usize>(
    witness: Vec<FieldElement<FS>>) -> Vec<icicle_bn254::curve::ScalarField> {
    use icicle_bn254::curve::ScalarField;
    use icicle_core::traits::FieldImpl;
    use rayon::prelude::*;
    
    let start = std::time::Instant::now();
    
    // Batch size for optimal performance (tune based on your system)
    const BATCH_SIZE: usize = 10000;
    
    let result = witness
        .par_chunks(BATCH_SIZE)
        .flat_map(|chunk| {
            chunk.iter()
                .map(|elem| {
                    // Convert FieldElement<FS> to ScalarField directly
                    let bytes: [u8; FS] = elem.as_slice().try_into().unwrap();
                    ScalarField::from_bytes_le(&bytes)
                })
                .collect::<Vec<_>>()
        })
        .collect();
    
    println!("      Optimized batch witness-to-scalar conversion in {:?}", start.elapsed());
    result
}

/// Memory-efficient streaming witness-to-scalar conversion
pub fn witness_to_scalars_streaming<const FS: usize>(
    witness: Vec<FieldElement<FS>>) -> Vec<icicle_bn254::curve::ScalarField> {
    use icicle_bn254::curve::ScalarField;
    use icicle_core::traits::FieldImpl;
    
    let start = std::time::Instant::now();
    
    // Pre-allocate with known capacity to avoid reallocations
    let mut result = Vec::with_capacity(witness.len());
    
    // Process in chunks to reduce memory pressure
    const CHUNK_SIZE: usize = 10000;
    for chunk in witness.chunks(CHUNK_SIZE) {
        let chunk_scalars: Vec<ScalarField> = chunk.iter()
            .map(|elem| {
                let bytes: [u8; FS] = elem.as_slice().try_into().unwrap();
                ScalarField::from_bytes_le(&bytes)
            })
            .collect();
        result.extend(chunk_scalars);
    }
    
    println!("      Streaming witness-to-scalar conversion in {:?}", start.elapsed());
    result
}

/// Service-optimized witness calculation (returns scalars directly, no file format)
pub fn calc_witness_scalars_from_cached_graph(
    graph_data: &[u8],
    inputs_file: &str,
) -> Result<Vec<icicle_bn254::curve::ScalarField>, Box<dyn std::error::Error>> {
    let start = std::time::Instant::now();
    let inputs_json = fs::read_to_string(inputs_file)?;
    println!("  Inputs json read in {:?}", start.elapsed());
    let start = std::time::Instant::now();
    
    // Get raw witness data directly (bypass file format)
    let witness_data = calc_witness_raw(&inputs_json, graph_data)?;
    println!("  Witness data calculated in {:?}", start.elapsed());
    
    // Convert to scalars directly (bypass file format)
    let start = std::time::Instant::now();
    let witness_scalars = witness_to_scalars_optimized(witness_data);
    println!("  Witness converted to scalars in {:?}", start.elapsed());
    
    Ok(witness_scalars)
}

/// Calculate witness scalars from cached deserialized data (no deserialization needed)
pub fn calc_witness_scalars_from_cached_data(
    nodes: &Nodes<U254, VecNodes>,
    signals: &[usize],
    input_mapping: &InputSignalsInfo,
    inputs: &str,
) -> Result<Vec<icicle_bn254::curve::ScalarField>, Box<dyn std::error::Error>> {
    // Since we only support U254 case, we can directly use the nodes
    let result = calc_witness_typed(nodes, inputs, input_mapping, signals)?;

    let start = std::time::Instant::now();
    let vec_witness: Vec<FieldElement<32>> = result
        .iter()
        .map(|a| TryInto::<[u8; 32]>::try_into(a.as_le_slice()).unwrap().into())
        .collect();
    println!("      Cached witness calculated mapping in {:?}", start.elapsed());
    
    // Convert to scalars directly (bypass file format) - using optimized version
    let witness_scalars = witness_to_scalars_optimized(vec_witness);
    Ok(witness_scalars)
}

/// Calculate witness from circuit file and inputs (convenience function)
pub fn calc_witness_from_files(
    circuit_file: &str,
    inputs_file: &str,
) -> Result<WitnessResult, Box<dyn std::error::Error>> {
    let start = std::time::Instant::now();
    let graph_data = fs::read(circuit_file)?;
    println!("  Graph data read in {:?}", start.elapsed());
    let start = std::time::Instant::now();
    let inputs_json = fs::read_to_string(inputs_file)?;
    println!("  Inputs json read in {:?}", start.elapsed());
    let start = std::time::Instant::now();
    let witness_data = calc_witness(&inputs_json, &graph_data)?;
    println!("  Witness data calculated in {:?}", start.elapsed());

    // TODO: Extract public signals from witness data
    let start = std::time::Instant::now();
    let public_signals = vec!["placeholder".to_string()];
    println!("  Public signals calculated in {:?}", start.elapsed());


    Ok(WitnessResult {
        witness_data,
        public_signals,
        n_witness: 0, // TODO: Calculate actual witness count
    })
}

/// Calculate witness from cached graph_data and input file
/// This function uses preloaded graph_data to avoid disk I/O
pub fn calc_witness_from_cached_graph(
    graph_data: &[u8],
    inputs_file: &str,
) -> Result<WitnessResult, Box<dyn std::error::Error>> {
    let start = std::time::Instant::now();
    let inputs_json = fs::read_to_string(inputs_file)?;
    println!("  Inputs json read in {:?}", start.elapsed());
    let start = std::time::Instant::now();
    let witness_data = calc_witness(&inputs_json, graph_data)?;
    println!("  Witness data calculated in {:?}", start.elapsed());

    let public_signals = vec!["placeholder".to_string()];

    Ok(WitnessResult {
        witness_data,
        public_signals,
        n_witness: 0,
    })
}

/// Save witness result to file
// pub fn save_witness_to_file(
//     witness_result: &WitnessResult,
//     output_file: &str,
// ) -> Result<(), Box<dyn std::error::Error>> {
//     fs::write(output_file, &witness_result.witness_data)?;
//     Ok(())
// }

/// Save public signals to JSON file
// pub fn save_public_signals_to_file(
//     witness_result: &WitnessResult,
//     output_file: &str,
// ) -> Result<(), Box<dyn std::error::Error>> {
//     let json_data = serde_json::to_string_pretty(&witness_result.public_signals)?;
//     fs::write(output_file, json_data)?;
//     Ok(())
// }

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_calc_witness_placeholder() {
        // This test will fail until we copy the full implementation
        let graph_data = b"test_graph_data";
        let inputs_json = r#"{"a": "123"}"#;
        
        let result = calc_witness(inputs_json, graph_data);
        assert!(result.is_err()); // Expected to fail until implementation is complete
    }
}
