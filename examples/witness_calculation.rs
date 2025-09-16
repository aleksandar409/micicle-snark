use icicle_snark::{calculate_witness, wtns_calculate};
use serde_json::json;
use std::collections::HashMap;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Example input for a simple circuit
    let input = json!({
        "a": 5,
        "b": 10,
        "c": [1, 2, 3]
    });

    // Convert to HashMap for the witness calculator
    let input_map: HashMap<String, serde_json::Value> = input.as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    // Calculate witness using the high-level API
    let input_str = serde_json::to_string(&input)?;
    calculate_witness(&input_str, "circuit.wasm", "witness.wtns")?;

    println!("Witness calculated successfully!");
    println!("Input: {}", input_str);
    println!("Witness saved to: witness.wtns");

    // Alternative: use the low-level API
    wtns_calculate(&input_map, "circuit.wasm", "witness_alt.wtns", None)?;
    println!("Alternative witness calculation completed!");

    Ok(())
}
