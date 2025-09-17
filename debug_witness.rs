use std::collections::HashMap;
use serde_json::Value;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("Starting witness calculation debug...");
    
    // Test 1: Check if we can read the input file
    println!("Reading input file...");
    let input_content = std::fs::read_to_string("input_1550.json")?;
    println!("Input file size: {} bytes", input_content.len());
    
    // Test 2: Parse JSON
    println!("Parsing JSON...");
    let input: HashMap<String, Value> = serde_json::from_str(&input_content)?;
    println!("Parsed {} input fields", input.len());
    
    // Test 3: Check if WASM file exists and get its size
    println!("Checking WASM file...");
    let wasm_metadata = std::fs::metadata("circuit1550.wasm")?;
    println!("WASM file size: {} bytes", wasm_metadata.len());
    
    // Test 4: Try to load WASM bytes
    println!("Loading WASM bytes...");
    let wasm_bytes = std::fs::read("circuit1550.wasm")?;
    println!("Loaded {} WASM bytes", wasm_bytes.len());
    
    // Test 5: Try to create WASM engine
    println!("Creating WASM engine...");
    let engine = wasmtime::Engine::default();
    println!("WASM engine created successfully");
    
    // Test 6: Try to compile WASM module
    println!("Compiling WASM module...");
    let module = wasmtime::Module::new(&engine, wasm_bytes)?;
    println!("WASM module compiled successfully");
    
    // Test 7: Try to create instance (this might fail)
    println!("Creating WASM instance...");
    let mut store = wasmtime::Store::new(&engine, ());
    
    // Try to create instance with empty imports first
    match wasmtime::Instance::new(&mut store, &module, &[]) {
        Ok(instance) => {
            println!("WASM instance created successfully");
            
            // Test 8: Try to get exports
            println!("Checking WASM exports...");
            let exports: Vec<_> = instance.exports(&mut store).map(|(name, _)| name).collect();
            println!("Found {} exports: {:?}", exports.len(), exports);
        }
        Err(e) => {
            println!("Failed to create WASM instance: {}", e);
            println!("This is likely because circom WASM files require specific runtime imports");
            return Ok(());
        }
    }
    
    println!("Debug completed successfully!");
    Ok(())
}
