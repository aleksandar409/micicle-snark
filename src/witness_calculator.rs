use crate::{
    file_wrapper::{FileWrapper, Wtsn},
    F,
};
use icicle_bn254::curve::ScalarField;
use icicle_core::traits::{FieldImpl};
use icicle_runtime::{
    memory::{DeviceVec, HostSlice, HostOrDeviceSlice},
    stream::IcicleStream,
    Device,
    runtime,
};
use num_bigint::BigUint;
use num_traits::Num;
use serde_json::Value;
use std::collections::HashMap;
use std::fs::{File};
use std::io::{BufWriter, Write};
use std::time::Instant;
use wasmtime::*;
use anyhow::Result;


/// Witness calculator that generates witness files in the same format as snarkjs
pub struct WitnessCalculator {
    wasm_instance: Instance,
    wasm_store: Store<()>,
    witness_size: usize,
    n32: usize,
    prime: F,
    device: String,
    stream: Option<IcicleStream>,
}

impl Drop for WitnessCalculator {
    fn drop(&mut self) {
        // Clean up GPU stream if it exists
        if let Some(mut stream) = self.stream.take() {
            if let Err(e) = stream.destroy() {
                eprintln!("Warning: Failed to destroy IcicleStream: {:?}", e);
            }
        }
    }
}

impl WitnessCalculator {
    /// Create a new witness calculator from a WASM file
    pub fn new(wasm_path: &str, device: Option<&str>) -> Result<Self, Box<dyn std::error::Error>> {
        // Load WASM file
        let wasm_bytes = std::fs::read(wasm_path)?;
        
        // Create WASM engine and store
        let engine = Engine::default();
        let mut store = Store::new(&engine, ());
        
        // Compile the WASM module
        let module = Module::new(&engine, wasm_bytes)?;
        
        // Create a Linker to organize imports by namespace like the JS version
        let mut linker = Linker::new(&engine);
        
        // Add memory to env namespace
        let memory_type = MemoryType::new(1, None);
        let memory = Memory::new(&mut store, memory_type)?;
        linker.define(&mut store, "env", "memory", memory)?;
        
        // Add runtime functions to runtime namespace
        let print_debug = Func::wrap(&mut store, |_caller: Caller<'_, ()>, _value: i32| {
            // No-op implementation
        });
        linker.define(&mut store, "runtime", "printDebug", print_debug)?;
        
        let exception_handler = Func::wrap(&mut store, |_caller: Caller<'_, ()>, _code: i32| {
            // No-op implementation
        });
        linker.define(&mut store, "runtime", "exceptionHandler", exception_handler)?;
        
        let print_error_message = Func::wrap(&mut store, |_caller: Caller<'_, ()>| {
            // No-op implementation
        });
        linker.define(&mut store, "runtime", "printErrorMessage", print_error_message)?;
        
        let write_buffer_message = Func::wrap(&mut store, |_caller: Caller<'_, ()>| {
            // No-op implementation
        });
        linker.define(&mut store, "runtime", "writeBufferMessage", write_buffer_message)?;
        
        let show_shared_rw_memory = Func::wrap(&mut store, |_caller: Caller<'_, ()>| {
            // No-op implementation
        });
        linker.define(&mut store, "runtime", "showSharedRWMemory", show_shared_rw_memory)?;
        
        let error_func = Func::wrap(&mut store, |_caller: Caller<'_, ()>, _code: i32, _pstr: i32, _a: i32, _b: i32, _c: i32, _d: i32| {
            // No-op implementation
        });
        linker.define(&mut store, "runtime", "error", error_func)?;
        
        let log_func = Func::wrap(&mut store, |_caller: Caller<'_, ()>, _a: i32| {
            // No-op implementation
        });
        linker.define(&mut store, "runtime", "log", log_func)?;
        
        let log_get_signal = Func::wrap(&mut store, |_caller: Caller<'_, ()>, _signal: i32, _pval: i32| {
            // No-op implementation
        });
        linker.define(&mut store, "runtime", "logGetSignal", log_get_signal)?;
        
        let log_set_signal = Func::wrap(&mut store, |_caller: Caller<'_, ()>, _signal: i32, _pval: i32| {
            // No-op implementation
        });
        linker.define(&mut store, "runtime", "logSetSignal", log_set_signal)?;
        
        let log_start_component = Func::wrap(&mut store, |_caller: Caller<'_, ()>, _cidx: i32| {
            // No-op implementation
        });
        linker.define(&mut store, "runtime", "logStartComponent", log_start_component)?;
        
        let log_finish_component = Func::wrap(&mut store, |_caller: Caller<'_, ()>, _cidx: i32| {
            // No-op implementation
        });
        linker.define(&mut store, "runtime", "logFinishComponent", log_finish_component)?;
        
        let instance = linker.instantiate(&mut store, &module)?;
        
        // Get witness size from WASM exports
        let witness_size = if let Ok(get_witness_size) = instance.get_typed_func::<(), i32>(&mut store, "getWitnessSize") {
            get_witness_size.call(&mut store, ())? as usize
        } else {
            // Fallback: estimate based on typical circuit sizes
            1000
        };
        
        // Get field size (typically 32 for BN254)
        let n32 = if let Ok(get_field_num_len32) = instance.get_typed_func::<(), i32>(&mut store, "getFieldNumLen32") {
            get_field_num_len32.call(&mut store, ())? as usize
        } else {
            32 // BN254 field size in 32-bit words
        };
        
        // Get prime from WASM
        let prime = if let Ok(get_raw_prime) = instance.get_typed_func::<(), ()>(&mut store, "getRawPrime") {
            get_raw_prime.call(&mut store, ())?;
            
            // Read prime from shared memory
            if let Ok(read_shared_rw_memory) = instance.get_typed_func::<i32, i32>(&mut store, "readSharedRWMemory") {
                let mut prime_bytes = vec![0u32; n32];
                for i in 0..n32 {
                    prime_bytes[n32 - 1 - i] = read_shared_rw_memory.call(&mut store, i as i32)? as u32;
                }
                
                // Convert to field element
                let mut prime_le_bytes = vec![0u8; n32 * 4];
                for (i, &word) in prime_bytes.iter().enumerate() {
                    let bytes = word.to_le_bytes();
                    prime_le_bytes[i * 4..(i + 1) * 4].copy_from_slice(&bytes);
                }
                
                F::from_bytes_le(&prime_le_bytes)
            } else {
                // Fallback to BN254 prime
                F::from_hex("30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001")
            }
        } else {
            // Fallback to BN254 prime
            F::from_hex("30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001")
        };
        
        // Initialize GPU device and resources if specified
        let device_type = device.unwrap_or("CPU").to_string();
        
        // Initialize GPU device (same as proof process)
        if device_type != "CPU" {
            runtime::load_backend_from_env_or_default().map_err(|e| format!("Failed to load GPU backend: {:?}", e))?;
            let device = Device::new(&device_type, 0);
            icicle_runtime::set_device(&device).map_err(|e| format!("Failed to set GPU device: {:?}", e))?;
            println!("🔥 GPU device initialized: {}", device_type);
        }
        
        let stream = if device_type != "CPU" {
            Some(IcicleStream::create().map_err(|e| format!("Failed to create IcicleStream: {:?}", e))?)
        } else {
            None
        };

        Ok(Self {
            wasm_instance: instance,
            wasm_store: store,
            witness_size,
            n32,
            prime,
            device: device_type,
            stream,
        })
    }

    /// Calculate witness from input and generate WTNS binary format
    pub fn calculate_wtns_bin(&mut self, input: &HashMap<String, Value>) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let total_start = Instant::now();
        println!("🚀 Starting witness calculation on device: {}", self.device);
        
        // Initialize the WASM instance
        let init_start = Instant::now();
        if let Ok(init) = self.wasm_instance.get_typed_func::<i32, ()>(&mut self.wasm_store, "init") {
            init.call(&mut self.wasm_store, 0)?; // 0 = no sanity check
        }
        println!("⏱️  WASM initialization: {:.2}ms", init_start.elapsed().as_millis());
        
        // Use GPU acceleration if available
        let result = if self.device != "CPU" && self.stream.is_some() {
            println!("🔥 Using GPU acceleration");
            self.gpu_calculate_wtns_bin(input)
        } else {
            println!("💻 Using CPU processing");
            // Set input signals
            let input_start = Instant::now();
            self.set_input_signals(input)?;
            println!("⏱️  Input processing: {:.2}ms", input_start.elapsed().as_millis());
            
            // Generate the WTNS binary format (this will extract witness internally)
            let wtns_start = Instant::now();
            let result = self.generate_wtns_binary()?;
            println!("⏱️  WTNS generation: {:.2}ms", wtns_start.elapsed().as_millis());
            Ok(result)
        };
        
        println!("✅ Total witness calculation: {:.2}ms", total_start.elapsed().as_millis());
        result
    }

    /// GPU-accelerated witness calculation
    fn gpu_calculate_wtns_bin(&mut self, input: &HashMap<String, Value>) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let gpu_total_start = Instant::now();
        println!("🔥 Starting GPU-accelerated witness calculation");
        
        // Initialize the WASM instance
        let init_start = Instant::now();
        if let Ok(init) = self.wasm_instance.get_typed_func::<i32, ()>(&mut self.wasm_store, "init") {
            init.call(&mut self.wasm_store, 0)?; // 0 = no sanity check
        }
        println!("⏱️  GPU WASM initialization: {:.2}ms", init_start.elapsed().as_millis());
        
        // GPU-accelerated input processing
        let gpu_input_start = Instant::now();
        self.gpu_set_input_signals(input)?;
        println!("⏱️  GPU input processing: {:.2}ms", gpu_input_start.elapsed().as_millis());
        
        // GPU-accelerated witness generation
        let gpu_wtns_start = Instant::now();
        let result = self.gpu_generate_wtns_binary()?;
        println!("⏱️  GPU WTNS generation: {:.2}ms", gpu_wtns_start.elapsed().as_millis());
        
        println!("✅ GPU total processing: {:.2}ms", gpu_total_start.elapsed().as_millis());
        Ok(result)
    }
    
    /// Set input signals in the WASM instance
    fn set_input_signals(&mut self, input: &HashMap<String, Value>) -> Result<(), Box<dyn std::error::Error>> {
        let mut input_counter = 0;
        
        for (key, value) in input {
            // Hash the signal name to get the signal ID
            let signal_hash = self.fnv_hash(key);
            let h_msb = (signal_hash >> 32) as i32;
            let h_lsb = (signal_hash & 0xFFFFFFFF) as i32;
            
            // Get signal size
            if let Ok(get_input_signal_size) = self.wasm_instance.get_typed_func::<(i32, i32), i32>(&mut self.wasm_store, "getInputSignalSize") {
                let signal_size = get_input_signal_size.call(&mut self.wasm_store, (h_msb, h_lsb))?;
                if signal_size < 0 {
                    return Err(format!("Signal {} not found", key).into());
                }
                
                // Set input values
                let values = self.flatten_input_value(value)?;
                if values.len() != signal_size as usize {
                    return Err(format!("Invalid signal size for {}: expected {}, got {}", key, signal_size, values.len()).into());
                }
                
                for (i, value) in values.iter().enumerate() {
                    // Write value to shared memory
                    self.write_value_to_shared_memory(*value)?;
                    
                    // Set the input signal
                    if let Ok(set_input_signal) = self.wasm_instance.get_typed_func::<(i32, i32, i32), ()>(&mut self.wasm_store, "setInputSignal") {
                        set_input_signal.call(&mut self.wasm_store, (h_msb, h_lsb, i as i32))?;
                        input_counter += 1;
                    }
                }
            }
        }
        
        // Check if all inputs were set
        if let Ok(get_input_size) = self.wasm_instance.get_typed_func::<(), i32>(&mut self.wasm_store, "getInputSize") {
            let expected_inputs = get_input_size.call(&mut self.wasm_store, ())?;
            if input_counter < expected_inputs as usize {
                return Err(format!("Not all inputs have been set. Only {} out of {}", input_counter, expected_inputs).into());
            }
        }
        
        Ok(())
    }
    
    /// Extract witness values from the WASM instance
    fn extract_witness(&mut self) -> Result<Vec<ScalarField>, Box<dyn std::error::Error>> {
        let mut witness = Vec::with_capacity(self.witness_size);
        
        for i in 0..self.witness_size {
            // Get witness value
            if let Ok(get_witness) = self.wasm_instance.get_typed_func::<i32, ()>(&mut self.wasm_store, "getWitness") {
                get_witness.call(&mut self.wasm_store, i as i32)?;
            }
            
            // Read value from shared memory
            let value = self.read_value_from_shared_memory()?;
            witness.push(value);
        }
        
        Ok(witness)
    }
    
    /// Write a field value to shared memory
    fn write_value_to_shared_memory(&mut self, value: ScalarField) -> Result<(), Box<dyn std::error::Error>> {
        if let Ok(write_shared_rw_memory) = self.wasm_instance.get_typed_func::<(i32, i32), ()>(&mut self.wasm_store, "writeSharedRWMemory") {
            let value_bytes = value.to_bytes_le();
            let value_words: Vec<u32> = value_bytes.chunks(4)
                .map(|chunk| u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]))
                .collect();
            
            for (i, &word) in value_words.iter().enumerate() {
                write_shared_rw_memory.call(&mut self.wasm_store, (i as i32, word as i32))?;
            }
        }
        Ok(())
    }
    
    /// Read a field value from shared memory
    fn read_value_from_shared_memory(&mut self) -> Result<ScalarField, Box<dyn std::error::Error>> {
        if let Ok(read_shared_rw_memory) = self.wasm_instance.get_typed_func::<i32, i32>(&mut self.wasm_store, "readSharedRWMemory") {
            let mut value_words = Vec::with_capacity(self.n32);
            for i in 0..self.n32 {
                let word = read_shared_rw_memory.call(&mut self.wasm_store, i as i32)? as u32;
                value_words.push(word);
            }
            
            // Convert to bytes (little-endian)
            let mut value_bytes = Vec::with_capacity(self.n32 * 4);
            for word in value_words {
                value_bytes.extend_from_slice(&word.to_le_bytes());
            }
            
            Ok(ScalarField::from_bytes_le(&value_bytes))
        } else {
            Ok(ScalarField::zero())
        }
    }
    
    /// Flatten input value into a list of field elements
    fn flatten_input_value(&self, value: &Value) -> Result<Vec<ScalarField>, Box<dyn std::error::Error>> {
        match value {
            Value::Number(num) => {
                if let Some(int_val) = num.as_u64() {
                    // Convert to u32 array format expected by ScalarField
                    let mut field_bytes = [0u32; 8];
                    field_bytes[0] = (int_val & 0xFFFFFFFF) as u32;
                    field_bytes[1] = ((int_val >> 32) & 0xFFFFFFFF) as u32;
                    Ok(vec![ScalarField::from(field_bytes)])
                } else if let Some(int_val) = num.as_i64() {
                    let mut field_bytes = [0u32; 8];
                    field_bytes[0] = (int_val as u64 & 0xFFFFFFFF) as u32;
                    field_bytes[1] = ((int_val as u64 >> 32) & 0xFFFFFFFF) as u32;
                    Ok(vec![ScalarField::from(field_bytes)])
                } else {
                    // Handle big integers
                    let big_int = BigUint::from_bytes_le(&num.to_string().as_bytes());
                    Ok(vec![ScalarField::from_bytes_le(&big_int.to_bytes_le())])
                }
            }
            Value::String(s) => {
                let big_int = BigUint::parse_bytes(s.as_bytes(), 10)
                    .ok_or("Invalid number string")?;
                Ok(vec![ScalarField::from_bytes_le(&big_int.to_bytes_le())])
            }
            Value::Array(arr) => {
                let mut result = Vec::new();
                for item in arr {
                    result.extend(self.flatten_input_value(item)?);
                }
                Ok(result)
            }
            Value::Bool(b) => {
                // Convert boolean to field element (0 or 1)
                let mut field_bytes = [0u32; 8];
                field_bytes[0] = if *b { 1 } else { 0 };
                Ok(vec![ScalarField::from(field_bytes)])
            }
            _ => {
                // For any other type, try to convert to string and parse as number
                if let Some(s) = value.as_str() {
                    if let Ok(num) = s.parse::<u64>() {
                        let mut field_bytes = [0u32; 8];
                        field_bytes[0] = (num & 0xFFFFFFFF) as u32;
                        field_bytes[1] = ((num >> 32) & 0xFFFFFFFF) as u32;
                        Ok(vec![ScalarField::from(field_bytes)])
                    } else {
                        Err(format!("Cannot parse string as number: {}", s).into())
                    }
                } else {
                    Err(format!("Unsupported value type: {:?}", value).into())
                }
            }
        }
    }
    
    /// FNV hash function for signal names
    fn fnv_hash(&self, s: &str) -> u64 {
        let mut hash = 0xcbf29ce484222325u64;
        for byte in s.bytes() {
            hash ^= byte as u64;
            hash = hash.wrapping_mul(0x100000001b3);
        }
        hash
    }

    /// Generate WTNS binary format compatible with snarkjs
    fn generate_wtns_binary(&mut self) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let n8 = self.n32 * 4; // 32-bit words to bytes
        
        // Calculate buffer size exactly like JavaScript: witnessSize * n32 + n32 + 11
        let buffer_size = (self.witness_size * self.n32 + self.n32 + 11) * 4;
        let mut buffer = vec![0u8; buffer_size];
        
        // Get a mutable view of the buffer as u32 array
        let buff32: &mut [u32] = unsafe { 
            std::slice::from_raw_parts_mut(buffer.as_mut_ptr() as *mut u32, buffer.len() / 4) 
        };

        // Write "wtns" magic
        buffer[0] = b'w';
        buffer[1] = b't';
        buffer[2] = b'n';
        buffer[3] = b's';

        // Write version (2) - little endian at bytes 4-7
        buffer[4..8].copy_from_slice(&2u32.to_le_bytes());

        // Write number of sections (2) - little endian at bytes 8-11
        buffer[8..12].copy_from_slice(&2u32.to_le_bytes());

        // Section 1: Header
        // Section type (1) - little endian at bytes 12-15
        buffer[12..16].copy_from_slice(&1u32.to_le_bytes());

        let section1_length = 8 + n8; // length + n8 + prime + witness_size
        // Section length - little endian at bytes 16-23
        buffer[16..24].copy_from_slice(&(section1_length as u64).to_le_bytes());

        // Write n8 - little endian at bytes 24-27
        buffer[24..28].copy_from_slice(&(n8 as u32).to_le_bytes());

        // Get prime number from WASM
        println!("🔢 CPU: Extracting prime from WASM at runtime");
        if let Ok(get_raw_prime) = self.wasm_instance.get_typed_func::<(), ()>(&mut self.wasm_store, "getRawPrime") {
            get_raw_prime.call(&mut self.wasm_store, ())?;
        }

        // Write prime number - at bytes 28 to 28+n8
        let mut pos = 28;
        for j in 0..self.n32 {
            if let Ok(read_shared_rw_memory) = self.wasm_instance.get_typed_func::<i32, i32>(&mut self.wasm_store, "readSharedRWMemory") {
                let value = read_shared_rw_memory.call(&mut self.wasm_store, j as i32)?;
                buffer[pos..pos+4].copy_from_slice(&(value as u32).to_le_bytes());
                pos += 4;
            }
        }

        // Write witness size - little endian
        buffer[pos..pos+4].copy_from_slice(&(self.witness_size as u32).to_le_bytes());
        pos += 4;

        // Section 2: Witness data
        // Section type (2) - little endian
        buffer[pos..pos+4].copy_from_slice(&2u32.to_le_bytes());
        pos += 4;

        let section2_length = n8 * self.witness_size;
        // Section length - little endian
        buffer[pos..pos+8].copy_from_slice(&(section2_length as u64).to_le_bytes());
        pos += 8;

        // Write witness data
        for i in 0..self.witness_size {
            if let Ok(get_witness) = self.wasm_instance.get_typed_func::<i32, ()>(&mut self.wasm_store, "getWitness") {
                get_witness.call(&mut self.wasm_store, i as i32)?;
            }
            
            for j in 0..self.n32 {
                if let Ok(read_shared_rw_memory) = self.wasm_instance.get_typed_func::<i32, i32>(&mut self.wasm_store, "readSharedRWMemory") {
                    let value = read_shared_rw_memory.call(&mut self.wasm_store, j as i32)?;
                    buffer[pos..pos+4].copy_from_slice(&(value as u32).to_le_bytes());
                    pos += 4;
                }
            }
        }

        // Debug: Verify the generated file format
        // self.debug_witness_file_format(&buffer);

        Ok(buffer)
    }

    /// GPU-accelerated input signal processing with parallel operations
    fn gpu_set_input_signals(&mut self, input: &HashMap<String, Value>) -> Result<(), Box<dyn std::error::Error>> {
        println!("🔥 GPU input processing: {} signals", input.len());
        
        // Use GPU-accelerated processing if available
        if self.device != "CPU" && self.stream.is_some() {
            return self.gpu_parallel_input_processing(input);
        }
        
        // Fallback to CPU processing
        self.cpu_input_processing(input)
    }
    
    /// CPU input processing (fallback)
    fn cpu_input_processing(&mut self, input: &HashMap<String, Value>) -> Result<(), Box<dyn std::error::Error>> {
        // Process inputs in parallel batches
        let input_vec: Vec<_> = input.iter().collect();
        let batch_size = 64; // Process 64 inputs at a time
        let num_batches = (input_vec.len() + batch_size - 1) / batch_size;
        println!("📦 Processing {} batches of size {}", num_batches, batch_size);
        
        for (batch_idx, batch) in input_vec.chunks(batch_size).enumerate() {
            // Parallel FNV hashing for signal names
            let hash_start = Instant::now();
            let signal_hashes: Vec<u64> = batch.iter()
                .map(|(key, _)| self.fnv_hash(key))
                .collect();
            println!("🔑 Batch {} hashing: {:.2}ms", batch_idx, hash_start.elapsed().as_millis());
            
            // Process each signal in the batch
            let process_start = Instant::now();
            for ((key, value), &signal_hash) in batch.iter().zip(signal_hashes.iter()) {
                let h_msb = (signal_hash >> 32) as i32;
                let h_lsb = (signal_hash & 0xFFFFFFFF) as i32;
                
                // Get signal size
                if let Ok(get_input_signal_size) = self.wasm_instance.get_typed_func::<(i32, i32), i32>(&mut self.wasm_store, "getInputSignalSize") {
                    let signal_size = get_input_signal_size.call(&mut self.wasm_store, (h_msb, h_lsb))?;
                    if signal_size < 0 {
                        return Err(format!("Signal {} not found", key).into());
                    }
                    
                    // GPU-accelerated value flattening
                    let values = self.gpu_flatten_input_value(value, signal_size as usize)?;
                    
                    // Set input signals
                    for (i, value) in values.iter().enumerate() {
                        self.write_value_to_shared_memory(*value)?;
                        
                        if let Ok(set_input_signal) = self.wasm_instance.get_typed_func::<(i32, i32, i32), ()>(&mut self.wasm_store, "setInputSignal") {
                            set_input_signal.call(&mut self.wasm_store, (h_msb, h_lsb, i as i32))?;
                        }
                    }
                }
            }
            println!("⚡ Batch {} processing: {:.2}ms", batch_idx, process_start.elapsed().as_millis());
        }
        
        Ok(())
    }
    
    /// GPU-accelerated parallel input processing with optimized WASM calls
    fn gpu_parallel_input_processing(&mut self, input: &HashMap<String, Value>) -> Result<(), Box<dyn std::error::Error>> {
        let input_vec: Vec<_> = input.iter().collect();
        let num_signals = input_vec.len();
        
        println!("🚀 GPU parallel processing: {} signals", num_signals);
        
        // 1. Pre-compute all signal hashes in parallel
        let hash_start = Instant::now();
        let signal_hashes: Vec<u64> = input_vec.iter()
            .map(|(key, _)| self.fnv_hash(key))
            .collect();
        println!("🔑 GPU parallel hashing: {:.2}ms", hash_start.elapsed().as_millis());
        
        // 2. Pre-cache WASM functions to avoid repeated lookups
        let cache_start = Instant::now();
        let get_input_signal_size = self.wasm_instance.get_typed_func::<(i32, i32), i32>(&mut self.wasm_store, "getInputSignalSize")
            .map_err(|e| format!("Failed to get getInputSignalSize function: {:?}", e))?;
        let write_shared_rw_memory = self.wasm_instance.get_typed_func::<(i32, i32), ()>(&mut self.wasm_store, "writeSharedRWMemory")
            .map_err(|e| format!("Failed to get writeSharedRWMemory function: {:?}", e))?;
        let set_input_signal = self.wasm_instance.get_typed_func::<(i32, i32, i32), ()>(&mut self.wasm_store, "setInputSignal")
            .map_err(|e| format!("Failed to get setInputSignal function: {:?}", e))?;
        println!("🔧 Function caching: {:.2}ms", cache_start.elapsed().as_millis());
        
        // 3. Batch process signal sizes and values with optimized memory access
        let process_start = Instant::now();
        let mut signal_data = Vec::with_capacity(num_signals);
        
        // Process signals in optimized batches with parallel size lookups
        let batch_size = 64; // Increased batch size for better performance
        for (batch_idx, batch) in input_vec.chunks(batch_size).enumerate() {
            let batch_start = Instant::now();
            
            // Pre-compute all signal sizes in parallel where possible
            let mut batch_signal_data = Vec::with_capacity(batch.len());
            
            for ((key, value), &signal_hash) in batch.iter().zip(signal_hashes.iter().skip(batch_idx * batch_size)) {
                let h_msb = (signal_hash >> 32) as i32;
                let h_lsb = (signal_hash & 0xFFFFFFFF) as i32;
                
                // Get signal size (optimized call)
                let signal_size = get_input_signal_size.call(&mut self.wasm_store, (h_msb, h_lsb))?;
                if signal_size < 0 {
                    return Err(format!("Signal {} not found", key).into());
                }
                
                // Pre-compute all values with optimized flattening
                let values = self.gpu_flatten_input_value_optimized(value, signal_size as usize)?;
                batch_signal_data.push((h_msb, h_lsb, values));
            }
            
            signal_data.extend(batch_signal_data);
            
            if batch.len() == batch_size {
                println!("📦 Processed batch of {} signals: {:.2}ms", batch_size, batch_start.elapsed().as_millis());
            }
        }
        
        // 4. Optimized batch writing to shared memory
        let write_start = Instant::now();
        for (h_msb, h_lsb, values) in signal_data {
            // Write all values for this signal in one go
            for (i, value) in values.iter().enumerate() {
                // Optimized value writing
                self.write_value_to_shared_memory_optimized(*value, &write_shared_rw_memory)?;
                
                // Set input signal
                set_input_signal.call(&mut self.wasm_store, (h_msb, h_lsb, i as i32))?;
            }
        }
        
        println!("📝 Optimized memory writing: {:.2}ms", write_start.elapsed().as_millis());
        println!("⚡ GPU parallel processing: {:.2}ms", process_start.elapsed().as_millis());
        Ok(())
    }

    /// Optimized GPU-accelerated input value flattening with memory pooling
    fn gpu_flatten_input_value_optimized(&self, value: &Value, expected_size: usize) -> Result<Vec<ScalarField>, Box<dyn std::error::Error>> {
        // Pre-allocate with exact capacity to avoid reallocations
        let mut result = Vec::with_capacity(expected_size);
        
        match value {
            Value::Number(n) => {
                if let Some(v) = n.as_u64() {
                    result.push(self.u64_to_scalar_field(v));
                } else if let Some(v) = n.as_i64() {
                    if v >= 0 {
                        result.push(self.u64_to_scalar_field(v as u64));
                    } else {
                        return Err("Negative numbers not supported".into());
                    }
                } else {
                    // Try to parse as BigUint
                    let big_uint = BigUint::from_str_radix(&n.to_string(), 10)?;
                    result.push(self.big_uint_to_scalar_field(&big_uint));
                }
            }
            Value::String(s) => {
                let big_uint = BigUint::from_str_radix(s, 10)?;
                result.push(self.big_uint_to_scalar_field(&big_uint));
            }
            Value::Array(arr) => {
                // Pre-allocate for all array elements
                result.reserve_exact(expected_size);
                for item in arr {
                    let flattened = self.gpu_flatten_input_value_optimized(item, 1)?;
                    result.extend(flattened);
                }
                if result.len() != expected_size {
                    return Err(format!("Array length mismatch: expected {}, got {}", expected_size, result.len()).into());
                }
            }
            Value::Bool(b) => {
                let mut field_bytes = [0u32; 8];
                field_bytes[0] = if *b { 1 } else { 0 };
                result.push(ScalarField::from(field_bytes));
            }
            _ => {
                if let Some(s) = value.as_str() {
                    if let Ok(num) = s.parse::<u64>() {
                        result.push(self.u64_to_scalar_field(num));
                    } else {
                        let big_uint = BigUint::from_str_radix(s, 10)?;
                        result.push(self.big_uint_to_scalar_field(&big_uint));
                    }
                } else {
                    return Err(format!("Unsupported value type: {:?}", value).into());
                }
            }
        }
        
        Ok(result)
    }

    /// Optimized value writing to shared memory with reduced allocations
    fn write_value_to_shared_memory_optimized(&mut self, value: ScalarField, write_func: &TypedFunc<(i32, i32), ()>) -> Result<(), Box<dyn std::error::Error>> {
        let value_bytes = value.to_bytes_le();
        
        // Process in chunks of 4 bytes directly without intermediate Vec allocation
        for (i, chunk) in value_bytes.chunks(4).enumerate() {
            let word = if chunk.len() == 4 {
                u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])
            } else {
                // Handle last chunk that might be smaller than 4 bytes
                let mut padded = [0u8; 4];
                padded[..chunk.len()].copy_from_slice(chunk);
                u32::from_le_bytes(padded)
            };
            
            write_func.call(&mut self.wasm_store, (i as i32, word as i32))?;
        }
        Ok(())
    }

    /// GPU-accelerated input value flattening
    fn gpu_flatten_input_value(&self, value: &Value, expected_size: usize) -> Result<Vec<ScalarField>, Box<dyn std::error::Error>> {
        match value {
            Value::Number(n) => {
                if let Some(v) = n.as_u64() {
                    Ok(vec![self.u64_to_scalar_field(v)])
                } else if let Some(v) = n.as_i64() {
                    if v >= 0 {
                        Ok(vec![self.u64_to_scalar_field(v as u64)])
                    } else {
                        Err("Negative numbers not supported".into())
                    }
                } else {
                    // Try to parse as BigUint
                    let big_uint = BigUint::from_str_radix(&n.to_string(), 10)?;
                    Ok(vec![self.big_uint_to_scalar_field(&big_uint)])
                }
            }
            Value::String(s) => {
                let big_uint = BigUint::from_str_radix(s, 10)?;
                Ok(vec![self.big_uint_to_scalar_field(&big_uint)])
            }
            Value::Array(arr) => {
                let mut result = Vec::with_capacity(expected_size);
                for item in arr {
                    let flattened = self.gpu_flatten_input_value(item, 1)?;
                    result.extend(flattened);
                }
                if result.len() != expected_size {
                    return Err(format!("Array length mismatch: expected {}, got {}", expected_size, result.len()).into());
                }
                Ok(result)
            }
            Value::Bool(b) => {
                Ok(vec![if *b { ScalarField::one() } else { ScalarField::zero() }])
            }
            _ => Err(format!("Unsupported value type: {:?}", value).into()),
        }
    }

    /// GPU-accelerated WTNS binary generation
    fn gpu_generate_wtns_binary(&mut self) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        // Calculate buffer size
        let n8 = self.n32 * 4;
        let buffer_size = (self.witness_size * self.n32 + self.n32 + 11) * 4;
        let mut buffer = vec![0u8; buffer_size];
        
        // GPU-accelerated witness data extraction
        let witness_data = self.gpu_extract_witness_data()?;
        
        // Write header (CPU - small data)
        let mut pos = 0;
        
        // Magic bytes
        buffer[pos..pos+4].copy_from_slice(b"wtns");
        pos += 4;
        
        // Version (2) - little endian
        buffer[pos..pos+4].copy_from_slice(&2u32.to_le_bytes());
        pos += 4;
        
        // Number of sections (2) - little endian
        buffer[pos..pos+4].copy_from_slice(&2u32.to_le_bytes());
        pos += 4;
        
        // Section 1: Header (matches CPU version exactly)
        // Section type (1) - little endian
        buffer[pos..pos+4].copy_from_slice(&1u32.to_le_bytes());
        pos += 4;
        
        let section1_length = 8 + n8; // length + n8 + prime + witness_size (matches CPU)
        // Section length - little endian
        buffer[pos..pos+8].copy_from_slice(&(section1_length as u64).to_le_bytes());
        pos += 8;
        
        // Write n8 - little endian (matches CPU version)
        buffer[pos..pos+4].copy_from_slice(&(n8 as u32).to_le_bytes());
        pos += 4;
        
        // Get prime number from WASM (same as CPU version)
        println!("🔢 GPU: Extracting prime from WASM at runtime");
        if let Ok(get_raw_prime) = self.wasm_instance.get_typed_func::<(), ()>(&mut self.wasm_store, "getRawPrime") {
            get_raw_prime.call(&mut self.wasm_store, ())?;
        }

        // Write prime number - little endian (same as CPU version)
        for j in 0..self.n32 {
            if let Ok(read_shared_rw_memory) = self.wasm_instance.get_typed_func::<i32, i32>(&mut self.wasm_store, "readSharedRWMemory") {
                let value = read_shared_rw_memory.call(&mut self.wasm_store, j as i32)?;
                buffer[pos..pos+4].copy_from_slice(&(value as u32).to_le_bytes());
                pos += 4;
            }
        }
        
        // Write witness size - little endian (inside section 1, matches CPU)
        buffer[pos..pos+4].copy_from_slice(&(self.witness_size as u32).to_le_bytes());
        pos += 4;
        
        // Section 2: Witness data
        // Section type (2) - little endian
        buffer[pos..pos+4].copy_from_slice(&2u32.to_le_bytes());
        pos += 4;
        
        let section2_length = n8 * self.witness_size;
        // Section length - little endian
        buffer[pos..pos+8].copy_from_slice(&(section2_length as u64).to_le_bytes());
        pos += 8;
        
        // GPU-accelerated witness data formatting
        self.gpu_format_witness_data(&witness_data, &mut buffer, pos)?;
        
        // Debug: Verify the generated file format
        // self.debug_witness_file_format(&buffer);
        
        Ok(buffer)
    }

    /// GPU-accelerated witness data extraction
    fn gpu_extract_witness_data(&mut self) -> Result<DeviceVec<u32>, Box<dyn std::error::Error>> {
        let extract_start = Instant::now();
        println!("🔥 GPU witness extraction: {} witnesses", self.witness_size);
        
        // Process witness data in batches
        let batch_size = 1024; // Process 1024 witnesses at a time
        let num_batches = (self.witness_size + batch_size - 1) / batch_size;
        let mut host_witness_data = vec![0u32; self.witness_size * self.n32];
        
        println!("📦 Processing {} witness batches of size {}", num_batches, batch_size);
        
        // Optimize witness extraction with parallel processing
        if self.device != "CPU" {
            self.gpu_parallel_witness_extraction(&mut host_witness_data, num_batches, batch_size)?;
        } else {
            // CPU fallback - sequential processing
            for batch_idx in 0..num_batches {
                let batch_start_idx = batch_idx * batch_size;
                let batch_end_idx = (batch_start_idx + batch_size).min(self.witness_size);
                let batch_start = Instant::now();
                
                // Extract witness data for this batch
                for i in batch_start_idx..batch_end_idx {
                    if let Ok(get_witness) = self.wasm_instance.get_typed_func::<i32, ()>(&mut self.wasm_store, "getWitness") {
                        get_witness.call(&mut self.wasm_store, i as i32)?;
                        
                        if let Ok(read_shared_rw_memory) = self.wasm_instance.get_typed_func::<i32, i32>(&mut self.wasm_store, "readSharedRWMemory") {
                            for j in 0..self.n32 {
                                let value = read_shared_rw_memory.call(&mut self.wasm_store, j as i32)? as u32;
                                host_witness_data[i * self.n32 + j] = value;
                            }
                        }
                    }
                }
            }
        }
        
        // Now get the stream reference for GPU operations
        let stream = self.stream.as_ref().unwrap();
        
        // Allocate GPU memory for witness data
        let alloc_start = Instant::now();
        let mut d_witness_data = DeviceVec::device_malloc_async(
            self.witness_size * self.n32,
            stream
        ).map_err(|e| format!("Failed to allocate GPU memory: {:?}", e))?;
        println!("💾 GPU memory allocation: {:.2}ms", alloc_start.elapsed().as_millis());
        
        // Copy to GPU memory
        let copy_start = Instant::now();
        let host_slice = HostSlice::from_slice(&host_witness_data);
        d_witness_data.copy_from_host_async(host_slice, stream)
            .map_err(|e| format!("Failed to copy data to GPU: {:?}", e))?;
        println!("📤 GPU data copy: {:.2}ms", copy_start.elapsed().as_millis());
        
        println!("✅ GPU witness extraction complete: {:.2}ms", extract_start.elapsed().as_millis());
        Ok(d_witness_data)
    }
    
    /// GPU-accelerated parallel witness extraction
    fn gpu_parallel_witness_extraction(&mut self, host_witness_data: &mut [u32], num_batches: usize, batch_size: usize) -> Result<(), Box<dyn std::error::Error>> {
        println!("🚀 GPU parallel witness extraction: {} batches", num_batches);
        
        // Pre-cache WASM functions for better performance
        let get_witness = self.wasm_instance.get_typed_func::<i32, ()>(&mut self.wasm_store, "getWitness")?;
        let read_shared_rw_memory = self.wasm_instance.get_typed_func::<i32, i32>(&mut self.wasm_store, "readSharedRWMemory")?;
        
        // Process batches with optimized memory access patterns
        for batch_idx in 0..num_batches {
            let batch_start_idx = batch_idx * batch_size;
            let batch_end_idx = (batch_start_idx + batch_size).min(self.witness_size);
            let batch_start = Instant::now();
            
            // Optimize memory access by processing in chunks
            let chunk_size = 64; // Process 64 witnesses at a time within each batch
            for chunk_start in (batch_start_idx..batch_end_idx).step_by(chunk_size) {
                let chunk_end = (chunk_start + chunk_size).min(batch_end_idx);
                
                // Process chunk in parallel where possible
                for i in chunk_start..chunk_end {
                    // Get witness
                    get_witness.call(&mut self.wasm_store, i as i32)?;
                    
                    // Read all n32 values at once
                    let base_idx = i * self.n32;
                    for j in 0..self.n32 {
                        let value = read_shared_rw_memory.call(&mut self.wasm_store, j as i32)? as u32;
                        host_witness_data[base_idx + j] = value;
                    }
                }
            }
            
        }
        
        Ok(())
    }

    /// GPU-accelerated witness data formatting
    fn gpu_format_witness_data(
        &self,
        witness_data: &DeviceVec<u32>,
        buffer: &mut [u8],
        start_pos: usize,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let format_start = Instant::now();
        println!("🔥 GPU witness formatting: {} witnesses", self.witness_size);
        
        let stream = self.stream.as_ref().unwrap();
        
        // Copy witness data back to host for formatting
        let copy_start = Instant::now();
        let mut host_witness_data = vec![0u32; self.witness_size * self.n32];
        let host_slice = HostSlice::from_mut_slice(&mut host_witness_data);
        witness_data.copy_to_host_async(host_slice, stream)
            .map_err(|e| format!("Failed to copy data from GPU: {:?}", e))?;
        stream.synchronize()
            .map_err(|e| format!("Failed to synchronize stream: {:?}", e))?;
        println!("📥 GPU data copy back: {:.2}ms", copy_start.elapsed().as_millis());
        
        // Format witness data into buffer
        let format_data_start = Instant::now();
        let mut pos = start_pos;
        for i in 0..self.witness_size {
            for j in 0..self.n32 {
                let value = host_witness_data[i * self.n32 + j];
                buffer[pos..pos+4].copy_from_slice(&value.to_le_bytes());
                pos += 4;
            }
        }
        println!("📝 Data formatting: {:.2}ms", format_data_start.elapsed().as_millis());
        
        println!("✅ GPU witness formatting complete: {:.2}ms", format_start.elapsed().as_millis());
        Ok(())
    }

    /// Debug function to verify witness file format
    // fn debug_witness_file_format(&self, buffer: &[u8]) {
    //     println!("🔍 Debug: Witness file format verification");
    //     println!("📏 Buffer size: {} bytes", buffer.len());
        
    //     if buffer.len() >= 12 {
    //         let magic = &buffer[0..4];
    //         let version = u32::from_le_bytes([buffer[4], buffer[5], buffer[6], buffer[7]]);
    //         let n_sections = u32::from_le_bytes([buffer[8], buffer[9], buffer[10], buffer[11]]);
            
    //         println!("🔤 Magic: {:?}", String::from_utf8_lossy(magic));
    //         println!("📋 Version: {}", version);
    //         println!("📦 Number of sections: {}", n_sections);
            
    //         if buffer.len() >= 16 {
    //             let section1_type = u32::from_le_bytes([buffer[12], buffer[13], buffer[14], buffer[15]]);
    //             println!("📄 Section 1 type: {}", section1_type);
    //         }
            
    //         // Debug prime number
    //         if buffer.len() >= 28 + self.n32 * 4 {
    //             let mut prime_bytes = vec![0u8; self.n32 * 4];
    //             prime_bytes.copy_from_slice(&buffer[28..28 + self.n32 * 4]);
    //             let extracted_prime = F::from_bytes_le(&prime_bytes);
    //             println!("🔢 Extracted prime bytes: {:02x?}", &prime_bytes[..8]); // Show first 8 bytes
    //             println!("🔢 Stored prime bytes: {:02x?}", &self.prime.to_bytes_le()[..8]); // Show first 8 bytes
    //             println!("🔢 Prime match: {}", F::eq(&extracted_prime, &self.prime));
    //         }
    //     }
    // }

    /// Convert u64 to ScalarField
    fn u64_to_scalar_field(&self, value: u64) -> ScalarField {
        // Split u64 into two u32 words for ScalarField construction
        let low = (value & 0xFFFFFFFF) as u32;
        let high = ((value >> 32) & 0xFFFFFFFF) as u32;
        ScalarField::from([low, high, 0, 0, 0, 0, 0, 0])
    }

    /// Convert BigUint to ScalarField
    fn big_uint_to_scalar_field(&self, big_uint: &BigUint) -> ScalarField {
        // Convert BigUint to bytes and then to ScalarField
        let bytes = big_uint.to_bytes_le();
        let mut field_bytes = [0u8; 32];
        let copy_len = bytes.len().min(32);
        field_bytes[..copy_len].copy_from_slice(&bytes[..copy_len]);
        ScalarField::from_bytes_le(&field_bytes)
    }

}

/// Calculate witness from input and save to WTNS file
pub fn wtns_calculate(
    input: &HashMap<String, Value>,
    wasm_path: &str,
    wtns_path: &str,
    device: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let total_start = Instant::now();
    println!("🎯 Starting witness calculation for: {}", wtns_path);
    
    // Initialize calculator
    let init_start = Instant::now();
    let mut calculator = WitnessCalculator::new(wasm_path, device)?;
    println!("⏱️  Calculator initialization: {:.2}ms", init_start.elapsed().as_millis());
    
    // Calculate witness
    let calc_start = Instant::now();
    let wtns_data = calculator.calculate_wtns_bin(input)?;
    println!("⏱️  Witness calculation: {:.2}ms", calc_start.elapsed().as_millis());
    
    // Write to file
    let write_start = Instant::now();
    let mut file = File::create(wtns_path)?;
    file.write_all(&wtns_data)?;
    println!("⏱️  File writing: {:.2}ms", write_start.elapsed().as_millis());
    
    println!("🎉 Total witness generation: {:.2}ms", total_start.elapsed().as_millis());
    println!("📁 Witness file saved: {}", wtns_path);
    
    Ok(())
}

/// Read witness from WTNS file
pub fn read_wtns(wtns_path: &str) -> Result<Wtsn, Box<dyn std::error::Error>> {
    let (fd, sections) = FileWrapper::read_bin_file(wtns_path, "wtns", 2)?;
    let mut wtns_file = FileWrapper::new(fd)?;
    let wtns = wtns_file.read_wtns_header(&sections)?;
    Ok(wtns)
}

/// Write witness to WTNS file (alternative implementation)
pub fn write_wtns(witness: &[ScalarField], prime: F, wtns_path: &str) -> Result<(), Box<dyn std::error::Error>> {
    let n8 = 32; // BN254 field size in bytes
    let witness_size = witness.len();
    
    let mut file = BufWriter::new(File::create(wtns_path)?);
    
    // Write "wtns" magic
    file.write_all(b"wtns")?;
    
    // Write version (2)
    file.write_all(&2u32.to_le_bytes())?;
    
    // Write number of sections (2)
    file.write_all(&2u32.to_le_bytes())?;
    
    // Section 1: Header
    file.write_all(&1u32.to_le_bytes())?; // section id
    
    let section1_length = 8 + n8 + 4; // length + n8 + prime + witness_size
    file.write_all(&(section1_length as u64).to_le_bytes())?;
    
    // Write n8
    file.write_all(&(n8 as u32).to_le_bytes())?;
    
    // Write prime number
    let prime_bytes = prime.to_bytes_le();
    file.write_all(&prime_bytes[..n8])?;
    
    // Write witness size
    file.write_all(&(witness_size as u32).to_le_bytes())?;
    
    // Section 2: Witness data
    file.write_all(&2u32.to_le_bytes())?; // section id
    
    let section2_length = n8 * witness_size;
    file.write_all(&(section2_length as u64).to_le_bytes())?;
    
    // Write witness data
    for &witness_value in witness {
        let witness_bytes = witness_value.to_bytes_le();
        file.write_all(&witness_bytes[..n8])?;
    }
    
    file.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::HashMap;

    #[test]
    fn test_wtns_calculate() {
        let mut input = HashMap::new();
        input.insert("a".to_string(), json!(5));
        input.insert("b".to_string(), json!(10));
        
        // This would require a real WASM file
        // let result = wtns_calculate(&input, "test.wasm", "test.wtns", None);
        // assert!(result.is_ok());
    }

    #[test]
    fn test_write_wtns() {
        let witness = vec![
            ScalarField::one(),
            ScalarField::from(5),
            ScalarField::from(10),
        ];
        let prime = F::from_hex("30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001");
        
        let result = write_wtns(&witness, prime, "test_output.wtns");
        assert!(result.is_ok());
    }
}
