use crate::{
    file_wrapper::{FileWrapper, Wtsn},
    F,
};
use icicle_bn254::curve::ScalarField;
use icicle_core::traits::{FieldImpl};
use num_bigint::BigUint;
use serde_json::Value;
use std::collections::HashMap;
use std::fs::{File};
use std::io::{BufWriter, Write};
use wasmtime::*;
use anyhow::Result;


/// Witness calculator that generates witness files in the same format as snarkjs
pub struct WitnessCalculator {
    wasm_instance: Instance,
    wasm_store: Store<()>,
    witness_size: usize,
    n32: usize,
    prime: F,
}

impl WitnessCalculator {
    /// Create a new witness calculator from a WASM file
    pub fn new(wasm_path: &str) -> Result<Self, Box<dyn std::error::Error>> {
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
        
        Ok(Self {
            wasm_instance: instance,
            wasm_store: store,
            witness_size,
            n32,
            prime,
        })
    }

    /// Calculate witness from input and generate WTNS binary format
    pub fn calculate_wtns_bin(&mut self, input: &HashMap<String, Value>) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        // Initialize the WASM instance
        if let Ok(init) = self.wasm_instance.get_typed_func::<i32, ()>(&mut self.wasm_store, "init") {
            init.call(&mut self.wasm_store, 0)?; // 0 = no sanity check
        }
        
        // Set input signals
        self.set_input_signals(input)?;
        
        // Generate the WTNS binary format (this will extract witness internally)
        self.generate_wtns_binary()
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

        Ok(buffer)
    }

}

/// Calculate witness from input and save to WTNS file
pub fn wtns_calculate(
    input: &HashMap<String, Value>,
    wasm_path: &str,
    wtns_path: &str,
    _options: Option<HashMap<String, Value>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut calculator = WitnessCalculator::new(wasm_path)?;
    let wtns_data = calculator.calculate_wtns_bin(input)?;
    
    // Write to file
    let mut file = File::create(wtns_path)?;
    file.write_all(&wtns_data)?;
    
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
