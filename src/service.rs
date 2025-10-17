use std::sync::{Mutex, OnceLock};
use serde::{Deserialize, Serialize};
use warp::Filter;
use anyhow::Result;

#[derive(Debug)]
pub enum ServiceError {
    NotInitialized,
    WitnessError(String),
    ProofError(String),
    SerializationError(String),
    FileError(String),
    ValidationError(String),
    ZKeyError(String),
}

impl warp::reject::Reject for ServiceError {}

use crate::{
    CacheManager
};
use std::path::PathBuf;

// Global service state with cache manager and preloaded circuit data
struct ServiceState {
    cache_manager: CacheManager,
    circuit_file: Option<PathBuf>,
    zkey_file: Option<PathBuf>,
    device: String,
    circuit_graph_data: Option<Vec<u8>>, // Cached circuit bytes to avoid disk I/O
}

impl ServiceState {
    pub fn new() -> Self {
        Self {
            cache_manager: CacheManager::default(),
            circuit_file: None,
            zkey_file: None,
            device: "CUDA".to_string(),
            circuit_graph_data: None,
        }
    }

    pub fn with_config(config: &crate::config::ServiceConfig) -> Self {
        Self {
            cache_manager: CacheManager::default(),
            circuit_file: config.circuit.as_ref().map(|c| c.file.clone()),
            zkey_file: config.zkey.as_ref().map(|z| z.file.clone()),
            device: config.device.as_ref()
                .map(|d| d.r#type.clone())
                .unwrap_or_else(|| "CUDA".to_string()),
            circuit_graph_data: None,
        }
    }
}

static SERVICE_STATE: OnceLock<Mutex<Option<ServiceState>>> = OnceLock::new();

// HTTP Request/Response structures
#[derive(Deserialize)]
pub struct ProveRequest {
    pub input_file: String, // Path to input file (required)
    pub circuit_file: Option<String>, // Path to circuit file
    pub zkey_file: Option<String>, // Path to zkey file
    pub device: Option<String>, // Device type (CUDA/CPU)
    pub proof_output: Option<String>, // Path to save proof file (optional)
    pub public_output: Option<String>, // Path to save public file (optional)
}

#[derive(Serialize)]
pub struct ProveResponse {
    pub success: bool,
    pub error: Option<String>,
}

#[derive(Serialize)]
pub struct TimingInfo {
    pub witness_calculation_ms: f64,
    pub proof_generation_ms: f64,
    pub total_ms: f64,
}

// Initialize the service
pub async fn initialize_service() -> Result<()> {
    let state = ServiceState::new();
    
    let global_state = SERVICE_STATE.get_or_init(|| Mutex::new(None));
    let mut state_guard = global_state.lock().unwrap();
    *state_guard = Some(state);
    
    Ok(())
}

// Initialize the service with config and preload circuit/zkey
pub async fn initialize_service_with_config(config: &crate::config::ServiceConfig) -> Result<()> {
    println!("🔧 Initializing service with preloaded circuit and zkey...");
    
    let mut state = ServiceState::with_config(config);
    
    // Preload and cache the zkey if specified in config
    if let Some(ref zkey_path) = state.zkey_file {
        println!("📦 Preloading zkey from: {:?}", zkey_path);
        
        // Load the backend device
        crate::try_load_and_set_backend_device(&state.device);
        println!("✅ Backend device loaded: {}", state.device);
        
        // Create cache key
        let cache_key = format!("{}_{}", zkey_path.display(), state.device);
        
        // Preload the zkey into cache
        let start = std::time::Instant::now();
        match state.cache_manager.compute(zkey_path.to_str().unwrap()) {
            Ok(zkey_cache) => {
                state.cache_manager.insert_cache(&cache_key, zkey_cache);
                println!("✅ ZKey cached successfully in {:?}", start.elapsed());
            }
            Err(e) => {
                eprintln!("⚠️  Failed to preload zkey: {}", e);
                return Err(anyhow::anyhow!("Failed to preload zkey: {}", e));
            }
        }
    }
    
    // Preload the circuit graph if specified
    if let Some(ref circuit_settings) = config.circuit {
        let circuit_path = &circuit_settings.file;
        println!("📦 Preloading circuit graph from: {:?}", circuit_path);
        
        // Read circuit file and cache the bytes in memory
        let start = std::time::Instant::now();
        match std::fs::read(circuit_path) {
            Ok(graph_data) => {
                println!("✅ Circuit graph loaded ({} bytes) in {:?}", 
                    graph_data.len(), start.elapsed());
                
                // If sample input is provided, use it to warm up the cache
                if let Some(ref sample_input_path) = circuit_settings.sample_input {
                    println!("🔥 Warming up witness cache with sample input: {:?}", sample_input_path);
                    
                    let parse_start = std::time::Instant::now();
                    match std::fs::read_to_string(sample_input_path) {
                        Ok(sample_input) => {
                            match crate::calc_witness(&sample_input, &graph_data) {
                                Ok(_) => {
                                    println!("✅ Circuit graph parsed and cached in {:?}", parse_start.elapsed());
                                    println!("✅ Witness cache warmed up - first request will be fast!");
                                }
                                Err(e) => {
                                    eprintln!("⚠️  Failed to warm up cache with sample input: {}", e);
                                    eprintln!("    Graph will be parsed on first actual request");
                                }
                            }
                        }
                        Err(e) => {
                            eprintln!("⚠️  Failed to read sample input file: {}", e);
                            eprintln!("    Graph will be parsed on first actual request");
                        }
                    }
                } else {
                    println!("ℹ️  No sample_input provided - graph will be parsed on first request");
                }
                
                // Store the raw bytes to avoid disk I/O on every request
                // This is the critical optimization - avoiding 150ms disk read per request!
                state.circuit_graph_data = Some(graph_data);
            }
            Err(e) => {
                eprintln!("⚠️  Failed to preload circuit: {}", e);
                return Err(anyhow::anyhow!("Failed to preload circuit: {}", e));
            }
        }
    }
    
    let global_state = SERVICE_STATE.get_or_init(|| Mutex::new(None));
    let mut state_guard = global_state.lock().unwrap();
    *state_guard = Some(state);
    
    println!("✅ Service initialization complete - ready to serve requests!");
    Ok(())
}

// Get the service state
fn get_service_state() -> Result<&'static Mutex<Option<ServiceState>>> {
    SERVICE_STATE.get()
        .ok_or_else(|| anyhow::anyhow!("Service not initialized"))
}

// HTTP handlers
async fn handle_prove_request_async(
    request: ProveRequest,
    state: &'static Mutex<Option<ServiceState>>,
) -> Result<impl warp::Reply, warp::Rejection> {
    Ok(handle_prove_request(request, state).await)
}

async fn handle_prove_request(
    request: ProveRequest,
    state: &'static Mutex<Option<ServiceState>>,
) -> impl warp::Reply {
    // Check if service is initialized and get preloaded config
    let (circuit_file, zkey_file, device, has_cached_graph) = {
        let state_guard = state.lock().unwrap();
        match state_guard.as_ref() {
            None => {
                let response = ProveResponse {
                    success: false,
                    error: Some("Service not initialized".to_string()),
                };
                return warp::reply::json(&response);
            }
            Some(s) => {
                // Use preloaded values from config, or fall back to request values, or defaults
                let circuit = request.circuit_file
                    .or_else(|| s.circuit_file.as_ref().map(|p| p.to_string_lossy().to_string()))
                    .unwrap_or_else(|| "./circuit.bin".to_string());
                
                let zkey = request.zkey_file
                    .or_else(|| s.zkey_file.as_ref().map(|p| p.to_string_lossy().to_string()))
                    .unwrap_or_else(|| "./circuit_final.zkey".to_string());
                
                let dev = request.device
                    .unwrap_or_else(|| s.device.clone());
                
                let has_graph = s.circuit_graph_data.is_some();
                
                (circuit, zkey, dev, has_graph)
            }
        }
    };
    
    let total_start = std::time::Instant::now();

    let start = std::time::Instant::now();
    let proof_output = request.proof_output.unwrap_or_else(|| "proof.json".to_string());
    let public_output = request.public_output.unwrap_or_else(|| "public.json".to_string());
    
    
    // Step 0: Load CUDA backend early for full GPU acceleration
    crate::try_load_and_set_backend_device(&device);
    println!("Backend loaded successfully in {:?}", start.elapsed());
    
    // Step 1: Calculate witness in memory using the efficient approach
    let witness_start = std::time::Instant::now();
    let witness_result = if has_cached_graph && request.circuit_file.is_none() {
        // Use cached graph_data (no disk I/O!)
        let state_guard = state.lock().unwrap();
        let graph_data = state_guard.as_ref().unwrap().circuit_graph_data.as_ref().unwrap();
        
        match crate::calc_witness_from_cached_graph(graph_data, &request.input_file) {
            Ok(result) => result,
            Err(e) => {
                let response = ProveResponse {
                    success: false,
                    error: Some(format!("Witness calculation failed: {}", e)),
                };
                return warp::reply::json(&response);
            }
        }
    } else {
        // Fall back to reading from file (if custom circuit provided or not cached)
        match crate::calc_witness_from_files(&circuit_file, &request.input_file) {
            Ok(result) => result,
            Err(e) => {
                let response = ProveResponse {
                    success: false,
                    error: Some(format!("Witness calculation failed: {}", e)),
                };
                return warp::reply::json(&response);
            }
        }
    };
    let witness_time = witness_start.elapsed().as_secs_f64() * 1000.0;
    println!("Witness calculation took: {:?}", witness_time);

    // Step 2: Prove directly from witness data in memory
    let proof_start = std::time::Instant::now();
    
    // Get the global cache manager
    let global_state = match get_service_state() {
        Ok(state) => state,
        Err(e) => {
            let response = ProveResponse {
                success: false,
                error: Some(format!("Service state error: {}", e)),
            };
            return warp::reply::json(&response);
        }
    };
    
    let mut state_guard = global_state.lock().unwrap();
    let service_state = match state_guard.as_mut() {
        Some(state) => state,
        None => {
            let response = ProveResponse {
                success: false,
                error: Some("Service not initialized".to_string()),
            };
            return warp::reply::json(&response);
        }
    };
    
    match crate::groth16_prove_from_witness_data(
        &witness_result.witness_data,
        &zkey_file,
        &proof_output,  // Custom proof output file
        &public_output, // Custom public output file
        &device,
        &mut service_state.cache_manager,
    ) {
        Ok(_) => {
            let response = ProveResponse {
                success: true,
                error: None,
            };

            let proof_time = proof_start.elapsed().as_secs_f64() * 1000.0;
            println!("Proof generation took: {:?}", proof_time);
            let total_time = total_start.elapsed().as_secs_f64() * 1000.0;
            println!("Total time took: {:?}", total_time);
        
            warp::reply::json(&response)
        }
        Err(e) => {
            let response = ProveResponse {
                success: false,
                error: Some(format!("Proof generation failed: {}", e)),
            };
            return warp::reply::json(&response);
        }
    }
}

async fn handle_health_check() -> Result<impl warp::Reply, warp::Rejection> {
    Ok(warp::reply::json(&serde_json::json!({
        "status": "healthy",
        "service": "icicle-snark-prove-service"
    })))
}

// Create the HTTP server
pub async fn start_server(port: u16) -> Result<()> {
    let state = get_service_state()?;
    
    let prove = warp::path("prove")
        .and(warp::post())
        .and(warp::body::json())
        .and(warp::any().map(move || state))
        .and_then(handle_prove_request_async);

    let health = warp::path("health")
        .and(warp::get())
        .and_then(handle_health_check);

    let routes = prove.or(health);

    println!("🌐 Starting HTTP server on port {}...", port);
    println!("📡 Endpoints:");
    println!("  POST /prove - Generate proof from inputs");
    println!("  GET  /health - Health check");
    
    warp::serve(routes)
        .run(([0, 0, 0, 0], port))
        .await;

    Ok(())
}

// Create the HTTP server with config
pub async fn start_server_with_config(config: crate::config::ServiceConfig) -> Result<()> {
    let state = get_service_state()?;
    
    let prove = warp::path("prove")
        .and(warp::post())
        .and(warp::body::json())
        .and(warp::any().map(move || state))
        .and_then(handle_prove_request_async);

    let health = warp::path("health")
        .and(warp::get())
        .and_then(handle_health_check);

    let routes = prove.or(health);

    println!("🌐 Starting HTTP server on {}:{}...", config.service.host, config.service.port);
    println!("📡 Endpoints:");
    println!("  POST /prove - Generate proof from inputs");
    println!("  GET  /health - Health check");
    
    // Parse host address
    let host_addr = if config.service.host == "0.0.0.0" {
        [0, 0, 0, 0]
    } else {
        // For simplicity, assume IPv4. In production, you'd want to handle both IPv4 and IPv6
        [127, 0, 0, 1]
    };
    
    warp::serve(routes)
        .run((host_addr, config.service.port))
        .await;

    Ok(())
}
