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
use crate::graph::{Nodes, VecNodes};
use crate::field::U254;
use crate::witness_calc::InputSignalsInfo;

// Global service state with cache manager and preloaded circuit data
struct ServiceState {
    cache_manager: CacheManager,
    circuit_file: Option<PathBuf>,
    zkey_file: Option<PathBuf>,
    device: String,
    circuit_graph_data: Option<Vec<u8>>, // Cached circuit bytes to avoid disk I/O
    circuit_nodes: Option<(Nodes<U254, VecNodes>, Vec<usize>, InputSignalsInfo)>, // Cached deserialized graph data
}

impl ServiceState {
    pub fn new() -> Self {
        Self {
            cache_manager: CacheManager::default(),
            circuit_file: None,
            zkey_file: None,
            device: "CUDA".to_string(),
            circuit_graph_data: None,
            circuit_nodes: None,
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
            circuit_nodes: None,
        }
    }
}

static SERVICE_STATE: OnceLock<Mutex<Option<ServiceState>>> = OnceLock::new();

// HTTP Request/Response structures
#[derive(Deserialize)]
pub struct ProveRequest {
    pub input_file: String, // Path to input file (required)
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
    
    // Load the backend device ONCE during initialization
    println!("📦 Loading backend device: {}", state.device);
    let device_load_start = std::time::Instant::now();
    crate::try_load_and_set_backend_device(&state.device);
    println!("✅ Backend device loaded: {} in {:?}", state.device, device_load_start.elapsed());
    
    // Preload and cache the zkey if specified in config
    if let Some(ref zkey_path) = state.zkey_file {
        println!("📦 Preloading zkey from: {:?}", zkey_path);
        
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
                                    
                                    // Store the deserialized graph data to avoid deserializing on every request
                                    let (nodes, signals, input_mapping) = crate::storage::proto_deserializer::deserialize_witnesscalc_graph_from_bytes(&graph_data).unwrap();
                                    state.circuit_nodes = Some((nodes, signals, input_mapping));
                                    println!("✅ Deserialized graph data cached for fast access!");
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
    let total_start = std::time::Instant::now();
    let proof_output = request.proof_output.unwrap_or_else(|| "proof.json".to_string());
    let public_output = request.public_output.unwrap_or_else(|| "public.json".to_string());
    
    // Re-activate the device for this request context
    // Note: Backend is already loaded during init, but we need to set it active for this thread
    let device = {
        let state_guard = state.lock().unwrap();
        state_guard.as_ref().unwrap().device.clone()
    };
    let icicle_device = icicle_runtime::Device::new(&device, 0);
    icicle_runtime::set_device(&icicle_device).unwrap();
    
    // Step 1: Calculate witness in memory using cached graph (no disk I/O!)
    let witness_start = std::time::Instant::now();
    
    let witness_scalars = {
        let start = std::time::Instant::now();
        let state_guard = state.lock().unwrap();
        let service_state = match state_guard.as_ref() {
            None => {
                let response = ProveResponse {
                    success: false,
                    error: Some("Service not initialized".to_string()),
                };
                return warp::reply::json(&response);
            }
            Some(s) => s,
        };

        println!("  111     Calculating witness scalars in {:?}", start.elapsed());
        let start = std::time::Instant::now();
        // Validate that circuit graph is preloaded
        let graph_data = match &service_state.circuit_graph_data {
            Some(data) => data,
            None => {
                let response = ProveResponse {
                    success: false,
                    error: Some("Circuit graph not preloaded. Please specify 'circuit' in config file.".to_string()),
                };
                return warp::reply::json(&response);
            }
        };
        println!("  222     Calculating witness scalars in {:?}", start.elapsed());
        // Calculate witness scalars using cached deserialized data (no deserialization needed!)
        match &service_state.circuit_nodes {
            Some((nodes, signals, input_mapping)) => {
                let start = std::time::Instant::now();
                let inputs_json = match std::fs::read_to_string(&request.input_file) {
                    Ok(json) => json,
                    Err(e) => {
                        let response = ProveResponse {
                            success: false,
                            error: Some(format!("Failed to read input file: {}", e)),
                        };
                        return warp::reply::json(&response);
                    }
                };
                println!("  333     Calculating witness scalars in {:?}", start.elapsed());
                match crate::witness_calc::calc_witness_scalars_from_cached_data(nodes, signals, input_mapping, &inputs_json) {
                    Ok(witness_scalars) => witness_scalars,
                    Err(e) => {
                        let response = ProveResponse {
                            success: false,
                            error: Some(format!("Witness calculation failed: {}", e)),
                        };
                        return warp::reply::json(&response);
                    }
                }
            }
            None => {
                // Fallback to deserializing graph data (should not happen if warmup worked)
                match crate::calc_witness_scalars_from_cached_graph(graph_data, &request.input_file) {
                    Ok(witness_scalars) => witness_scalars,
                    Err(e) => {
                        let response = ProveResponse {
                            success: false,
                            error: Some(format!("Witness calculation failed: {}", e)),
                        };
                        return warp::reply::json(&response);
                    }
                }
            }
        }
    };
    
    let witness_time = witness_start.elapsed().as_secs_f64() * 1000.0;
    println!("Witness calculation took: {:?}", witness_time);

    // Step 2: Prove directly from witness data in memory
    let proof_start = std::time::Instant::now();
    
    let mut state_guard = state.lock().unwrap();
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
    
    // Validate zkey is configured
    let zkey_file = match &service_state.zkey_file {
        Some(path) => path.to_string_lossy().to_string(),
        None => {
            let response = ProveResponse {
                success: false,
                error: Some("ZKey file not configured. Please specify 'zkey' in config file.".to_string()),
            };
            return warp::reply::json(&response);
        }
    };
    
    let device = &service_state.device;
    
    match crate::groth16_prove_from_witness_scalars(
        witness_scalars,
        &zkey_file,
        &proof_output,
        &public_output,
        device,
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
