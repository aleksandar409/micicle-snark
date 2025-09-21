use std::sync::{Arc, Mutex, OnceLock};
use std::collections::HashMap;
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
    calc_witness, groth16_prove_helper_from_data, try_load_and_set_backend_device,
    CacheManager, ZKeyCache
};
use crate::graph::{Nodes, VecNodes};
use crate::witness_calc::InputSignalsInfo;

// Global service state (minimal - just for initialization)
struct ServiceState {
    initialized: bool,
}

static SERVICE_STATE: OnceLock<Mutex<Option<ServiceState>>> = OnceLock::new();

// HTTP Request/Response structures
#[derive(Deserialize)]
pub struct ProveRequest {
    pub inputs: Option<String>, // JSON string of inputs
    pub input_file: Option<String>, // Path to input file
    pub circuit_file: Option<String>, // Path to circuit file
    pub zkey_file: Option<String>, // Path to zkey file
    pub device: Option<String>, // Device type (CUDA/CPU)
}

#[derive(Serialize)]
pub struct ProveResponse {
    pub success: bool,
    pub proof: Option<Vec<String>>,
    pub public_inputs: Option<Vec<String>>,
    pub error: Option<String>,
    pub timing: Option<TimingInfo>,
}

#[derive(Serialize)]
pub struct TimingInfo {
    pub witness_calculation_ms: f64,
    pub proof_generation_ms: f64,
    pub total_ms: f64,
}

impl ServiceState {
    pub fn new() -> Self {
        Self {
            initialized: true,
        }
    }


}

// Initialize the service
pub async fn initialize_service() -> Result<()> {
    let state = ServiceState::new();
    
    let global_state = SERVICE_STATE.get_or_init(|| Mutex::new(None));
    let mut state_guard = global_state.lock().unwrap();
    *state_guard = Some(state);
    
    Ok(())
}

// Get the service state
fn get_service_state() -> Result<&'static Mutex<Option<ServiceState>>> {
    SERVICE_STATE.get()
        .ok_or_else(|| anyhow::anyhow!("Service not initialized"))
}

// HTTP handlers
async fn handle_prove_request(
    request: ProveRequest,
    state: &'static Mutex<Option<ServiceState>>,
) -> Result<impl warp::Reply, warp::Rejection> {
    // Check if service is initialized
    {
        let state_guard = state.lock().unwrap();
        if state_guard.is_none() {
            return Err(warp::reject::custom(ServiceError::NotInitialized));
        }
    }
    
    // Get file paths and device from request with defaults
    let circuit_file = request.circuit_file.unwrap_or_else(|| "./circuit.bin".to_string());
    let zkey_file = request.zkey_file.unwrap_or_else(|| "./circuit_final.zkey".to_string());
    let device = request.device.unwrap_or_else(|| "CUDA".to_string());
    
    // Load CUDA backend and set device
    crate::try_load_and_set_backend_device(&device);

    // Determine input source and get inputs
    let inputs = match (&request.inputs, &request.input_file) {
        (Some(inputs), None) => inputs.clone(),
        (None, Some(input_file)) => {
            std::fs::read_to_string(input_file)
                .map_err(|e| warp::reject::custom(ServiceError::FileError(format!("Failed to read input file: {}", e))))?
        },
        (Some(_), Some(_)) => {
            return Err(warp::reject::custom(ServiceError::ValidationError("Cannot specify both 'inputs' and 'input_file'".to_string())));
        },
        (None, None) => {
            return Err(warp::reject::custom(ServiceError::ValidationError("Must specify either 'inputs' or 'input_file'".to_string())));
        }
    };

    // Load circuit graph data on-demand
    let graph_data = std::fs::read(&circuit_file)
        .map_err(|e| warp::reject::custom(ServiceError::FileError(format!("Failed to read circuit file: {}", e))))?;
    
    // Calculate witness using graph data
    let witness_start = std::time::Instant::now();
    let witness_data = calc_witness(&inputs, &graph_data)
        .map_err(|e| warp::reject::custom(ServiceError::WitnessError(e.to_string())))?;
    let witness_time = witness_start.elapsed().as_secs_f64() * 1000.0;
    
    // Load ZKey data on-demand
    let mut cache_manager = CacheManager::default();
    let zkey_cache = cache_manager.compute(&zkey_file)
        .map_err(|e| warp::reject::custom(ServiceError::ZKeyError(format!("ZKey loading failed: {}", e))))?;
    
    // Generate proof using ZKey data
    let proof_start = std::time::Instant::now();
    let (proof_result, public_inputs) = groth16_prove_helper_from_data(
        &witness_data,
        &zkey_cache,
    ).map_err(|e| warp::reject::custom(ServiceError::ProofError(e.to_string())))?;
    let proof_time = proof_start.elapsed().as_secs_f64() * 1000.0;
    
    let total_time = witness_start.elapsed().as_secs_f64() * 1000.0;

    // Convert proof to JSON format
    let proof_json = serde_json::to_value(proof_result)
        .map_err(|e| warp::reject::custom(ServiceError::SerializationError(e.to_string())))?;
    let public_inputs_json = serde_json::to_value(public_inputs)
        .map_err(|e| warp::reject::custom(ServiceError::SerializationError(e.to_string())))?;

    let response = ProveResponse {
        success: true,
        proof: Some(proof_json.as_array().unwrap().iter().map(|v| v.to_string()).collect()),
        public_inputs: Some(public_inputs_json.as_array().unwrap().iter().map(|v| v.to_string()).collect()),
        error: None,
        timing: Some(TimingInfo {
            witness_calculation_ms: witness_time,
            proof_generation_ms: proof_time,
            total_ms: total_time,
        }),
    };

    Ok(warp::reply::json(&response))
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
        .and_then(handle_prove_request);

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
        .and_then(handle_prove_request);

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
