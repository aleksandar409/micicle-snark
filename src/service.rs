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
}

impl warp::reject::Reject for ServiceError {}

use crate::{
    calc_witness, groth16_prove_helper_from_data, try_load_and_set_backend_device,
    CacheManager, ZKeyCache
};
use crate::graph::{Nodes, VecNodes};
use crate::witness_calc::InputSignalsInfo;

// Global service state
struct ServiceState {
    // Cached circuit data
    circuit_file: String,
    graph_data: Vec<u8>,
    nodes: Option<Nodes<crate::field::U254, VecNodes>>,
    witness_signals: Option<Vec<usize>>,
    input_mapping: Option<InputSignalsInfo>,
    
    // Cached ZKey data
    zkey_file: String,
    zkey_cache: Option<Arc<ZKeyCache>>,
    
    // Device configuration
    device: String,
}

static SERVICE_STATE: OnceLock<Mutex<Option<ServiceState>>> = OnceLock::new();

// HTTP Request/Response structures
#[derive(Deserialize)]
pub struct ProveRequest {
    pub inputs: Option<String>, // JSON string of inputs
    pub input_file: Option<String>, // Path to input file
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
    pub fn new(circuit_file: String, zkey_file: String, device: String) -> Self {
        Self {
            circuit_file,
            graph_data: Vec::new(),
            nodes: None,
            witness_signals: None,
            input_mapping: None,
            zkey_file,
            zkey_cache: None,
            device,
        }
    }

    pub async fn initialize(&mut self) -> Result<()> {
        println!("🚀 Initializing prove service...");
        
        // Load CUDA backend
        println!("Loading CUDA backend...");
        try_load_and_set_backend_device(&self.device);
        println!("✅ CUDA backend loaded successfully!");

        // Load and cache circuit graph data
        println!("Loading circuit graph data...");
        self.graph_data = std::fs::read(&self.circuit_file)?;
        println!("✅ Circuit graph data loaded: {} bytes", self.graph_data.len());

        // Load and cache ZKey data
        println!("Loading ZKey data...");
        let mut cache_manager = CacheManager::default();
        self.zkey_cache = Some(Arc::new(cache_manager.compute(&self.zkey_file).map_err(|e| anyhow::anyhow!("ZKey loading failed: {}", e))?));
        println!("✅ ZKey data loaded and cached!");

        println!("🎉 Service initialization completed successfully!");
        Ok(())
    }

    pub async fn prove(&self, inputs: &str) -> Result<ProveResponse> {
        let start = std::time::Instant::now();
        
        // Calculate witness using cached graph data
        let witness_start = std::time::Instant::now();
        let witness_data = calc_witness(inputs, &self.graph_data).map_err(|e| anyhow::anyhow!("Witness calculation failed: {}", e))?;
        let witness_time = witness_start.elapsed().as_secs_f64() * 1000.0;
        
        // Generate proof using cached ZKey data
        let proof_start = std::time::Instant::now();
        let (proof_result, public_inputs) = groth16_prove_helper_from_data(
            &witness_data,
            self.zkey_cache.as_ref().unwrap(),
        ).map_err(|e| anyhow::anyhow!("Proof generation failed: {}", e))?;
        let proof_time = proof_start.elapsed().as_secs_f64() * 1000.0;
        
        let total_time = start.elapsed().as_secs_f64() * 1000.0;

        // Convert proof to JSON format
        let proof_json = serde_json::to_value(proof_result)?;
        let public_inputs_json = serde_json::to_value(public_inputs)?;

        Ok(ProveResponse {
            success: true,
            proof: Some(proof_json.as_array().unwrap().iter().map(|v| v.to_string()).collect()),
            public_inputs: Some(public_inputs_json.as_array().unwrap().iter().map(|v| v.to_string()).collect()),
            error: None,
            timing: Some(TimingInfo {
                witness_calculation_ms: witness_time,
                proof_generation_ms: proof_time,
                total_ms: total_time,
            }),
        })
    }
}

// Initialize the service
pub async fn initialize_service(circuit_file: String, zkey_file: String, device: String) -> Result<()> {
    let mut state = ServiceState::new(circuit_file, zkey_file, device);
    state.initialize().await?;
    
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
    // Get the service state without holding the lock across await
    let (graph_data, zkey_cache, device) = {
        let state_guard = state.lock().unwrap();
        let service_state = state_guard.as_ref()
            .ok_or_else(|| warp::reject::custom(ServiceError::NotInitialized))?;
        (service_state.graph_data.clone(), service_state.zkey_cache.as_ref().unwrap().clone(), service_state.device.clone())
    };
    
    // Set the CUDA device for this thread (but don't reload the backend)
    if device != "CPU" {
        let device_obj = icicle_runtime::Device::new(&device, 0);
        if let Err(e) = icicle_runtime::set_device(&device_obj) {
            eprintln!("Warning: Failed to set CUDA device: {}", e);
        }
    }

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

    // Calculate witness using cached graph data
    let witness_start = std::time::Instant::now();
    let witness_data = calc_witness(&inputs, &graph_data)
        .map_err(|e| warp::reject::custom(ServiceError::WitnessError(e.to_string())))?;
    let witness_time = witness_start.elapsed().as_secs_f64() * 1000.0;
    
    // Generate proof using cached ZKey data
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
