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
    calc_witness_from_files, groth16_prove_from_witness_data,
    CacheManager
};

// Global service state (minimal - just for initialization)
struct ServiceState {}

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
        Self {}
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

    let total_start = std::time::Instant::now();
    
    // Step 0: Load CUDA backend early for full GPU acceleration
    crate::try_load_and_set_backend_device(&device);
    
    // Step 1: Calculate witness in memory using the efficient approach
    let witness_start = std::time::Instant::now();
    let witness_result = match crate::calc_witness_from_files(&circuit_file, &inputs) {
        Ok(result) => result,
        Err(e) => {
            return Err(warp::reject::custom(ServiceError::WitnessError(format!("Witness calculation failed: {}", e))));
        }
    };
    let witness_time = witness_start.elapsed().as_secs_f64() * 1000.0;
    
    // Step 2: Prove directly from witness data in memory
    let proof_start = std::time::Instant::now();
    let mut cache_manager = CacheManager::default();
    match crate::groth16_prove_from_witness_data(
        &witness_result.witness_data,
        &zkey_file,
        "temp_proof.json",  // Temporary proof file
        "temp_public.json", // Temporary public file
        &device,
        &mut cache_manager,
    ) {
        Ok(_) => {
            // Read the generated proof and public files
            let proof_content = std::fs::read_to_string("temp_proof.json")
                .map_err(|e| warp::reject::custom(ServiceError::FileError(format!("Failed to read proof file: {}", e))))?;
            let public_content = std::fs::read_to_string("temp_public.json")
                .map_err(|e| warp::reject::custom(ServiceError::FileError(format!("Failed to read public file: {}", e))))?;
            
            // Clean up temporary files
            let _ = std::fs::remove_file("temp_proof.json");
            let _ = std::fs::remove_file("temp_public.json");
            
            let proof_time = proof_start.elapsed().as_secs_f64() * 1000.0;
            let total_time = total_start.elapsed().as_secs_f64() * 1000.0;

            // Parse JSON content
            let proof_json: serde_json::Value = serde_json::from_str(&proof_content)
                .map_err(|e| warp::reject::custom(ServiceError::SerializationError(format!("Failed to parse proof JSON: {}", e))))?;
            let public_inputs_json: serde_json::Value = serde_json::from_str(&public_content)
                .map_err(|e| warp::reject::custom(ServiceError::SerializationError(format!("Failed to parse public JSON: {}", e))))?;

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
        Err(e) => {
            return Err(warp::reject::custom(ServiceError::ProofError(format!("Proof generation failed: {}", e))));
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
