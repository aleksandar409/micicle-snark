// HTTP service for full prove process
// Pre-loads graph and ZKey data for ultra-fast proving

use std::sync::Arc;
use std::collections::HashMap;
use tokio::sync::RwLock;
use warp::Filter;
use serde::{Deserialize, Serialize};
use anyhow::Result;

use crate::{
    witness_calc::{calc_witness, InputSignalsInfo},
    cache::{ZKeyCache, CacheManager},
    proof_helper::groth16_prove_helper_from_data,
    try_load_and_set_backend_device,
};

/// Request structure for prove endpoint
#[derive(Deserialize)]
pub struct ProveRequest {
    pub inputs: String, // JSON string of inputs
}

/// Response structure for prove endpoint
#[derive(Serialize)]
pub struct ProveResponse {
    pub success: bool,
    pub proof: Option<String>, // JSON string of proof
    pub public_inputs: Option<String>, // JSON string of public inputs
    pub error: Option<String>,
    pub processing_time_ms: u64,
}

/// Service state containing pre-loaded data
pub struct ProveService {
    // Pre-loaded graph data
    graph_data: (Box<dyn crate::graph::NodesInterface>, Vec<usize>, InputSignalsInfo),
    graph_data_bytes: Vec<u8>,
    
    // Pre-loaded ZKey cache
    zkey_cache: ZKeyCache,
    
    // Service configuration
    device: String,
    is_ready: bool,
}

impl ProveService {
    /// Initialize the service with pre-loaded data
    pub async fn new(
        circuit_file: &str,
        zkey_file: &str,
        device: &str,
    ) -> Result<Self> {
        println!("🚀 Initializing ProveService...");
        
        // 1. Load CUDA backend
        println!("📡 Loading CUDA backend...");
        try_load_and_set_backend_device(device);
        println!("✅ CUDA backend loaded successfully!");
        
        // 2. Load and deserialize graph data
        println!("📊 Loading circuit graph...");
        let start = std::time::Instant::now();
        let graph_data_bytes = std::fs::read(circuit_file)?;
        let graph_data = crate::storage::proto_deserializer::deserialize_witnesscalc_graph_from_bytes(&graph_data_bytes)?;
        println!("✅ Graph loaded in {:?}", start.elapsed());
        
        // 3. Load and deserialize ZKey
        println!("🔑 Loading ZKey...");
        let start = std::time::Instant::now();
        let mut cache_manager = CacheManager::default();
        let zkey_cache = cache_manager.compute(zkey_file)
            .map_err(|e| anyhow::anyhow!("ZKey loading failed: {}", e))?;
        println!("✅ ZKey loaded in {:?}", start.elapsed());
        
        println!("🎉 ProveService initialized successfully!");
        
        Ok(ProveService {
            graph_data,
            graph_data_bytes,
            zkey_cache,
            device: device.to_string(),
            is_ready: true,
        })
    }
    
    /// Process a prove request using pre-loaded data
    pub async fn prove(&self, inputs_json: &str) -> Result<ProveResponse> {
        let start = std::time::Instant::now();
        
        if !self.is_ready {
            return Ok(ProveResponse {
                success: false,
                proof: None,
                public_inputs: None,
                error: Some("Service not ready".to_string()),
                processing_time_ms: 0,
            });
        }
        
        // 1. Calculate witness using pre-loaded graph
        let witness_start = std::time::Instant::now();
        let witness_data = calc_witness(inputs_json, &self.graph_data_bytes)
            .map_err(|e| anyhow::anyhow!("Witness calculation failed: {}", e))?;
        println!("⚡ Witness calculated in {:?}", witness_start.elapsed());
        
        // 2. Generate proof using pre-loaded ZKey
        let proof_start = std::time::Instant::now();
        let (proof_result, public_inputs) = groth16_prove_helper_from_data(
            &witness_data,
            &self.zkey_cache,
        ).map_err(|e| anyhow::anyhow!("Proof generation failed: {}", e))?;
        println!("🔐 Proof generated in {:?}", proof_start.elapsed());
        
        let processing_time = start.elapsed();
        
        // 3. Serialize results
        let proof_json = serde_json::to_string(&proof_result)?;
        let public_json = serde_json::to_string(&public_inputs)?;
        
        Ok(ProveResponse {
            success: true,
            proof: Some(proof_json),
            public_inputs: Some(public_json),
            error: None,
            processing_time_ms: processing_time.as_millis() as u64,
        })
    }
    
    /// Get service status
    pub fn status(&self) -> ServiceStatus {
        ServiceStatus {
            is_ready: self.is_ready,
            device: self.device.clone(),
            graph_loaded: true,
            zkey_loaded: true,
        }
    }
}

/// Service status information
#[derive(Serialize)]
pub struct ServiceStatus {
    pub is_ready: bool,
    pub device: String,
    pub graph_loaded: bool,
    pub zkey_loaded: bool,
}

/// HTTP server implementation
pub struct ProveServer {
    service: Arc<RwLock<ProveService>>,
    port: u16,
}

impl ProveServer {
    pub fn new(service: ProveService, port: u16) -> Self {
        ProveServer {
            service: Arc::new(RwLock::new(service)),
            port,
        }
    }
    
    /// Start the HTTP server
    pub async fn start(self) -> Result<()> {
        let service = self.service.clone();
        
        // Health check endpoint
        let health = warp::path("health")
            .and(warp::get())
            .map(move || {
                let service = service.clone();
                async move {
                    let service = service.read().await;
                    let status = service.status();
                    warp::reply::json(&status)
                }
            });
        
        // Prove endpoint - using a simpler approach
        let prove = warp::path("prove")
            .and(warp::post())
            .and(warp::body::json())
            .and(warp::any().map(move || service.clone()))
            .map(|request: ProveRequest, service: Arc<RwLock<ProveService>>| {
                let service = service.clone();
                async move {
                    let service = service.read().await;
                    match service.prove(&request.inputs).await {
                        Ok((proof, public_inputs)) => {
                            let response = ProveResponse {
                                success: true,
                                proof: Some(serde_json::to_string(&proof).unwrap_or_else(|_| "{}".to_string())),
                                public_inputs: Some(serde_json::to_string(&public_inputs).unwrap_or_else(|_| "[]".to_string())),
                                error: None,
                                processing_time_ms: 0, // We could track this if needed
                            };
                            warp::reply::json(&response)
                        }
                        Err(e) => {
                            let response = ProveResponse {
                                success: false,
                                proof: None,
                                public_inputs: None,
                                error: Some(format!("Proof generation failed: {}", e)),
                                processing_time_ms: 0,
                            };
                            warp::reply::json(&response)
                        }
                    }
                }
            });
        
        // CORS configuration
        let cors = warp::cors()
            .allow_any_origin()
            .allow_headers(vec!["content-type"])
            .allow_methods(vec!["GET", "POST"]);
        
        let routes = health
            .or(prove)
            .with(cors)
            .with(warp::log("prove_service"));
        
        println!("🌐 Starting HTTP server on port {}...", self.port);
        println!("📋 Available endpoints:");
        println!("   GET  /health - Service status");
        println!("   POST /prove  - Generate proof");
        
        warp::serve(routes)
            .run(([0, 0, 0, 0], self.port))
            .await;
        
        Ok(())
    }
}


/// Custom error type for warp
#[derive(Debug)]
pub struct ProveError(anyhow::Error);

impl warp::reject::Reject for ProveError {}

impl From<anyhow::Error> for ProveError {
    fn from(err: anyhow::Error) -> Self {
        ProveError(err)
    }
}

/// Start the prove service
pub async fn start_prove_service(
    circuit_file: &str,
    zkey_file: &str,
    device: &str,
    port: u16,
) -> Result<()> {
    // Initialize service
    let service = ProveService::new(circuit_file, zkey_file, device).await?;
    
    // Start HTTP server
    let server = ProveServer::new(service, port);
    server.start().await?;
    
    Ok(())
}
