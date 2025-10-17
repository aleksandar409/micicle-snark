use icicle_snark::{config, service};
use std::path::PathBuf;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Parse command line arguments
    let args: Vec<String> = std::env::args().collect();
    
    if args.len() < 2 {
        print_help();
        return Ok(());
    }

    let mut port = None;
    let mut host = None;
    let mut config_file = None;
    let mut generate_config = false;

    let mut i = 1; // Skip program name
    while i < args.len() {
        match args[i].as_str() {
            "--port" => {
                if i + 1 < args.len() {
                    port = args[i + 1].parse().ok();
                    i += 2;
                } else {
                    eprintln!("Error: --port requires a value");
                    return Ok(());
                }
            }
            "--host" => {
                if i + 1 < args.len() {
                    host = Some(args[i + 1].clone());
                    i += 2;
                } else {
                    eprintln!("Error: --host requires a value");
                    return Ok(());
                }
            }
            "--config" => {
                if i + 1 < args.len() {
                    config_file = Some(args[i + 1].clone());
                    i += 2;
                } else {
                    eprintln!("Error: --config requires a value");
                    return Ok(());
                }
            }
            "--generate-config" => {
                generate_config = true;
                i += 1;
            }
            "--help" => {
                print_help();
                return Ok(());
            }
            _ => {
                eprintln!("Unknown argument: {}", args[i]);
                print_help();
                return Ok(());
            }
        }
    }

    if generate_config {
        let config_path = std::path::PathBuf::from("icicle-snark-config.json");
        match config::ServiceConfig::generate_example(&config_path) {
            Ok(_) => {
                println!("✅ Generated example config file: {:?}", config_path);
                println!("Edit the config file and run: icicle-snark-service --config {:?}", config_path);
            }
            Err(e) => {
                eprintln!("❌ Failed to generate config file: {}", e);
            }
        }
        return Ok(());
    }

    // Load configuration
    let config_path = config_file.map(|f| PathBuf::from(f));
    let overrides = config::ConfigOverrides::from_args(port, host);
    
    let config = match config::ServiceConfig::load(config_path, overrides) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("❌ Failed to load config: {}", e);
            return Ok(());
        }
    };
    
    println!("🚀 Starting prove service...");
    println!("Config: {:?}", config);
    
    // Initialize the service with preloading
    match service::initialize_service_with_config(&config).await {
        Ok(_) => {
            println!("✅ Service initialized successfully!");
            println!("🌐 Starting HTTP server on {}:{}...", config.service.host, config.service.port);
            
            // Start the HTTP server
            if let Err(e) = service::start_server_with_config(config).await {
                eprintln!("❌ HTTP server failed: {}", e);
            }
        }
        Err(e) => {
            eprintln!("❌ Service initialization failed: {}", e);
        }
    }

    Ok(())
}

fn print_help() {
    println!("icicle-snark-service - HTTP service for zero-knowledge proof generation

USAGE:
    icicle-snark-service [OPTIONS]

OPTIONS:
    --port <port>          HTTP server port (default: 8080)
    --host <host>          HTTP server host (default: 0.0.0.0)
    --config <path>        Path to config file (JSON, REQUIRED)
    --generate-config      Generate example config file
    --help                 Show this message and exit

EXAMPLES:
    # Generate example config
    icicle-snark-service --generate-config
    
    # Start service with config file (REQUIRED)
    icicle-snark-service --config icicle-snark-config.json
    
    # Override port/host from command line
    icicle-snark-service --config config.json --port 9000 --host 0.0.0.0

CONFIG FILE REQUIREMENTS:
    The config file must specify:
    - service.port and service.host
    - circuit.file (path to circuit.bin)
    - zkey.file (path to circuit_final.zkey)
    - device.type (CUDA or CPU)
    - circuit.sample_input (optional, for cache warmup)

HTTP API:
    POST /prove
    Request body (JSON):
      {{
        \"input_file\": \"./input.json\",
        \"proof_output\": \"./proof.json\",
        \"public_output\": \"./public.json\"
      }}
    
    Fields:
      - input_file: Path to input JSON file (REQUIRED)
      - proof_output: Path to save proof (Optional, default: proof.json)
      - public_output: Path to save public signals (Optional, default: public.json)

    GET /health
    Returns: {{\"status\": \"healthy\"}}
");
}