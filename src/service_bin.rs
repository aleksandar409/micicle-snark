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
    --config <path>        Path to config file (JSON)
    --generate-config      Generate example config file
    --help                 Show this message and exit

EXAMPLES:
    # Start service with config file (only port required)
    icicle-snark-service --config simple-config.json
    
    # Start service with command line arguments
    icicle-snark-service --port 8109 --host 127.0.0.1
    
    # Generate example config
    icicle-snark-service --generate-config

NOTE:
    Circuit file, zkey file, and device are specified in each HTTP request.
    Default values are used if not provided in the request:
    - circuit_file: './circuit.bin'
    - zkey_file: './circuit_final.zkey'
    - device: 'CUDA'
");
}