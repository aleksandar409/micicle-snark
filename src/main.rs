use icicle_snark::{groth16_prove, groth16_verify, CacheManager, calc_witness_from_files, calc_witness, groth16_prove_from_witness_data, try_load_and_set_backend_device, service, config};
use std::io::{self, BufRead, Write};

enum ProofSystem {
    Groth16,
}

enum Command {
    Prove {
        system: ProofSystem,
        witness: String,
        zkey: String,
        proof: String,
        public: String,
        device: String,
    },
    Verify {
        system: ProofSystem,
        proof: String,
        public: String,
        vk: String,
    },
    CalcWitness {
        circuit: String,
        inputs: String,
        output: String,
    },
    ProveFromCircuit {
        system: ProofSystem,
        circuit: String,
        inputs: String,
        zkey: String,
        proof: String,
        public: String,
        device: String,
    },
    Service {
        circuit: Option<String>,
        zkey: Option<String>,
        device: Option<String>,
        port: Option<u16>,
        host: Option<String>,
        config_file: Option<String>,
    },
    GenerateConfig,
}

impl Command {
    fn print_help() {
        println!(
            "Available commands:\n\n\
            prove [OPTIONS]     Generate a proof\n\
            --system <system>   Set the proof system (default: Groth16)\n\
            --witness <path>    Path to the witness file\n\
            --zkey <path>       Path to the zkey file\n\
            --proof <path>      Path to the proof output file\n\
            --public <path>     Path to the public output file\n\
            --device <device>   Set the computation device (default: CUDA)\n\n\
            verify [OPTIONS]    Verify a proof\n\
            --system <system>   Set the proof system (default: Groth16)\n\
            --proof <path>      Path to the proof file\n\
            --public <path>     Path to the public file\n\
            --vk <path>         Path to the verification key file\n\n\
            calc-witness [OPTIONS]  Calculate witness from circuit and inputs\n\
            --circuit <path>    Path to the circuit file (.bin)\n\
            --inputs <path>     Path to the inputs file (.json)\n\
            --output <path>     Path to the witness output file (.wtns)\n\n\
            prove-from-circuit [OPTIONS]  Calculate witness and prove in one step\n\
            --system <system>   Set the proof system (default: Groth16)\n\
            --circuit <path>    Path to the circuit file (.bin)\n\
            --inputs <path>     Path to the inputs file (.json)\n\
            --zkey <path>       Path to the zkey file\n\
            --proof <path>      Path to the proof output file\n\
            --public <path>     Path to the public output file\n\
            --device <device>   Set the computation device (default: CUDA)\n\n\
            service [OPTIONS]   Start HTTP service for proof generation\n\
            --circuit <path>    Path to the circuit file (.bin)\n\
            --zkey <path>       Path to the zkey file\n\
            --device <device>   Set the computation device (default: CUDA)\n\
            --port <port>       HTTP server port (default: 8080)\n\
            --host <host>       HTTP server host (default: 0.0.0.0)\n\
            --config <path>     Path to config file (JSON)\n\
            --generate-config   Generate example config file\n\n\
            --help              Show this message and exit"
        );
    }
    fn parse_command(command: &str) -> Option<Self> {
        let mut parts = command.split_whitespace();
        let command_type = parts.next()?;
        let mut proof_system = ProofSystem::Groth16;

        match command_type {
            "prove" => {
                let mut witness = "witness.wtns".to_string();
                let mut zkey = "circuit_final.zkey".to_string();
                let mut proof = "proof.json".to_string();
                let mut public = "public.json".to_string();
                let mut device = "CUDA".to_string();

                while let Some(arg) = parts.next() {
                    match arg {
                        "--system" => {
                            if let Some(val) = parts.next() {
                                proof_system = match val.to_lowercase().as_str() {
                                    "groth16" => ProofSystem::Groth16,
                                    _ => {
                                        eprintln!("Unknown proof system: {}", val);
                                        return None;
                                    }
                                };
                            }
                        }
                        "--witness" => witness = parts.next()?.to_string(),
                        "--zkey" => zkey = parts.next()?.to_string(),
                        "--proof" => proof = parts.next()?.to_string(),
                        "--public" => public = parts.next()?.to_string(),
                        "--device" => device = parts.next()?.to_string(),
                        _ => Command::print_help(),
                    }
                }

                Some(Command::Prove {
                    system: proof_system,
                    witness,
                    zkey,
                    proof,
                    public,
                    device,
                })
            }
            "verify" => {
                let mut proof = "proof.json".to_string();
                let mut public = "public.json".to_string();
                let mut vk = "verification_key.json".to_string();
                let mut system = ProofSystem::Groth16;

                while let Some(arg) = parts.next() {
                    match arg {
                        "--system" => {
                            if let Some(val) = parts.next() {
                                system = match val.to_lowercase().as_str() {
                                    "groth16" => ProofSystem::Groth16,
                                    _ => {
                                        eprintln!("Unknown proof system: {}", val);
                                        return None;
                                    }
                                };
                            }
                        }
                        "--proof" => proof = parts.next()?.to_string(),
                        "--public" => public = parts.next()?.to_string(),
                        "--vk" => vk = parts.next()?.to_string(),
                        _ => Command::print_help(),
                    }
                }

                Some(Command::Verify {
                    system,
                    proof,
                    public,
                    vk,
                })
            }
            "calc-witness" => {
                let mut circuit = "circuit.bin".to_string();
                let mut inputs = "inputs.json".to_string();
                let mut output = "witness.wtns".to_string();

                while let Some(arg) = parts.next() {
                    match arg {
                        "--circuit" => circuit = parts.next()?.to_string(),
                        "--inputs" => inputs = parts.next()?.to_string(),
                        "--output" => output = parts.next()?.to_string(),
                        _ => Command::print_help(),
                    }
                }

                Some(Command::CalcWitness {
                    circuit,
                    inputs,
                    output,
                })
            }
            "prove-from-circuit" => {
                let mut circuit = "circuit.bin".to_string();
                let mut inputs = "inputs.json".to_string();
                let mut zkey = "circuit_final.zkey".to_string();
                let mut proof = "proof.json".to_string();
                let mut public = "public.json".to_string();
                let mut device = "CUDA".to_string();
                let mut proof_system = ProofSystem::Groth16;

                while let Some(arg) = parts.next() {
                    match arg {
                        "--system" => {
                            if let Some(val) = parts.next() {
                                proof_system = match val.to_lowercase().as_str() {
                                    "groth16" => ProofSystem::Groth16,
                                    _ => {
                                        eprintln!("Unknown proof system: {}", val);
                                        return None;
                                    }
                                };
                            }
                        }
                        "--circuit" => circuit = parts.next()?.to_string(),
                        "--inputs" => inputs = parts.next()?.to_string(),
                        "--zkey" => zkey = parts.next()?.to_string(),
                        "--proof" => proof = parts.next()?.to_string(),
                        "--public" => public = parts.next()?.to_string(),
                        "--device" => device = parts.next()?.to_string(),
                        _ => Command::print_help(),
                    }
                }

                Some(Command::ProveFromCircuit {
                    system: proof_system,
                    circuit,
                    inputs,
                    zkey,
                    proof,
                    public,
                    device,
                })
            }
            "service" => {
                let mut circuit = None;
                let mut zkey = None;
                let mut device = None;
                let mut port = None;
                let mut host = None;
                let mut config_file = None;
                let mut generate_config = false;

                while let Some(arg) = parts.next() {
                    match arg {
                        "--circuit" => circuit = Some(parts.next()?.to_string()),
                        "--zkey" => zkey = Some(parts.next()?.to_string()),
                        "--device" => device = Some(parts.next()?.to_string()),
                        "--port" => {
                            if let Some(val) = parts.next() {
                                port = val.parse().ok();
                            }
                        }
                        "--host" => host = Some(parts.next()?.to_string()),
                        "--config" => config_file = Some(parts.next()?.to_string()),
                        "--generate-config" => generate_config = true,
                        _ => Command::print_help(),
                    }
                }

                if generate_config {
                    Some(Command::GenerateConfig)
                } else {
                    Some(Command::Service {
                        circuit,
                        zkey,
                        device,
                        port,
                        host,
                        config_file,
                    })
                }
            }
            _ => None,
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Check if we have command line arguments for service mode
    let args: Vec<String> = std::env::args().collect();
    if args.len() > 1 && args[1] == "service" {
        // Run service mode directly without CLI
        return run_service_mode(args).await;
    }

    // Otherwise run in CLI mode
    let mut input = String::new();
    let stdin = io::stdin();
    let mut handle = stdin.lock();
    let mut cache_manager = CacheManager::default();

    loop {
        print!("> ");
        io::stdout().flush()?;
        input.clear();
        handle.read_line(&mut input)?;

        let command = input.trim();

        if command.is_empty() {
            println!("COMMAND_EMPTY");
            println!("COMMAND_COMPLETED");
            continue;
        }

        if command.eq_ignore_ascii_case("exit") {
            println!("COMMAND_EXIT");
            println!("COMMAND_COMPLETED");
            break;
        }

        match Command::parse_command(command) {
            Some(Command::Prove {
                system,
                witness,
                zkey,
                proof,
                public,
                device,
            }) => {
                match system {
                    ProofSystem::Groth16 => groth16_prove(
                        &witness,
                        &zkey,
                        &proof,
                        &public,
                        &device,
                        &mut cache_manager,
                    )
                    .unwrap(),
                }
                println!("COMMAND_COMPLETED");
            }
            Some(Command::Verify { system, proof, public, vk }) => {
                match system {
                    ProofSystem::Groth16 => groth16_verify(
                        &proof,
                        &public,
                        &vk,
                    )
                    .unwrap(),
                }
                println!("COMMAND_COMPLETED");
            }
            Some(Command::CalcWitness { circuit, inputs, output }) => {
                println!("Calculating witness...");
                println!("Circuit: {}", circuit);
                println!("Inputs: {}", inputs);
                println!("Output: {}", output);
                
                match calc_witness_from_files(&circuit, &inputs) {
                    Ok(result) => {
                        // Save witness data to file
                        std::fs::write(&output, &result.witness_data)
                            .expect("Failed to write witness file");
                        
                        println!("Witness calculation completed successfully!");
                        println!("Witness data size: {} bytes", result.witness_data.len());
                        println!("Witness saved to: {}", output);
                    }
                    Err(e) => {
                        eprintln!("Witness calculation failed: {}", e);
                    }
                }
                println!("COMMAND_COMPLETED");
            }
            Some(Command::ProveFromCircuit { 
                system, 
                circuit, 
                inputs, 
                zkey, 
                proof, 
                public, 
                device 
            }) => {
                println!("Calculating witness and generating proof...");
                let total_start = std::time::Instant::now();
                
                // Step 0: Load CUDA backend early for full GPU acceleration
                println!("Loading {} backend for full GPU acceleration...", device);
                try_load_and_set_backend_device(&device);
                println!("Backend loaded successfully!");
                
                // Step 1: Calculate witness in memory
                let witness_result = match calc_witness_from_files(&circuit, &inputs) {
                    Ok(result) => result,
                    Err(e) => {
                        eprintln!("Witness calculation failed: {}", e);
                        println!("COMMAND_COMPLETED");
                        continue;
                    }
                };
                
                println!("Witness calculation completed! Size: {} bytes", witness_result.witness_data.len());
                
                // Step 2: Prove directly from witness data in memory
                match system {
                    ProofSystem::Groth16 => {
                        match groth16_prove_from_witness_data(
                            &witness_result.witness_data,
                            &zkey,
                            &proof,
                            &public,
                            &device,
                            &mut cache_manager,
                        ) {
                            Ok(_) => {
                                println!("Proof generation completed successfully!");
                                println!("Proof saved to: {}", proof);
                                println!("Public inputs saved to: {}", public);
                            }
                            Err(e) => {
                                eprintln!("Proof generation failed: {}", e);
                            }
                        }
                    }
                }
                println!("Total time: {:?}", total_start.elapsed());
                println!("COMMAND_COMPLETED");
            }
            Some(Command::Service { circuit, zkey, device, port, host, config_file }) => {
                // Load configuration
                let config_path = config_file.map(|f| std::path::PathBuf::from(f));
                let overrides = config::ConfigOverrides::from_args(
                    port,
                    host,
                    circuit.map(|c| std::path::PathBuf::from(c)),
                    zkey.map(|z| std::path::PathBuf::from(z)),
                    device,
                );
                
                let config = match config::ServiceConfig::load(config_path, overrides) {
                    Ok(cfg) => cfg,
                    Err(e) => {
                        eprintln!("❌ Failed to load config: {}", e);
                        println!("COMMAND_COMPLETED");
                        continue;
                    }
                };
                
                println!("🚀 Starting prove service...");
                println!("Config: {:?}", config);
                
                // Initialize the service
                match service::initialize_service(
                    config.circuit.file.to_string_lossy().to_string(),
                    config.zkey.file.to_string_lossy().to_string(),
                    config.device.r#type.clone(),
                ).await {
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
                println!("COMMAND_COMPLETED");
            }
            Some(Command::GenerateConfig) => {
                let config_path = std::path::PathBuf::from("icicle-snark-config.json");
                match config::ServiceConfig::generate_example(&config_path) {
                    Ok(_) => {
                        println!("✅ Generated example config file: {:?}", config_path);
                        println!("Edit the config file and run: service --config {:?}", config_path);
                    }
                    Err(e) => {
                        eprintln!("❌ Failed to generate config file: {}", e);
                    }
                }
                println!("COMMAND_COMPLETED");
            }
            None => Command::print_help(),
        }
    }

    println!("Exiting CLI worker...");
    Ok(())
}

async fn run_service_mode(args: Vec<String>) -> Result<(), Box<dyn std::error::Error>> {
    // Parse command line arguments for service mode
    let mut circuit = None;
    let mut zkey = None;
    let mut device = None;
    let mut port = None;
    let mut host = None;
    let mut config_file = None;
    let mut generate_config = false;

    let mut i = 2; // Skip "service" command
    while i < args.len() {
        match args[i].as_str() {
            "--circuit" => {
                if i + 1 < args.len() {
                    circuit = Some(args[i + 1].clone());
                    i += 2;
                } else {
                    eprintln!("Error: --circuit requires a value");
                    return Ok(());
                }
            }
            "--zkey" => {
                if i + 1 < args.len() {
                    zkey = Some(args[i + 1].clone());
                    i += 2;
                } else {
                    eprintln!("Error: --zkey requires a value");
                    return Ok(());
                }
            }
            "--device" => {
                if i + 1 < args.len() {
                    device = Some(args[i + 1].clone());
                    i += 2;
                } else {
                    eprintln!("Error: --device requires a value");
                    return Ok(());
                }
            }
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
                Command::print_help();
                return Ok(());
            }
            _ => {
                eprintln!("Unknown argument: {}", args[i]);
                Command::print_help();
                return Ok(());
            }
        }
    }

    if generate_config {
        let config_path = std::path::PathBuf::from("icicle-snark-config.json");
        match config::ServiceConfig::generate_example(&config_path) {
            Ok(_) => {
                println!("✅ Generated example config file: {:?}", config_path);
                println!("Edit the config file and run: service --config {:?}", config_path);
            }
            Err(e) => {
                eprintln!("❌ Failed to generate config file: {}", e);
            }
        }
        return Ok(());
    }

    // Load configuration
    let config_path = config_file.map(|f| std::path::PathBuf::from(f));
    let overrides = config::ConfigOverrides::from_args(
        port,
        host,
        circuit.map(|c| std::path::PathBuf::from(c)),
        zkey.map(|z| std::path::PathBuf::from(z)),
        device,
    );
    
    let config = match config::ServiceConfig::load(config_path, overrides) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("❌ Failed to load config: {}", e);
            return Ok(());
        }
    };
    
    println!("🚀 Starting prove service...");
    println!("Config: {:?}", config);
    
    // Initialize the service
    match service::initialize_service(
        config.circuit.file.to_string_lossy().to_string(),
        config.zkey.file.to_string_lossy().to_string(),
        config.device.r#type.clone(),
    ).await {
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
