use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ServiceConfig {
    pub service: ServiceSettings,
    pub circuit: CircuitSettings,
    pub zkey: ZKeySettings,
    pub device: DeviceSettings,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ServiceSettings {
    pub port: u16,
    pub host: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct CircuitSettings {
    pub file: PathBuf,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ZKeySettings {
    pub file: PathBuf,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct DeviceSettings {
    pub r#type: String,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            service: ServiceSettings {
                port: 8080,
                host: "0.0.0.0".to_string(),
            },
            circuit: CircuitSettings {
                file: PathBuf::from("./circuit.bin"),
            },
            zkey: ZKeySettings {
                file: PathBuf::from("./circuit_final.zkey"),
            },
            device: DeviceSettings {
                r#type: "CUDA".to_string(),
            },
        }
    }
}

impl ServiceConfig {
    /// Load config from file, with command-line overrides
    pub fn load(config_file: Option<PathBuf>, overrides: ConfigOverrides) -> Result<Self, Box<dyn std::error::Error>> {
        let mut config = if let Some(config_path) = config_file {
            if config_path.exists() {
                let content = std::fs::read_to_string(&config_path)?;
                serde_json::from_str(&content)?
            } else {
                println!("⚠️  Config file not found: {:?}, using defaults", config_path);
                Self::default()
            }
        } else {
            Self::default()
        };

        // Apply command-line overrides
        if let Some(port) = overrides.port {
            config.service.port = port;
        }
        if let Some(host) = overrides.host {
            config.service.host = host;
        }
        if let Some(circuit_file) = overrides.circuit_file {
            config.circuit.file = circuit_file;
        }
        if let Some(zkey_file) = overrides.zkey_file {
            config.zkey.file = zkey_file;
        }
        if let Some(device_type) = overrides.device_type {
            config.device.r#type = device_type;
        }

        Ok(config)
    }

    /// Save config to file
    pub fn save(&self, config_path: &PathBuf) -> Result<(), Box<dyn std::error::Error>> {
        let content = serde_json::to_string_pretty(self)?;
        std::fs::write(config_path, content)?;
        Ok(())
    }

    /// Generate example config file
    pub fn generate_example(config_path: &PathBuf) -> Result<(), Box<dyn std::error::Error>> {
        let example = Self::default();
        example.save(config_path)?;
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct ConfigOverrides {
    pub port: Option<u16>,
    pub host: Option<String>,
    pub circuit_file: Option<PathBuf>,
    pub zkey_file: Option<PathBuf>,
    pub device_type: Option<String>,
}

impl ConfigOverrides {
    pub fn from_args(
        port: Option<u16>,
        host: Option<String>,
        circuit_file: Option<PathBuf>,
        zkey_file: Option<PathBuf>,
        device_type: Option<String>,
    ) -> Self {
        Self {
            port,
            host,
            circuit_file,
            zkey_file,
            device_type,
        }
    }
}
