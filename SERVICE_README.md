# icicle-snark HTTP Service

A high-performance HTTP service for zero-knowledge proof generation using icicle-snark.

## Features

- **Pre-loaded Data**: Circuit graph and ZKey are loaded once at startup
- **GPU Acceleration**: CUDA backend initialized once for maximum performance
- **Ultra-fast Proving**: No file I/O or deserialization on each request
- **RESTful API**: Simple HTTP endpoints for integration
- **Concurrent Requests**: Handles multiple requests efficiently

## Quick Start

### 1. Start the Service

```bash
# Using the CLI
cargo run --bin icicle-snark
> service --circuit ./my_graph.bin --zkey ./circuit_1550.zkey --device CUDA --port 8080

# Or directly with cargo run
cargo run --bin icicle-snark -- service --circuit ./my_graph.bin --zkey ./circuit_1550.zkey --device CUDA --port 8080
```

### 2. Test the Service

```bash
# Using the test script
python3 test_service.py

# Or manually with curl
curl -X GET http://localhost:8080/health

curl -X POST http://localhost:8080/prove \
  -H "Content-Type: application/json" \
  -d '{"inputs": "{\"a\": \"123\", \"b\": \"456\"}"}'
```

## API Endpoints

### GET /health

Check service status and readiness.

**Response:**
```json
{
  "is_ready": true,
  "device": "CUDA",
  "graph_loaded": true,
  "zkey_loaded": true
}
```

### POST /prove

Generate a zero-knowledge proof from inputs.

**Request:**
```json
{
  "inputs": "{\"a\": \"123\", \"b\": \"456\"}"
}
```

**Response:**
```json
{
  "success": true,
  "proof": "{\"pi_a\": [...], \"pi_b\": [...], \"pi_c\": [...]}",
  "public_inputs": "[\"123\", \"456\"]",
  "error": null,
  "processing_time_ms": 150
}
```

## Performance Benefits

### Without Service (Traditional Approach)
```
Each Request:
1. Load CUDA backend (~100ms)
2. Deserialize graph (~160ms)
3. Deserialize ZKey (~200ms)
4. Calculate witness (~200ms)
5. Generate proof (~600ms)
Total: ~1260ms per request
```

### With Service (Optimized)
```
Startup (once):
1. Load CUDA backend (~100ms)
2. Deserialize graph (~160ms)
3. Deserialize ZKey (~200ms)
Total: ~460ms (one time)

Each Request:
1. Calculate witness (~200ms)
2. Generate proof (~600ms)
Total: ~800ms per request (37% faster!)
```

## Configuration

### Command Line Options

- `--circuit <path>`: Path to circuit graph file (.bin)
- `--zkey <path>`: Path to ZKey file
- `--device <device>`: Computation device (CUDA/CPU)
- `--port <port>`: HTTP server port (default: 8080)

### Environment Variables

- `ICICLE_BACKEND_INSTALL_DIR_CIRCOM`: Path to ICICLE backend installation

## Integration Examples

### Python Client

```python
import requests
import json

def prove(inputs):
    response = requests.post(
        "http://localhost:8080/prove",
        json={"inputs": json.dumps(inputs)}
    )
    return response.json()

# Usage
result = prove({"a": "123", "b": "456"})
if result["success"]:
    print(f"Proof: {result['proof']}")
    print(f"Time: {result['processing_time_ms']}ms")
```

### JavaScript Client

```javascript
async function prove(inputs) {
    const response = await fetch('http://localhost:8080/prove', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ inputs: JSON.stringify(inputs) })
    });
    return await response.json();
}

// Usage
prove({a: "123", b: "456"}).then(result => {
    if (result.success) {
        console.log('Proof:', result.proof);
        console.log('Time:', result.processing_time_ms + 'ms');
    }
});
```

### cURL Examples

```bash
# Health check
curl http://localhost:8080/health

# Generate proof
curl -X POST http://localhost:8080/prove \
  -H "Content-Type: application/json" \
  -d '{"inputs": "{\"a\": \"123\", \"b\": \"456\"}"}'

# With custom inputs
curl -X POST http://localhost:8080/prove \
  -H "Content-Type: application/json" \
  -d '{"inputs": "{\"x\": \"789\", \"y\": \"101112\"}"}'
```

## Error Handling

The service returns appropriate HTTP status codes:

- `200 OK`: Proof generated successfully
- `400 Bad Request`: Invalid request format
- `500 Internal Server Error`: Service error

Error responses include details:

```json
{
  "success": false,
  "proof": null,
  "public_inputs": null,
  "error": "Invalid input format",
  "processing_time_ms": 0
}
```

## Monitoring

### Health Check

Monitor service health with the `/health` endpoint:

```bash
# Check if service is ready
curl -s http://localhost:8080/health | jq '.is_ready'

# Full status
curl -s http://localhost:8080/health | jq
```

### Performance Metrics

Each prove response includes timing information:

- `processing_time_ms`: Time spent by the service (excluding network)
- Monitor this to track performance over time

## Troubleshooting

### Service Won't Start

1. Check if port is available: `netstat -tulpn | grep :8080`
2. Verify circuit and ZKey files exist
3. Check CUDA installation for GPU mode

### Slow Performance

1. Ensure CUDA backend is loaded (check health endpoint)
2. Monitor GPU memory usage
3. Check for concurrent request limits

### Memory Issues

1. Monitor service memory usage
2. Consider using CPU device for lower memory usage
3. Restart service periodically if needed

## Development

### Building

```bash
cargo build --release
```

### Testing

```bash
# Start service in one terminal
cargo run --bin icicle-snark -- service --circuit ./test.bin --zkey ./test.zkey

# Test in another terminal
python3 test_service.py
```

### Adding New Endpoints

1. Add route in `service.rs`
2. Add handler function
3. Update CLI parsing in `main.rs`
4. Add tests

## License

Same as icicle-snark project.
