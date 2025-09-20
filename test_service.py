#!/usr/bin/env python3
"""
Test client for the icicle-snark HTTP service
"""

import requests
import json
import time
import sys

def test_service(base_url="http://localhost:8080"):
    """Test the prove service"""
    
    # Test health endpoint
    print("🔍 Testing health endpoint...")
    try:
        response = requests.get(f"{base_url}/health")
        if response.status_code == 200:
            status = response.json()
            print(f"✅ Service is ready: {status}")
        else:
            print(f"❌ Health check failed: {response.status_code}")
            return
    except requests.exceptions.ConnectionError:
        print("❌ Cannot connect to service. Is it running?")
        return
    
    # Test prove endpoint
    print("\n🔐 Testing prove endpoint...")
    
    # Example inputs (you'll need to adjust these for your circuit)
    test_inputs = {
        "a": "123",
        "b": "456"
    }
    
    prove_request = {
        "inputs": json.dumps(test_inputs)
    }
    
    print(f"📤 Sending prove request: {prove_request}")
    
    start_time = time.time()
    try:
        response = requests.post(
            f"{base_url}/prove",
            json=prove_request,
            headers={"Content-Type": "application/json"}
        )
        
        end_time = time.time()
        
        if response.status_code == 200:
            result = response.json()
            print(f"✅ Proof generated successfully!")
            print(f"⏱️  Service processing time: {result.get('processing_time_ms', 0)}ms")
            print(f"⏱️  Total request time: {(end_time - start_time) * 1000:.2f}ms")
            print(f"📊 Proof size: {len(result.get('proof', ''))} characters")
            print(f"📊 Public inputs size: {len(result.get('public_inputs', ''))} characters")
        else:
            print(f"❌ Prove request failed: {response.status_code}")
            print(f"Response: {response.text}")
            
    except requests.exceptions.RequestException as e:
        print(f"❌ Request failed: {e}")

def benchmark_service(base_url="http://localhost:8080", num_requests=10):
    """Benchmark the service with multiple requests"""
    
    print(f"\n🚀 Benchmarking service with {num_requests} requests...")
    
    test_inputs = {
        "a": "123",
        "b": "456"
    }
    
    prove_request = {
        "inputs": json.dumps(test_inputs)
    }
    
    times = []
    successful_requests = 0
    
    for i in range(num_requests):
        start_time = time.time()
        try:
            response = requests.post(
                f"{base_url}/prove",
                json=prove_request,
                headers={"Content-Type": "application/json"}
            )
            
            end_time = time.time()
            
            if response.status_code == 200:
                successful_requests += 1
                request_time = (end_time - start_time) * 1000
                times.append(request_time)
                print(f"Request {i+1}: {request_time:.2f}ms")
            else:
                print(f"Request {i+1}: Failed ({response.status_code})")
                
        except requests.exceptions.RequestException as e:
            print(f"Request {i+1}: Error - {e}")
    
    if times:
        avg_time = sum(times) / len(times)
        min_time = min(times)
        max_time = max(times)
        
        print(f"\n📊 Benchmark Results:")
        print(f"   Successful requests: {successful_requests}/{num_requests}")
        print(f"   Average time: {avg_time:.2f}ms")
        print(f"   Min time: {min_time:.2f}ms")
        print(f"   Max time: {max_time:.2f}ms")
        print(f"   Requests per second: {1000/avg_time:.2f}")

if __name__ == "__main__":
    base_url = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8080"
    
    print(f"🧪 Testing icicle-snark HTTP service at {base_url}")
    print("=" * 50)
    
    test_service(base_url)
    benchmark_service(base_url, 5)
    
    print("\n✅ Testing completed!")
