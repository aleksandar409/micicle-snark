use crate::{
    cache::{VerificationKey, ZKeyCache}, conversions::{deserialize_g1_affine, deserialize_g2_affine, from_u8, serialize_g1_affine, serialize_g2_affine}, file_wrapper::FileWrapper, icicle_helper::{msm_helper, ntt_helper}, ProjectiveG1, ProjectiveG2, F
};
use icicle_bn254::curve::ScalarField;
use icicle_core::{
    field::Field, pairing::pairing, traits::{FieldImpl, MontgomeryConvertible}, vec_ops::{mul_scalars, sub_scalars, VecOpsConfig}
};
use icicle_runtime::{
    memory::{DeviceSlice, DeviceVec, HostOrDeviceSlice, HostSlice}, stream::IcicleStream
};
use num_bigint::BigUint;
use serde::{Serialize, Deserialize};
use serde_json::Value;

use rayon::prelude::*;

#[cfg(not(feature = "no-randomness"))]
use icicle_bn254::curve::ScalarCfg;
#[cfg(not(feature = "no-randomness"))]
use icicle_core::traits::GenerateRandom;

#[derive(Serialize, Deserialize, Debug)]
pub struct Proof {
    pub pi_a: Vec<String>,
    pub pi_b: Vec<Vec<String>>,
    pub pi_c: Vec<String>,
    pub protocol: String,
    pub curve: String,
}

pub fn construct_r1cs(witness: &[ScalarField], zkey_cache: &ZKeyCache) -> DeviceVec<ScalarField> {
    let start = std::time::Instant::now();
    let mut stream = IcicleStream::create().unwrap();
    let mut cfg = VecOpsConfig::default();
    cfg.is_async = true;
    cfg.stream_handle = *stream;

    let n_coef = zkey_cache.c_values.len();
    println!("        N coef : {}", n_coef);
    let nof_coef = zkey_cache.zkey.domain_size;
    println!("        Nof coef : {}", nof_coef);
    let mut d_second_slice = DeviceVec::device_malloc_async(n_coef, &stream).unwrap();
    let mut d_vec = DeviceVec::device_malloc_async(nof_coef * 3, &stream).unwrap();

    let mut out_buff_b_a = vec![ScalarField::zero(); nof_coef * 2];

    let first_slice = &zkey_cache.first_slice;
    let s_values = &zkey_cache.s_values;
    let c_values = &zkey_cache.c_values;
    let m_values = &zkey_cache.m_values;
    println!("        R1CS coefficients constructed in {:?}", start.elapsed());
    let start = std::time::Instant::now();
    let mut second_slice = Vec::with_capacity(n_coef);
    unsafe {
        second_slice.set_len(n_coef);
    }

    second_slice
        .par_iter_mut()
        .enumerate()
        .for_each(|(i, slice_elem)| {
            let s = s_values[i];
            *slice_elem = witness[s];
        });

    println!("        Second slice constructed in {:?}", start.elapsed());
    let start = std::time::Instant::now();
    let second_slice = HostSlice::from_mut_slice(&mut second_slice);

    let mut res = Vec::with_capacity(n_coef);
    unsafe {
        res.set_len(n_coef);
    }
    let res = HostSlice::from_mut_slice(&mut res);

    d_second_slice
        .copy_from_host_async(second_slice, &stream)
        .unwrap();
    ScalarField::from_mont(&mut d_second_slice, &stream);
    mul_scalars(&first_slice[..], &d_second_slice, res, &cfg).unwrap();
    println!("        Mul scalars 0 in {:?}", start.elapsed());
    let start = std::time::Instant::now();
    stream.synchronize().unwrap();
    println!("        Synchronize in {:?}", start.elapsed());
    let start = std::time::Instant::now();
    let zero_scalar = ScalarField::zero();

    for i in 0..n_coef {
        let c = c_values[i];
        let m = m_values[i];
        let idx = c + m * nof_coef;
        let value = &mut out_buff_b_a[idx];

        if zero_scalar.eq(value) {
            *value = res[i];
        } else if !res[i].eq(&zero_scalar) {
            *value = *value + res[i];
        }
    }
    println!("        For loop in {:?}", start.elapsed());
    let start = std::time::Instant::now();
    d_vec[0..nof_coef]
        .copy_from_host_async(HostSlice::from_slice(&out_buff_b_a[nof_coef..]), &stream)
        .unwrap();
    d_vec[nof_coef..nof_coef * 2]
        .copy_from_host_async(HostSlice::from_slice(&out_buff_b_a[..nof_coef]), &stream)
        .unwrap();

    println!("        Copy from host async in {:?}", start.elapsed());
    let start = std::time::Instant::now();
    let d_vec_copy = unsafe {
        DeviceSlice::from_mut_slice(std::slice::from_raw_parts_mut(
            d_vec.as_mut_ptr(),
            d_vec.len(),
        ))
    };
    println!("        Device slice in {:?}", start.elapsed());
    let start = std::time::Instant::now();
    mul_scalars(
        &d_vec[0..nof_coef],
        &d_vec[nof_coef..nof_coef * 2],
        &mut d_vec_copy[2 * nof_coef..],
        &cfg,
    )
    .unwrap();
    println!("        Mul scalars 1 in {:?}", start.elapsed());
    let start = std::time::Instant::now();
    ntt_helper(&mut d_vec, true, None, &stream);
    println!("        NTT in {:?}", start.elapsed());
    let start = std::time::Instant::now();
    #[cfg(not(feature = "coset-gen"))] {
        let keys = &zkey_cache.keys;

        mul_scalars(
            &d_vec[..nof_coef],
            &keys[..],
            &mut d_vec_copy[..nof_coef],
            &cfg,
        )
        .unwrap();
        mul_scalars(
            &d_vec[nof_coef..nof_coef * 2],
            &keys[..],
            &mut d_vec_copy[nof_coef..2 * nof_coef],
            &cfg,
        )
        .unwrap();
        mul_scalars(
            &d_vec[nof_coef * 2..],
            &keys[..],
            &mut d_vec_copy[2 * nof_coef..],
            &cfg,
        )
        .unwrap();
    }
    println!("        Mul scalars 2 in {:?}", start.elapsed());
    let start = std::time::Instant::now();
    #[cfg(not(feature = "coset-gen"))]
    ntt_helper(&mut d_vec, false, None, &stream);
    #[cfg(feature = "coset-gen")]
    ntt_helper(&mut d_vec, false, Some(&zkey_cache.inc), &stream);
    println!("        NTT 2 in {:?}", start.elapsed());
    let start = std::time::Instant::now();
    stream.synchronize().unwrap();
    println!("        Synchronize 2 in {:?}", start.elapsed());
    // CRITICAL FIX: Keep using the same stream config for final operations
    // Don't destroy stream until ALL operations on d_vec are complete
    let start = std::time::Instant::now();
    // L * R - O
    // let cfg: VecOpsConfig = VecOpsConfig::default();
    mul_scalars(
        &d_vec[0..nof_coef],
        &d_vec[nof_coef..nof_coef * 2],
        &mut d_vec_copy[0..nof_coef],
        &cfg,
    )
    .unwrap();
    println!("        Mul scalars 3 in {:?}", start.elapsed());
    let start = std::time::Instant::now();
    sub_scalars(
        &d_vec[0..nof_coef],
        &d_vec[2 * nof_coef..],
        &mut d_vec_copy[nof_coef..nof_coef * 2],
        &cfg,
    )
    .unwrap();
    println!("        Sub scalars 3 in {:?}", start.elapsed());
    // CRITICAL FIX: Final sync on stream before destroying to ensure d_vec is complete
    stream.synchronize().unwrap();
    stream.destroy().unwrap();
    
    // CRITICAL FIX: Device-level sync to ensure R1CS data is fully written
    icicle_runtime::runtime::device_synchronize().unwrap();
    d_vec
}

pub fn groth16_commitments(
    d_vec: DeviceVec<F>,
    scalars: &[F],
    zkey_cache: &ZKeyCache,
) -> (
    ProjectiveG1,
    ProjectiveG1,
    ProjectiveG2,
    ProjectiveG1,
    ProjectiveG1,
) {
    let nof_coef = zkey_cache.zkey.domain_size;
    // A, B, C
    let points_a = &zkey_cache.points_a;
    let points_b1 = &zkey_cache.points_b1;
    let points_b = &zkey_cache.points_b;
    let points_c = &zkey_cache.points_c;
    let points_h = &zkey_cache.points_h;

    let mut stream_g1 = IcicleStream::create().unwrap();
    let mut stream_g2 = IcicleStream::create().unwrap();

    let scalars = HostSlice::from_slice(scalars);
    let mut d_scalars = DeviceVec::device_malloc_async(scalars.len(), &stream_g1).unwrap();
    d_scalars.copy_from_host_async(scalars, &stream_g1).unwrap();

    // CRITICAL FIX: Ensure scalars are fully copied to device before MSM operations
    // This prevents illegal memory access when MSM kernels try to read uninitialized data
    stream_g1.synchronize().unwrap();

    // CRITICAL FIX #2: Serialize MSM operations to prevent concurrent kernel conflicts
    // Launch MSM operations one at a time with synchronization between each
    let commitment_a = msm_helper(&d_scalars[..], points_a, &stream_g1);
    stream_g1.synchronize().unwrap(); // Wait for commitment_a to complete

    let commitment_b1 = msm_helper(&d_scalars[..], points_b1, &stream_g1);
    stream_g1.synchronize().unwrap(); // Wait for commitment_b1 to complete

    let commitment_c = msm_helper(
        &d_scalars[zkey_cache.zkey.n_public + 1..],
        points_c,
        &stream_g1,
    );
    stream_g1.synchronize().unwrap(); // Wait for commitment_c to complete

    let commitment_h = msm_helper(&d_vec[nof_coef..nof_coef * 2], points_h, &stream_g1);
    stream_g1.synchronize().unwrap(); // Wait for commitment_h to complete

    let commitment_b = msm_helper(&d_scalars[..], points_b, &stream_g2);
    stream_g2.synchronize().unwrap(); // Wait for commitment_b to complete

    let mut pi_a = [ProjectiveG1::zero(); 1];
    let mut pi_b1 = [ProjectiveG1::zero(); 1];
    let mut pi_b = [ProjectiveG2::zero(); 1];
    let mut pi_c = [ProjectiveG1::zero(); 1];
    let mut pi_h = [ProjectiveG1::zero(); 1];

    commitment_a
        .copy_to_host_async(HostSlice::from_mut_slice(&mut pi_a[..]), &stream_g1)
        .unwrap();

    commitment_b1
        .copy_to_host_async(HostSlice::from_mut_slice(&mut pi_b1[..]), &stream_g1)
        .unwrap();

    commitment_b
        .copy_to_host_async(HostSlice::from_mut_slice(&mut pi_b[..]), &stream_g2)
        .unwrap();

    commitment_c
        .copy_to_host_async(HostSlice::from_mut_slice(&mut pi_c[..]), &stream_g1)
        .unwrap();

    commitment_h
        .copy_to_host_async(HostSlice::from_mut_slice(&mut pi_h[..]), &stream_g1)
        .unwrap();

    stream_g1.synchronize().unwrap();
    stream_g2.synchronize().unwrap();

    stream_g1.destroy().unwrap();
    stream_g2.destroy().unwrap();

    // CRITICAL FIX #3: Final device-level sync to ensure all operations complete
    // before returning results. This prevents the caller from using incomplete data.
    icicle_runtime::runtime::device_synchronize().unwrap();

    (pi_a[0], pi_b1[0], pi_b[0], pi_c[0], pi_h[0])
}

pub fn groth16_prove_helper(
    witness: &str,
    zkey_cache: &ZKeyCache,
) -> Result<(Value, Value), Box<dyn std::error::Error>> {
    let start = std::time::Instant::now();
    let (fd_wtns, sections_wtns) = FileWrapper::read_bin_file(witness, "wtns", 2).unwrap();

    let mut wtns_file = FileWrapper::new(fd_wtns).unwrap();

    let wtns = wtns_file.read_wtns_header(&sections_wtns[..]).unwrap();
    println!("      Wtns header read in {:?}", start.elapsed());
    let start = std::time::Instant::now();
    let zkey = &zkey_cache.zkey;

    if !F::eq(&zkey.r, &wtns.q) {
        panic!("Curve of the witness does not match the curve of the proving key");
    }

    if wtns.n_witness != zkey.n_vars {
        panic!(
            "Invalid witness length. Circuit: {}, witness: {}",
            zkey.n_vars, wtns.n_witness
        );
    }

    let buff_witness = wtns_file.read_section(&sections_wtns[..], 2).unwrap();

    let scalars = from_u8(buff_witness);
    println!("      Scalars constructed in {:?}", start.elapsed());
    let start = std::time::Instant::now();

    let d_vec = construct_r1cs(scalars, zkey_cache);
    println!("      R1CS constructed in {:?}", start.elapsed());

    // CRITICAL FIX: Ensure all R1CS GPU operations are fully complete before MSM
    // This prevents race conditions with asynchronous CUDA streams
    icicle_runtime::runtime::device_synchronize().unwrap();

    let start = std::time::Instant::now();
    let (pi_a, pi_b1, pi_b, pi_c, pi_h) = groth16_commitments(d_vec, scalars, zkey_cache);
    println!("      Commitments constructed in {:?}", start.elapsed());
    let start = std::time::Instant::now();

    #[cfg(not(feature = "no-randomness"))]
    let (pi_a, pi_b, pi_c) = {
        let rs = ScalarCfg::generate_random(2);
        let r = rs[0];
        let s = rs[1];

        let pi_a = pi_a + zkey.vk_alpha_1 + zkey.vk_delta_1 * r;
        let pi_b = pi_b + zkey.vk_beta_2 + zkey.vk_delta_2 * s;
        let pi_b1 = pi_b1 + zkey.vk_beta_1 + zkey.vk_delta_1 * s;
        let pi_c = pi_c + pi_h + pi_a * s + pi_b1 * r - zkey.vk_delta_1 * r * s;

        (pi_a, pi_b, pi_c)
    };
    #[cfg(feature = "no-randomness")]
    let (pi_a, pi_b, pi_c) = {
        let pi_a = pi_a + zkey.vk_alpha_1 + zkey.vk_delta_1;
        let pi_b = pi_b + zkey.vk_beta_2 + zkey.vk_delta_2;
        let pi_b1 = pi_b1 + zkey.vk_beta_1 + zkey.vk_delta_1;
        let pi_c = pi_c + pi_h + pi_a + pi_b1 - zkey.vk_delta_1;

        (pi_a, pi_b, pi_c)
    };
    println!("      Randomness added in {:?}", start.elapsed());
    let start = std::time::Instant::now();
    let mut public_signals = Vec::with_capacity(zkey.n_public);
    let field_size = ScalarField::zero().to_bytes_le().len();
    println!("      Public signals constructed in {:?}", start.elapsed());
    let start = std::time::Instant::now();

    for i in 1..=zkey.n_public {
        let start = i * field_size;
        let end = start + field_size;
        let b = &buff_witness[start..end];
        let scalar_bytes: BigUint = BigUint::from_bytes_le(b);
        public_signals.push(scalar_bytes.to_str_radix(10));
    }
    println!("      Public signals constructed in {:?}", start.elapsed());
    let start = std::time::Instant::now();
    let proof = Proof {
        pi_a: serialize_g1_affine(pi_a.into()),
        pi_b: serialize_g2_affine(pi_b.into()),
        pi_c: serialize_g1_affine(pi_c.into()),
        protocol: "groth16".to_string(),
        curve: "bn128".to_string(),
    };
    println!("      Proof constructed in {:?}", start.elapsed());

    Ok((serde_json::json!(proof), serde_json::json!(public_signals)))
}

pub fn groth16_verify_helper(
    proof: &Proof,
    public: &[String],
    verification_key: &VerificationKey,
) -> Result<bool, Box<dyn std::error::Error>> {
    let pi_a = deserialize_g1_affine(&proof.pi_a);
    let pi_b = deserialize_g2_affine(&proof.pi_b);
    let pi_c = deserialize_g1_affine(&proof.pi_c);

    let n_public = verification_key.n_public;
    let ic = verification_key.ic.clone();

    let mut public_scalars = Vec::with_capacity(n_public);
    for s in public.iter().take(n_public) {
        let hex = BigUint::parse_bytes(s.as_bytes(), 10).unwrap();
        let scalar = ScalarField::from_bytes_le(&hex.to_bytes_le());
        public_scalars.push(scalar);
    }

    let mut cpub = ic[0].to_projective();
    for i in 0..public_scalars.len() {
        cpub = cpub + ic[i + 1].to_projective() * public_scalars[i];
    }

    let neg_pi_a = ProjectiveG1::zero() - pi_a.to_projective();

    // e(-A, B) * e(cpub, gamma_2) * e(C, delta_2) * e(alpha_1, beta_2) = 1
    let vk_gamma_2 = verification_key.vk_gamma_2.clone();
    let vk_delta_2 = verification_key.vk_delta_2.clone();
    let vk_alpha_1 = verification_key.vk_alpha_1.clone();
    let vk_beta_2 = verification_key.vk_beta_2.clone();

    let first_thread = std::thread::spawn(move || {
        pairing(&neg_pi_a.into(), &pi_b).unwrap()
    });
    let second_thread = std::thread::spawn(move || {
        pairing(&cpub.into(), &vk_gamma_2).unwrap()
    });
    let third_thread = std::thread::spawn(move || {
        pairing(&pi_c, &vk_delta_2).unwrap()
    });
    let fourth_thread = std::thread::spawn(move || {
        pairing(&vk_alpha_1, &vk_beta_2).unwrap()
    });

    let first = first_thread.join().unwrap();
    let second = second_thread.join().unwrap();
    let third = third_thread.join().unwrap();
    let fourth = fourth_thread.join().unwrap();

    let result = Field::one() == first * second * third * fourth;

    Ok(result)
}

/// Prove helper that works with witness data in memory (no file I/O)
pub fn groth16_prove_helper_from_data(
    witness_data: &[u8],
    zkey_cache: &ZKeyCache,
) -> Result<(Value, Value), Box<dyn std::error::Error>> {
    // For now, create a temporary file and use the existing function
    // This is a workaround until we implement full in-memory parsing
    let start = std::time::Instant::now();
    let temp_witness = tempfile::NamedTempFile::new()?;
    std::fs::write(temp_witness.path(), witness_data)?;
    println!("    Temp witness written in {:?}", start.elapsed());
    let start = std::time::Instant::now();
    
    // Add retry logic for intermittent CUDA errors
    const MAX_RETRIES: usize = 3;
    let mut last_error = None;
    
    for attempt in 0..MAX_RETRIES {
        match groth16_prove_helper(temp_witness.path().to_str().unwrap(), zkey_cache) {
            Ok(result) => {
                // println!("    Proof generated in {:?}", start.elapsed());
                return Ok(result);
            }
            Err(e) => {
                last_error = Some(e);
                if attempt < MAX_RETRIES - 1 {
                    eprintln!("⚠️  Proof generation attempt {} failed, retrying...", attempt + 1);
                    // Synchronize device to clear any pending operations
                    let _ = icicle_runtime::runtime::device_synchronize();
                    // Small delay to allow GPU cleanup
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            }
        }
    }
    
    Err(last_error.unwrap())
}

/// Direct proof generation from witness scalars (bypasses file format for service optimization)
pub fn groth16_prove_helper_from_scalars(
    witness_scalars: Vec<icicle_bn254::curve::ScalarField>,
    zkey_cache: &ZKeyCache,
) -> Result<(Value, Value), Box<dyn std::error::Error>> {
    let start = std::time::Instant::now();
    println!("    Direct proof generation from scalars (no file I/O)");
    
    let d_vec = construct_r1cs(&witness_scalars, zkey_cache);
    println!("      R1CS constructed in {:?}", start.elapsed());

    // CRITICAL FIX: Ensure all R1CS GPU operations are fully complete before MSM
    // This prevents race conditions with asynchronous CUDA streams
    icicle_runtime::runtime::device_synchronize().unwrap();

    let start = std::time::Instant::now();
    let (pi_a, pi_b1, pi_b, pi_c, pi_h) = groth16_commitments(d_vec, &witness_scalars, zkey_cache);
    println!("      Commitments constructed in {:?}", start.elapsed());
    let start = std::time::Instant::now();

    let zkey = &zkey_cache.zkey;
    
    #[cfg(not(feature = "no-randomness"))]
    let (pi_a, pi_b, pi_c) = {
        let rs = ScalarCfg::generate_random(2);
        let r = rs[0];
        let s = rs[1];

        let pi_a = pi_a + zkey.vk_alpha_1 + zkey.vk_delta_1 * r;
        let pi_b = pi_b + zkey.vk_beta_2 + zkey.vk_delta_2 * s;
        let pi_b1 = pi_b1 + zkey.vk_beta_1 + zkey.vk_delta_1 * s;
        let pi_c = pi_c + pi_h + pi_a * s + pi_b1 * r - zkey.vk_delta_1 * r * s;

        (pi_a, pi_b, pi_c)
    };
    #[cfg(feature = "no-randomness")]
    let (pi_a, pi_b, pi_c) = {
        let pi_a = pi_a + zkey.vk_alpha_1 + zkey.vk_delta_1;
        let pi_b = pi_b + zkey.vk_beta_2 + zkey.vk_delta_2;
        let pi_b1 = pi_b1 + zkey.vk_beta_1 + zkey.vk_delta_1;
        let pi_c = pi_c + pi_h + pi_a + pi_b1 - zkey.vk_delta_1;

        (pi_a, pi_b, pi_c)
    };
    println!("      Randomness added in {:?}", start.elapsed());
    let start = std::time::Instant::now();
    let mut public_signals = Vec::with_capacity(zkey.n_public);
    let field_size = ScalarField::zero().to_bytes_le().len();
    println!("      Public signals constructed in {:?}", start.elapsed());
    let start = std::time::Instant::now();

    for i in 1..=zkey.n_public {
        let start = i * field_size;
        let end = start + field_size;
        let b = &witness_scalars[i].to_bytes_le()[..];
        let scalar_bytes: BigUint = BigUint::from_bytes_le(b);
        public_signals.push(scalar_bytes.to_str_radix(10));
    }
    println!("      Public signals constructed in {:?}", start.elapsed());
    let start = std::time::Instant::now();
    let proof = Proof {
        pi_a: serialize_g1_affine(pi_a.into()),
        pi_b: serialize_g2_affine(pi_b.into()),
        pi_c: serialize_g1_affine(pi_c.into()),
        protocol: "groth16".to_string(),
        curve: "bn128".to_string(),
    };
    println!("      Proof constructed in {:?}", start.elapsed());

    Ok((serde_json::json!(proof), serde_json::json!(public_signals)))
}