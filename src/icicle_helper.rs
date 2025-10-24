use crate::F;
use icicle_core::{
    curve::{Affine, Curve, Projective},
    msm::{msm, MSMConfig, MSM},
    ntt::{ntt_inplace, NTTConfig, NTTDir, NTT},
    traits::FieldImpl,
};
use icicle_runtime::{
    memory::{DeviceSlice, DeviceVec, HostOrDeviceSlice, HostSlice},
    stream::IcicleStream,
};

pub fn ntt_helper(vec: &mut DeviceSlice<F>, inverse: bool, coset_gen: Option<&F>, stream: &IcicleStream)
where
    <F as FieldImpl>::Config: NTT<F, F>,
{
    let dir = if inverse {
        NTTDir::kInverse
    } else {
        NTTDir::kForward
    };

    let mut cfg1 = NTTConfig::<F>::default();
    cfg1.is_async = true;
    cfg1.batch_size = 3;
    cfg1.stream_handle = stream.into();
    if let Some(coset_gen) = coset_gen {
        cfg1.coset_gen = *coset_gen;
    }

    ntt_inplace(vec, dir, &cfg1).unwrap();
}

pub fn msm_helper<C: Curve + MSM<C>>(
    scalars: &(impl HostOrDeviceSlice<C::ScalarField> + ?Sized),
    points: &(impl HostOrDeviceSlice<Affine<C>> + ?Sized),
    stream: &IcicleStream,
) -> DeviceVec<Projective<C>> {
    let mut msm_result = DeviceVec::<Projective<C>>::device_malloc_async(1, stream).unwrap();
    let mut msm_config = MSMConfig::default();
    msm_config.stream_handle = stream.into();
    msm_config.is_async = true;

    msm(scalars, points, &msm_config, &mut msm_result[..]).unwrap();

    msm_result
}

/// GPU-accelerated coefficient accumulation kernel
/// Processes 11.79M field operations in parallel on GPU
pub fn accumulate_coefficients_gpu<F>(
    c_values: &DeviceVec<usize>,
    m_values: &DeviceVec<usize>, 
    res: &DeviceVec<F>,
    out_buff: &mut DeviceVec<F>,
    nof_coef: usize,
    n_coef: usize,
    stream: &IcicleStream,
) -> Result<(), icicle_runtime::errors::eIcicleError>
where
    F: FieldImpl,
{
    // GPU-accelerated coefficient accumulation with debug logging
    println!("[DEBUG] Starting GPU coefficient accumulation");
    println!("[DEBUG] Input sizes: c_values={}, m_values={}, res={}, out_buff={}", 
             c_values.len(), m_values.len(), res.len(), out_buff.len());
    println!("[DEBUG] Parameters: nof_coef={}, n_coef={}", nof_coef, n_coef);
    
    // Keep indices on GPU - no copying needed!
    println!("[DEBUG] Using device pointers directly - no copying needed!");
    
    // Create device pointers for GPU acceleration (no copying!)
    println!("[DEBUG] Creating device pointers for GPU acceleration...");
    
    // Get device pointers directly from DeviceVec
    let c_values_ptr = unsafe { c_values.as_ptr() };
    let m_values_ptr = unsafe { m_values.as_ptr() };
    let res_ptr = unsafe { res.as_ptr() };
    let out_buff_ptr = unsafe { out_buff.as_mut_ptr() };
    
    println!("[DEBUG] Device pointers: c_values={:?}, m_values={:?}, res={:?}, out_buff={:?}", 
             c_values_ptr, m_values_ptr, res_ptr, out_buff_ptr);
    
    // Call the GPU function with device pointers (no copying!)
    println!("[DEBUG] Calling GPU function with device pointers...");
    use icicle_core::coefficient_accumulation::accumulate_coefficients_gpu_device;
    
    match accumulate_coefficients_gpu_device(
        c_values_ptr,
        m_values_ptr,
        res_ptr,
        out_buff_ptr,
        nof_coef as u32,
        n_coef as u32,
        &stream.into(),
    ) {
        Ok(_) => println!("[DEBUG] GPU coefficient accumulation completed successfully"),
        Err(e) => {
            println!("[DEBUG] GPU coefficient accumulation failed: {:?}", e);
            return Err(e);
        }
    }
    
    match stream.synchronize() {
        Ok(_) => println!("[DEBUG] Stream synchronized after GPU operation"),
        Err(e) => {
            println!("[DEBUG] Stream synchronization failed: {:?}", e);
            return Err(e);
        }
    }
    
    println!("[DEBUG] GPU coefficient accumulation completed successfully!");
    
    Ok(())
}