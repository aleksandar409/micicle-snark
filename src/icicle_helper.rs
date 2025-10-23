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
    // Copy indices from GPU to host and convert to u32
    let mut c_values_host = vec![0usize; c_values.len()];
    let mut m_values_host = vec![0usize; m_values.len()];
    
    c_values.copy_to_host_async(HostSlice::from_mut_slice(&mut c_values_host), stream).unwrap();
    m_values.copy_to_host_async(HostSlice::from_mut_slice(&mut m_values_host), stream).unwrap();
    stream.synchronize().unwrap();
    
    // Convert usize to u32 for CUDA kernel
    let c_values_u32: Vec<u32> = c_values_host.iter().map(|&x| x as u32).collect();
    let m_values_u32: Vec<u32> = m_values_host.iter().map(|&x| x as u32).collect();
    
    // Create DeviceVec<u32> for indices
    let mut d_c_values_u32 = DeviceVec::device_malloc_async(c_values_u32.len(), stream).unwrap();
    let mut d_m_values_u32 = DeviceVec::device_malloc_async(m_values_u32.len(), stream).unwrap();
    
    // Copy indices to GPU
    d_c_values_u32.copy_from_host_async(HostSlice::from_slice(&c_values_u32), stream).unwrap();
    d_m_values_u32.copy_from_host_async(HostSlice::from_slice(&m_values_u32), stream).unwrap();
    
    // Create the data structure with raw pointers
    let data = icicle_core::coefficient_accumulation::CoefficientAccumulationData::new(
        unsafe { d_c_values_u32.as_ptr() },
        unsafe { d_m_values_u32.as_ptr() },
        unsafe { res.as_ptr() },
        unsafe { out_buff.as_mut_ptr() },
        nof_coef as u32,
        n_coef as u32,
    );

    let config = icicle_core::coefficient_accumulation::CoefficientAccumulationConfig {
        stream_handle: stream.into(),
        is_data_on_device: true,
        is_async: true,
    };

    // Call the ICICLE coefficient accumulation function
    icicle_core::coefficient_accumulation::coefficient_accumulation(&data, &config)
}