//! `pa2-prover-cuda`, the CUDA build of `pa2-prover` (started by the `pa2-prover` launcher) (payment-air DESIGN 17): same command line and output as the CPU
//! binary, proving with the stark-backend CUDA engine. Built against the z0 fork's
//! `openvm-cuda-common` with `zeroize-on-free`; `info` and `prove` run a probe first
//! (a buffer of 0xA5 freed and reallocated must read back as zeros) and report
//! `"zeroize_on_free": true` only if the feature is compiled in AND the probe passes; `prove`
//! refuses to run otherwise. Host copies of the traces are zeroed right after their upload.
//!
//! ```text
//! pa2-prover prove --kind <pa2-v1|pa2-d2|pa2-v1-pqzk|pa2-d2-pqzk> --keys <dir> --manifest <hex> --cache <dir> --input <file> --out <file> [--cpu]
//! pa2-prover serve --kind <pa2-v1|pa2-d2|pa2-v1-pqzk|pa2-d2-pqzk> --keys <dir> --manifest <hex> --cache <dir> [--device auto|gpu|cpu]
//! pa2-prover info
//! ```

use std::path::PathBuf;

// The CUDA engine of the build's configuration: upstream (suites PA2-D2 / PA2-V1) or, with
// feature `pqzk` (the fork's `zk` CUDA backend, see pqzk/), suite PA2-D2-PQZK.
#[cfg(not(feature = "pqzk"))]
use openvm_cuda_backend::BabyBearPoseidon2GpuEngine as GpuEngine;
#[cfg(feature = "pqzk")]
use openvm_cuda_backend::Pq128GpuEngine as GpuEngine;
use openvm_cuda_common::{
    copy::{MemCopyD2H, MemCopyH2D},
    d_buffer::DeviceBuffer,
    stream::GpuDeviceCtx,
};
use openvm_stark_backend::{p3_field::PrimeCharacteristicRing, StarkEngine};
use payment_air::{
    payment::parse_transport_input,
    prover::Prover,
};

use payment_air::PARAMS_ID;

fn json_str(s: &str) -> String {
    serde_like(s)
}
fn serde_like(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

/// Zeroize-on-free at run time: freed device memory is zero when handed out again.
fn zeroize_probe() -> Result<bool, String> {
    let ctx = GpuDeviceCtx::for_current_device().map_err(|e| format!("CUDA device: {e:?}"))?;
    for len in [8usize << 20, 4096] {
        let secret = vec![0xA5u8; len];
        let buf = secret.to_device_on(&ctx).map_err(|e| format!("{e:?}"))?;
        let addr = buf.as_raw_ptr();
        drop(buf);
        let again = DeviceBuffer::<u8>::with_capacity_on(len, &ctx);
        let back = again.to_host_on(&ctx).map_err(|e| format!("{e:?}"))?;
        if again.as_raw_ptr() == addr && back.iter().any(|&b| b == 0xA5) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn zeroize_ok() -> Result<bool, String> {
    Ok(cfg!(feature = "zeroize-on-free") && zeroize_probe()?)
}

fn arg(args: &[String], name: &str) -> Result<String, String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned().ok_or_else(|| format!("missing {name}"))
}

fn prover(args: &[String]) -> Result<Prover, String> {
    let kind = arg(args, "--kind")?;
    let mode = payment_air::suite::kind_mode(&kind).ok_or_else(|| {
        let kinds: Vec<&str> = payment_air::suite::KINDS.iter().map(|(k, _)| *k).collect();
        format!("unknown --kind {kind} (this build proves {})", kinds.join(", "))
    })?;
    Ok(Prover {
        keys: PathBuf::from(arg(args, "--keys")?),
        manifest_sha3_512: arg(args, "--manifest")?,
        mode,
        cache: PathBuf::from(arg(args, "--cache")?),
        log_stacked_height: 20,
    })
}

/// Trace upload of the CUDA build: copy to the device, then zero the host copy.
fn gpu_upload(
    e: &GpuEngine,
    mut t: openvm_stark_backend::p3_matrix::dense::RowMajorMatrix<payment_air::F>,
) -> <<GpuEngine as StarkEngine>::PB as openvm_stark_backend::prover::ProverBackend>::Matrix {
    let d = openvm_cuda_backend::data_transporter::transport_matrix_h2d_row(&t, &e.device().device_ctx).expect("trace upload");
    t.values.iter_mut().for_each(|v| *v = PrimeCharacteristicRing::ZERO);
    d
}

/// `serve`: the wallet-owned session (stdin/stdout, `Prover::serve`); the CUDA engine and the
/// last shape's device key stay resident between proofs. `--cpu` serves with the CPU engine.
#[link(name = "cudart")]
extern "C" {
    fn cudaMemGetInfo(free: *mut usize, total: *mut usize) -> i32;
}

/// Total memory of the current CUDA device in bytes (0 if the query fails).
fn gpu_total_bytes() -> u64 {
    let (mut free, mut total) = (0usize, 0usize);
    // SAFETY: two valid out-pointers; the CUDA runtime is initialised by the zeroize probe.
    match unsafe { cudaMemGetInfo(&mut free, &mut total) } {
        0 => total as u64,
        _ => 0,
    }
}

fn gib(b: u64) -> String {
    format!("{:.1} GiB", b as f64 / (1u64 << 30) as f64)
}

/// `serve`: the wallet-owned session (stdin/stdout, `Prover::serve_with`).
///
/// `--device auto` (default): each proof runs on the GPU when the measured peak GPU memory of its
/// shape ([`payment_air::gpu_peak_bytes`]) fits this device, else on the CPU engine in this
/// process (progress phase `cpu_fallback`); a GPU failure (out of memory) also falls back to the
/// CPU. `--device gpu`: always the GPU; a failure (out of memory) is an error naming the memory
/// the shape needs.
/// `--device cpu` (or the older `--cpu`): CPU engine only. The CUDA engine and the last shape's
/// device key stay resident between proofs; so does the CPU engine's key once used.
fn serve(args: &[String]) -> Result<(), String> {
    let p = prover(args)?;
    let (mut stdin, mut stdout) = (std::io::stdin().lock(), std::io::stdout().lock());
    let device = match args.iter().position(|a| a == "--device").and_then(|i| args.get(i + 1)) {
        Some(d) => d.clone(),
        None if args.iter().any(|a| a == "--cpu") => "cpu".into(),
        None => "auto".into(),
    };
    let cpu_engine = payment_air::engine(20);
    if device == "cpu" {
        let ready = format!("{{\"ready\":true,\"backend\":\"cpu\",\"device\":\"cpu\",\"zeroize_on_free\":false,\"params_id\":{}}}", json_str(PARAMS_ID));
        return p.serve(&cpu_engine, &mut |_, t| t, &ready, &mut stdin, &mut stdout);
    }
    if device != "auto" && device != "gpu" {
        return Err(format!("unknown --device {device} (auto, gpu or cpu)"));
    }
    if !zeroize_ok()? {
        return Err("this CUDA build does not zero freed device memory; refusing to serve".to_string());
    }
    let total = gpu_total_bytes();
    let ready = format!(
        "{{\"ready\":true,\"backend\":\"cuda\",\"device\":{},\"gpu_total_bytes\":{total},\"zeroize_on_free\":true,\"params_id\":{}}}",
        json_str(&device),
        json_str(PARAMS_ID)
    );
    let engine = GpuEngine::new(payment_air::params(20));
    let (mut gpu_keep, mut cpu_keep) = (None, None);
    let auto = device == "auto";
    p.serve_with(&ready, &mut stdin, &mut stdout, &mut |bytes, ctx, shape, progress| {
        let need = payment_air::gpu_peak_bytes(shape);
        // `gpu` always tries the GPU (a failure becomes a clear error); `auto` only when it fits
        if !auto || need <= total {
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                p.prove_with(&engine, &mut gpu_upload, bytes, ctx, &mut *progress, &mut gpu_keep)
            }));
            match r {
                Ok(r) => return r,
                Err(_) => {
                    // the device key may be half-built: drop it, the next GPU proof reloads
                    gpu_keep = None;
                    if !auto {
                        return Err(format!(
                            "the GPU prover failed on shape {}x{} (out of GPU memory? it needs about {} under {PARAMS_ID}, this GPU has {}); use --device auto or cpu",
                            shape.n_in, shape.n_out, gib(need), gib(total)
                        ));
                    }
                }
            }
        }
        progress(payment_air::prover::Progress { phase: "cpu_fallback", elapsed_s: 0.0 });
        gpu_keep = None;
        p.prove_with(&cpu_engine, &mut |_, t| t, bytes, ctx, &mut *progress, &mut cpu_keep)
    })
}

/// `oom-test --kind .. --keys .. --manifest .. --cache .. --input <file> [--reserve-mib <n>]
/// [--scan-mib <n>]`: the
/// unwinding path of `serve --device auto`. The proof must run out of GPU memory: `--reserve-mib`
/// holds a ballast of that many MiB on the device while proving (under the fork's memory manager
/// `VPMM_VA_SIZE` is the address space per chunk, not a limit, so it alone does not force it): the
/// panic is caught as the server does, then every chunk of device memory the pool still
/// hands out is read back and must be all zeros (device buffers holding witness data were zeroed
/// when they were freed during unwinding, zeroize-on-free). Prints one JSON line.
fn oom_test(args: &[String]) -> Result<(), String> {
    let p = prover(args)?;
    if !zeroize_ok()? {
        return Err("this CUDA build does not zero freed device memory".to_string());
    }
    let input_path = PathBuf::from(arg(args, "--input")?);
    let mut input = std::fs::read(&input_path).map_err(|e| format!("{}: {e}", input_path.display()))?;
    let ctx = parse_transport_input(&input).ok_or("the input is not a supported payment input")?.context.clone();
    let engine = GpuEngine::new(payment_air::params(20));
    let reserve_mib: usize = match arg(args, "--reserve-mib") {
        Ok(v) => v.parse().map_err(|_| "--reserve-mib: a number of MiB")?,
        Err(_) => 0,
    };
    let ballast = if reserve_mib > 0 {
        let dctx = GpuDeviceCtx::for_current_device().map_err(|e| format!("CUDA device: {e:?}"))?;
        // in 256 MiB pieces: one allocation may not exceed a VPMM address-space chunk
        let mut b = Vec::new();
        for k in 0..reserve_mib.div_ceil(256) {
            let len = (reserve_mib - 256 * k).min(256) << 20;
            b.push(
                std::panic::catch_unwind(|| DeviceBuffer::<u8>::with_capacity_on(len, &dctx))
                    .map_err(|_| format!("could not reserve {reserve_mib} MiB of device memory"))?,
            );
        }
        Some((b, dctx))
    } else {
        None
    };
    let mut keep = None;
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        p.prove_with(&engine, &mut gpu_upload, &input, &ctx, &mut |_| {}, &mut keep)
    }));
    if let Some((b, dctx)) = ballast {
        drop(b);
        drop(dctx);
    }
    let outcome = match &r {
        Ok(Ok(_)) => "proved",
        Ok(Err(_)) => "error",
        Err(_) => "panicked",
    };
    drop(keep);
    drop(r);
    input.iter_mut().for_each(|b| *b = 0);
    let dctx = GpuDeviceCtx::for_current_device().map_err(|e| format!("CUDA device: {e:?}"))?;
    let chunk = 32usize << 20;
    let (mut scanned, mut nonzero) = (0u64, 0u64);
    let mut held = Vec::new();
    let mut read_error = None;
    // At most `--scan-mib` (default 8192): under WDDM the pool keeps handing out host-backed
    // memory past the device's size until host memory runs out.
    let scan_limit: u64 = match arg(args, "--scan-mib") {
        Ok(v) => v.parse::<u64>().map_err(|_| "--scan-mib: a number of MiB")? << 20,
        Err(_) => 8u64 << 30,
    };
    while scanned < scan_limit {
        let Ok(buf) = std::panic::catch_unwind(|| DeviceBuffer::<u8>::with_capacity_on(chunk, &dctx)) else { break };
        let back = match buf.to_host_on(&dctx) {
            Ok(b) => b,
            Err(e) => {
                read_error = Some(format!("{e:?}"));
                held.push(buf);
                break;
            }
        };
        nonzero += back.iter().filter(|&&b| b != 0).count() as u64;
        scanned += chunk as u64;
        held.push(buf);
    }
    // not freed: the process exits next, and freeing host-backed chunks past a failed read-back
    // fails in the pool (a panic in a destructor, then an abort)
    std::mem::forget(held);
    // The scan ends at the first allocation or read-back that fails (under WDDM the pool hands
    // out more than the device's memory, backed by host memory, until a copy fails).
    let end = match read_error {
        Some(e) => format!("read-back failed: {e}"),
        None if scanned >= scan_limit => "scan limit".to_string(),
        None => "allocation failed".to_string(),
    };
    println!(
        "{{\"oom_test\":\"{outcome}\",\"scanned_bytes\":{scanned},\"nonzero_bytes\":{nonzero},\"scan_end\":{}}}",
        json_str(&end)
    );
    if scanned == 0 {
        return Err("no device memory could be allocated after the unwind".into());
    }
    if nonzero != 0 {
        return Err(format!("{nonzero} non-zero bytes in device memory handed out after the unwind"));
    }
    Ok(())
}

fn prove(args: &[String]) -> Result<(), String> {
    let p = prover(args)?;
    let input_path = PathBuf::from(arg(args, "--input")?);
    let out = PathBuf::from(arg(args, "--out")?);
    let mut input = std::fs::read(&input_path).map_err(|e| format!("{}: {e}", input_path.display()))?;
    let result = (|| {
        let fields = parse_transport_input(&input).ok_or("the input is not a supported payment input")?;
        let (ctx, shape) = (fields.context.clone(), fields.shape());
        drop(fields);
        println!("{{\"phase\":\"start\",\"elapsed_s\":0,\"shape\":\"{}x{}\",\"backend\":\"cuda\"}}", shape.n_in, shape.n_out);
        let mut progress = |e: payment_air::prover::Progress| println!("{{\"phase\":{},\"elapsed_s\":{:.3}}}", json_str(e.phase), e.elapsed_s);
        let proof = if args.iter().any(|a| a == "--cpu") {
            p.prove(&input, &ctx, &mut progress)?
        } else {
            if !zeroize_ok()? {
                return Err("this CUDA build does not zero freed device memory; refusing to prove".to_string());
            }
            let engine = GpuEngine::new(payment_air::params(20));
            p.prove_on(
                &engine,
                &mut gpu_upload,
                &input,
                &ctx,
                &mut progress,
            )?
        };
        let tmp = out.with_extension("tmp");
        std::fs::write(&tmp, &proof).map_err(|e| format!("{}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, &out).map_err(|e| format!("{}: {e}", out.display()))
    })();
    input.iter_mut().for_each(|b| *b = 0);
    result
}

fn main() {
    // VPMM_VA_SIZE must be in the environment before the CUDA memory manager initialises (a
    // static constructor); the `pa2-prover` launcher sets it.
    let args: Vec<String> = std::env::args().collect();
    let r = match args.get(1).map(String::as_str) {
        Some("prove") => prove(&args),
        Some("serve") => serve(&args),
        Some("oom-test") => oom_test(&args),
        Some("info") => zeroize_ok().map(|z| {
            println!(
                "{{\"name\":\"pa2-prover\",\"version\":{},\"backend\":\"cuda\",\"zeroize_on_free\":{z},\"params_id\":{}}}",
                json_str(env!("CARGO_PKG_VERSION")),
                json_str(PARAMS_ID)
            )
        }),
        _ => Err("usage: pa2-prover prove --kind <pa2-v1|pa2-d2|pa2-v1-pqzk|pa2-d2-pqzk> --keys <dir> --manifest <hex> --cache <dir> --input <file> --out <file> [--cpu] | pa2-prover serve --kind <k> --keys <dir> --manifest <hex> --cache <dir> [--device auto|gpu|cpu] | pa2-prover info".into()),
    };
    if let Err(e) = r {
        println!("{{\"error\":{}}}", json_str(&e));
        std::process::exit(1);
    }
}
