//! `pa2-prover` launcher of the CUDA build: sets `VPMM_VA_SIZE` (32 GiB) when absent, which the
//! CUDA memory manager reads in a static constructor (the default 8 TB reservation fails under
//! Windows/WDDM), then runs `pa2-prover-cuda` next to it with the same arguments and stdio, and
//! exits with its status. Links no CUDA code itself.
//!
//! On Windows the launcher first puts itself in a job object that kills every process in it when
//! its last handle closes (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`); only the launcher holds the
//! handle and `pa2-prover-cuda` inherits the job, so killing the launcher (a wallet cancelling a
//! proof) also ends `pa2-prover-cuda` at once instead of after its current proof.

#[cfg(windows)]
mod job {
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};

    type Handle = *mut c_void;

    /// JOBOBJECT_BASIC_LIMIT_INFORMATION
    #[repr(C)]
    #[derive(Default)]
    struct Basic {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    /// JOBOBJECT_EXTENDED_LIMIT_INFORMATION (with IO_COUNTERS as six u64)
    #[repr(C)]
    #[derive(Default)]
    struct Extended {
        basic: Basic,
        io_counters: [u64; 6],
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: i32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x2000;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(attributes: *mut c_void, name: *const u16) -> Handle;
        fn SetInformationJobObject(job: Handle, class: i32, info: *mut c_void, len: u32) -> i32;
        fn AssignProcessToJobObject(job: Handle, process: Handle) -> i32;
        fn GetCurrentProcess() -> Handle;
    }

    /// Put this process (and so its future children) in a kill-on-close job. The job handle is
    /// kept open (never closed) for the launcher's lifetime: it closes when the launcher exits
    /// or is killed.
    pub fn kill_children_with_me() -> Result<(), &'static str> {
        // SAFETY: plain Win32 calls with a correctly laid-out, initialised structure; the handle
        // is checked before use.
        unsafe {
            let job = CreateJobObjectW(null_mut(), null());
            if job.is_null() {
                return Err("CreateJobObjectW failed");
            }
            let mut info = Extended::default();
            info.basic.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let len = std::mem::size_of::<Extended>() as u32;
            if SetInformationJobObject(job, JOB_OBJECT_EXTENDED_LIMIT_INFORMATION, &mut info as *mut Extended as *mut c_void, len) == 0 {
                return Err("SetInformationJobObject failed");
            }
            if AssignProcessToJobObject(job, GetCurrentProcess()) == 0 {
                return Err("AssignProcessToJobObject failed");
            }
        }
        Ok(())
    }
}

fn main() {
    #[cfg(windows)]
    if let Err(e) = job::kill_children_with_me() {
        // still usable; only a killed launcher may leave pa2-prover-cuda finishing its proof
        eprintln!("pa2-prover: no job object ({e})");
    }
    let me = std::env::current_exe().expect("current executable");
    let exe = me.with_file_name(if cfg!(windows) { "pa2-prover-cuda.exe" } else { "pa2-prover-cuda" });
    let mut cmd = std::process::Command::new(&exe);
    cmd.args(std::env::args_os().skip(1));
    if std::env::var_os("VPMM_VA_SIZE").is_none() {
        cmd.env("VPMM_VA_SIZE", (32u64 << 30).to_string());
    }
    match cmd.status() {
        Ok(s) => std::process::exit(s.code().unwrap_or(1)),
        Err(e) => {
            let msg: String = format!("cannot start {}: {e}", exe.display()).chars().filter(|c| *c != '"' && *c != '\\').collect();
            println!("{{\"error\":\"{msg}\"}}");
            std::process::exit(1);
        }
    }
}
