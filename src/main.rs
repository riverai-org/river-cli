//! `river` binary entrypoint.
//!
//! Restores default `SIGPIPE` handling on Unix so shell pipelines (`river ... | head`)
//! exit cleanly instead of panicking with exit code 101, and installs the process-wide
//! rustls AWS-LC crypto provider FIRST before any TLS client or runtime work begins.

#[cfg(unix)]
fn reset_sigpipe() {
    // POSIX SIGPIPE is 13 on Linux, macOS, and BSD; null (0) is SIG_DFL.
    const SIGPIPE: std::ffi::c_int = 13;
    unsafe extern "C" {
        fn signal(
            sig: std::ffi::c_int,
            handler: *const std::ffi::c_void,
        ) -> *const std::ffi::c_void;
    }
    // SAFETY: Restoring SIGPIPE to SIG_DFL before spawning any threads or doing I/O
    // restores standard Unix pipeline termination instead of Rust's default SIG_IGN
    // plus stdout println! panic.
    unsafe {
        let _ = signal(SIGPIPE, std::ptr::null());
    }
}

fn main() -> std::process::ExitCode {
    #[cfg(unix)]
    reset_sigpipe();

    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("failed to build Tokio runtime");

    let code = runtime.block_on(river_cli::run_from_args(std::env::args_os()));
    std::process::ExitCode::from(code as u8)
}
