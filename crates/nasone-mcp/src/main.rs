//! `nas-mcp` binary: parse flags, compose backend + registry + invoker, serve
//! MCP over stdio until stdin EOF. stdout is reserved for protocol lines;
//! every diagnostic goes to stderr.

use std::process::ExitCode;
use std::sync::Arc;

use nasone_core::invoke::LocalInvoker;
use nasone_core::policy::{load_profiles_config, resolve_profile, resolve_state_dir_from_env};
use nasone_mcp::approval::ElicitationApproval;
use nasone_mcp::args::{self, ApprovalMode, Command, USAGE};
use nasone_mcp::{NasMcpServer, ServeOptions, compose, is_listed, serve};

const EXIT_USAGE: u8 = 2;

fn main() -> ExitCode {
    let cmd = match args::parse(std::env::args_os().skip(1), &|k| std::env::var_os(k)) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("nas-mcp: {e}\n\n{USAGE}");
            return ExitCode::from(EXIT_USAGE);
        }
    };
    let opts = match cmd {
        Command::Help => {
            eprint!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Command::Version => {
            eprintln!("nas-mcp {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Command::Serve(o) => o,
    };

    let fail = |e: nasone_core::error::NasError| {
        let code = u8::try_from(e.exit_code()).unwrap_or(1);
        eprintln!("nas-mcp: {}: {}", e.code, e.message);
        if let Some(hint) = &e.hint {
            eprintln!("nas-mcp: hint: {hint}");
        }
        ExitCode::from(code)
    };
    let state_dir = match resolve_state_dir_from_env(opts.state_dir.as_deref()) {
        Ok(d) => d,
        Err(e) => return fail(e),
    };
    let resolved = match resolve_profile(&opts.profile, load_profiles_config(&state_dir)) {
        Ok(p) => p,
        Err(e) => return fail(e),
    };
    if let Some(e) = &resolved.config_error {
        eprintln!(
            "nas-mcp: warning: {}; using the read-only fallback profile",
            e.message
        );
    }
    let registry = match compose::build_registry(&state_dir, resolved.config_error.clone()) {
        Ok((r, doctor_handle)) => {
            let r = Arc::new(r);
            compose::share_registry(&doctor_handle, &r);
            r
        }
        Err(e) => {
            eprintln!("nas-mcp: internal error: registry check failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    let backend = match compose::open_backend(&state_dir, &resolved.profile.name) {
        Ok(b) => b,
        Err(e) => return fail(e),
    };
    // Every call re-reads config.toml for its policy (ADR-002 §4.4), so a
    // long-lived server never keeps using the startup profile.
    let invoker = LocalInvoker::new(Arc::clone(&registry), Arc::clone(&backend), resolved)
        .with_max_risk(opts.max_risk)
        .with_config_dir(&state_dir);
    let profile_name = invoker.profile().name.clone();
    eprintln!(
        "nas-mcp: serving {} tool(s) on stdio (profile `{}`, max-risk {}, approval {})",
        registry
            .iter()
            .filter(|c| is_listed(c, opts.max_risk))
            .count(),
        profile_name,
        opts.max_risk,
        opts.approval
    );

    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("nas-mcp: cannot start the async runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    let serve_opts = ServeOptions {
        max_risk: opts.max_risk,
    };
    let fault = compose::fault_injection_active(&*backend);
    let mut server =
        NasMcpServer::new(registry, Arc::new(invoker), serve_opts).with_fault_injection(fault);
    if opts.approval == ApprovalMode::Elicitation {
        server = server.with_elicitation(ElicitationApproval::new(backend, profile_name));
    }
    let result = runtime.block_on(serve(server));
    // Do not wait on a blocking stdin read if the service ended before EOF.
    runtime.shutdown_timeout(std::time::Duration::from_secs(1));
    match result {
        Ok(()) => {
            eprintln!("nas-mcp: stdin closed, exiting");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("nas-mcp: {e}");
            ExitCode::FAILURE
        }
    }
}
