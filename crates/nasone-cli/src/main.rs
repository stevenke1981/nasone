use std::process::ExitCode;

fn main() -> ExitCode {
    let code = nasone_cli::main_entry();
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}
