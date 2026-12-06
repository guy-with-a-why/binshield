//! Audits an ELF binary's exploit mitigations.

use std::process::ExitCode;

fn main() -> ExitCode {
    let args = binshield::cli::args().run();
    match binshield::cli::run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("binshield: {}", binshield::cli::chain(&e));
            ExitCode::FAILURE
        }
    }
}
