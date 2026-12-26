use std::process::ExitCode;

use clap::Parser;
use prsocial_cli::{Cli, execute, production_runtime};
use prsocial_core::EnvSecretProvider;

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            let code = if err.use_stderr() { 2 } else { 0 };
            let _ = err.print();
            return ExitCode::from(code);
        }
    };
    let runtime = production_runtime();
    let secrets = EnvSecretProvider;
    match execute(cli, runtime.as_deref(), &secrets) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
