use std::process::ExitCode;

use rust_dedublicator_hex::cli::{self, CliAction};
use rust_dedublicator_hex::pipeline;

fn main() -> ExitCode {
    match cli::parse_args() {
        Ok(CliAction::ExitOk) => ExitCode::SUCCESS,
        Ok(CliAction::Run(cfg)) => match pipeline::run(&cfg) {
            Ok(_) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("ERROR: {e}");
                ExitCode::FAILURE
            }
        },
        Err(e) => {
            eprintln!("ARGUMENT ERROR: {e}");
            ExitCode::FAILURE
        }
    }
}
