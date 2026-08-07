use std::{env, fs, process::ExitCode};

use garudanet::research::run_research_benchmark;

fn main() -> ExitCode {
    let output = env::args().skip(1).collect::<Vec<_>>();
    let output_path = output
        .windows(2)
        .find(|pair| pair[0] == "--output")
        .map(|pair| pair[1].clone());
    let report = match run_research_benchmark() {
        Ok(report) => report,
        Err(error) => {
            eprintln!("research benchmark failed: {error}");
            return ExitCode::FAILURE;
        }
    };
    let json = match serde_json::to_string_pretty(&report) {
        Ok(json) => json,
        Err(error) => {
            eprintln!("could not serialize benchmark report: {error}");
            return ExitCode::FAILURE;
        }
    };
    if let Some(path) = output_path
        && let Err(error) = fs::write(&path, format!("{json}\n"))
    {
        eprintln!("could not write {path}: {error}");
        return ExitCode::FAILURE;
    }
    println!("{json}");
    let passed = report.security_cases.iter().all(|case| case.passed)
        && report
            .scale
            .iter()
            .all(|measurement| measurement.aggregate_correct)
        && report
            .packet_loss
            .iter()
            .all(|measurement| measurement.liveness_expected);
    if passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
