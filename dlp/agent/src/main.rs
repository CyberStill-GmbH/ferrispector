use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use rabbitdlp_agent::{emit_jsonl, endpoint_name, load_policy, scan_file};

fn main() -> ExitCode {
    match run(env::args().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Vec<String>) -> Result<(), String> {
    if args.first().map(String::as_str) != Some("scan") {
        return Err(usage());
    }

    let mut policy = None;
    let mut rules = Vec::new();
    let mut file = None;
    let mut events = None;
    let mut endpoint = None;
    let mut index = 1;
    while index < args.len() {
        match args[index].as_str() {
            "--policy" => {
                policy =
                    Some(PathBuf::from(take(&args, &mut index, "--policy")?));
            }
            "--rules" => {
                rules.push(PathBuf::from(take(&args, &mut index, "--rules")?));
            }
            "--file" => {
                file = Some(PathBuf::from(take(&args, &mut index, "--file")?));
            }
            "--events" => {
                events =
                    Some(PathBuf::from(take(&args, &mut index, "--events")?));
            }
            "--endpoint" => {
                endpoint = Some(take(&args, &mut index, "--endpoint")?);
            }
            other => {
                return Err(format!("unknown argument: {other}\n{}", usage()))
            }
        }
        index += 1;
    }

    let policy_path = policy.ok_or_else(usage)?;
    let file_path = file.ok_or_else(usage)?;
    if rules.is_empty() {
        return Err(usage());
    }

    let loaded = load_policy(&policy_path, &rules)
        .map_err(|error| error.to_string())?;
    let host = endpoint.unwrap_or_else(endpoint_name);
    let outcome = scan_file(&loaded, &file_path, &host);

    if let Some(path) = events {
        emit_jsonl(&path, &outcome.events)
            .map_err(|error| error.to_string())?;
    } else {
        for event in &outcome.events {
            println!(
                "{}",
                event.to_json_line().map_err(|error| error.to_string())?
            );
        }
    }
    Ok(())
}

fn take(
    args: &[String],
    index: &mut usize,
    flag: &str,
) -> Result<String, String> {
    *index += 1;
    args.get(*index).cloned().ok_or_else(|| format!("{flag} requires a value"))
}

fn usage() -> String {
    "usage: rabbitdlp-agent scan --policy <json> --rules <yar-or-yarc> [--rules <path>] --file <path> [--events <jsonl>] [--endpoint <name>]".to_string()
}
