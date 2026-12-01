mod check;
mod http;
mod json;

use std::env;
use std::io::IsTerminal;
use std::process::ExitCode;

#[derive(Debug, PartialEq, Eq)]
enum Action {
    Help,
    Version,
    Check {
        json_output: bool,
        no_color: bool,
    },
    Query {
        target: Option<String>,
        no_color: bool,
    },
}

fn parse_args<I>(args: I) -> Result<Action, String>
where
    I: IntoIterator<Item = String>,
{
    let mut target: Option<String> = None;
    let mut no_color = false;
    let mut do_check = false;
    let mut json_output = false;

    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => return Ok(Action::Help),
            "-V" | "--version" => return Ok(Action::Version),
            "-c" | "--check" => do_check = true,
            "--json" => json_output = true,
            "--no-color" => no_color = true,
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option: {flag}"));
            }
            _ => {
                if target.is_some() {
                    return Err(format!("unexpected extra argument: {arg}"));
                }
                target = Some(arg);
            }
        }
    }

    if do_check {
        if target.is_some() {
            return Err("--check cannot be combined with an IP_ADDRESS argument".to_string());
        }
        return Ok(Action::Check {
            json_output,
            no_color,
        });
    }

    Ok(Action::Query { target, no_color })
}

fn print_help() {
    println!(
        "Usage: ip-info [OPTIONS] [IP_ADDRESS]\n\
         \n\
         Fetch IP address information from ip-api.com or run a full self-trace audit.\n\
         \n\
         Arguments:\n\
         \x20 [IP_ADDRESS]  Optional IP address or domain (defaults to your own IP)\n\
         \n\
         Options:\n\
         \x20 -c, --check   Trace own IP, DNS/EDNS leaks, proxy/VPN, network, timezone, OS & identity\n\
         \x20 --json        Output --check report as JSON\n\
         \x20 --no-color    Disable ANSI color output\n\
         \x20 -h, --help    Print help\n\
         \x20 -V, --version Print version"
    );
}

fn run() -> Result<(), String> {
    let action = parse_args(env::args().skip(1))?;
    let is_tty = std::io::stdout().is_terminal() && env::var_os("NO_COLOR").is_none();

    match action {
        Action::Help => {
            print_help();
            Ok(())
        }
        Action::Version => {
            println!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Action::Check {
            json_output,
            no_color,
        } => {
            let use_color = !no_color && is_tty;
            let report = check::run_check();
            if json_output {
                let val = check::to_json_value(&report);
                println!("{}", json::format_pretty(&val, use_color));
            } else {
                println!("{}", check::format_human(&report, use_color));
            }
            Ok(())
        }
        Action::Query { target, no_color } => {
            let use_color = !no_color && is_tty;
            let api_url =
                env::var("IP_API_URL").unwrap_or_else(|_| http::DEFAULT_API_URL.to_string());
            let endpoint = http::Endpoint::parse(&api_url)?;
            let body = http::fetch_ip_info(&endpoint, target.as_deref())?;
            let parsed = json::parse(&body).map_err(|e| format!("invalid JSON response: {e}"))?;
            println!("{}", json::format_pretty(&parsed, use_color));
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    if let Err(err) = run() {
        eprintln!("Error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cli_arguments() {
        assert_eq!(
            parse_args(Vec::<String>::new()).unwrap(),
            Action::Query {
                target: None,
                no_color: false,
            }
        );
        assert_eq!(
            parse_args(vec!["8.8.8.8".into()]).unwrap(),
            Action::Query {
                target: Some("8.8.8.8".into()),
                no_color: false,
            }
        );
        assert_eq!(
            parse_args(vec!["--no-color".into(), "1.1.1.1".into()]).unwrap(),
            Action::Query {
                target: Some("1.1.1.1".into()),
                no_color: true,
            }
        );
        assert_eq!(
            parse_args(vec!["--check".into()]).unwrap(),
            Action::Check {
                json_output: false,
                no_color: false,
            }
        );
        assert_eq!(
            parse_args(vec!["-c".into(), "--json".into(), "--no-color".into()]).unwrap(),
            Action::Check {
                json_output: true,
                no_color: true,
            }
        );
        assert!(parse_args(vec!["--check".into(), "8.8.8.8".into()]).is_err());
        assert_eq!(parse_args(vec!["--help".into()]).unwrap(), Action::Help);
        assert_eq!(parse_args(vec!["-V".into()]).unwrap(), Action::Version);
        assert!(parse_args(vec!["--bogus".into()]).is_err());
        assert!(parse_args(vec!["8.8.8.8".into(), "1.1.1.1".into()]).is_err());
    }
}
