use serde::Serialize;
use std::env;
use std::fs;
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

mod cache;
mod distro;
mod enroll_http;
mod enrollment;
mod enrollment_flow;
mod http;
mod kev;
mod osv;
mod pipeline;
mod version;
mod vulncheck;

const SCHEMA_VERSION: &str = "0.1.0";
const DEFAULT_MAX_PACKAGES: usize = 100_000;
const MAX_COMMAND_OUTPUT_BYTES: usize = 32 * 1024 * 1024;
const COMMAND_TIMEOUT: Duration = Duration::from_secs(15);
/// dpkg's default administration directory. Used only to distinguish "no
/// packages installed" from "the package database is not there at all".
const DPKG_STATUS_DATABASE: &str = "/var/lib/dpkg/status";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct PackageRecord {
    name: String,
    version: String,
    architecture: String,
}

#[derive(Debug, Serialize)]
struct PackageInventory {
    manager: Option<&'static str>,
    count: usize,
    truncated: bool,
    warning: Option<String>,
    packages: Vec<PackageRecord>,
}

#[derive(Debug, Serialize)]
struct HostInventory {
    schema_version: &'static str,
    collected_at_unix: u64,
    platform: &'static str,
    architecture: &'static str,
    os_pretty_name: Option<String>,
    kernel_release: Option<String>,
    collection_mode: &'static str,
    package_inventory: PackageInventory,
}

#[derive(Debug)]
struct Args {
    include_packages: bool,
    max_packages: usize,
}

fn read_pretty_name() -> Option<String> {
    let contents = fs::read_to_string("/etc/os-release").ok()?;
    contents.lines().find_map(|line| {
        let value = line.strip_prefix("PRETTY_NAME=")?;
        let value = value.trim();
        let unquoted = if value.len() >= 2
            && ((value.starts_with('"') && value.ends_with('"'))
                || (value.starts_with('\'') && value.ends_with('\'')))
        {
            &value[1..value.len() - 1]
        } else {
            value
        };
        Some(unquoted.to_string())
    })
}

fn read_kernel_release() -> Option<String> {
    fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .map(|value| value.trim().to_string())
}

fn parse_dpkg_output(output: &str, max_packages: usize) -> PackageInventory {
    let mut packages = Vec::new();
    let mut truncated = false;

    for line in output.lines() {
        let fields: Vec<&str> = line.splitn(4, '\t').collect();
        if fields.len() != 4 || fields[0] != "installed" {
            continue;
        }

        let record = PackageRecord {
            name: fields[1].trim().to_string(),
            version: fields[2].trim().to_string(),
            architecture: fields[3].trim().to_string(),
        };
        if record.name.is_empty() || record.version.is_empty() {
            continue;
        }
        if packages.len() == max_packages {
            truncated = true;
            break;
        }
        packages.push(record);
    }

    PackageInventory {
        manager: Some("dpkg"),
        count: packages.len(),
        packages,
        truncated,
        warning: None,
    }
}

fn parse_rpm_output(output: &str, max_packages: usize) -> PackageInventory {
    let mut packages = Vec::new();
    let mut truncated = false;

    for line in output.lines() {
        let fields: Vec<&str> = line.splitn(3, '\t').collect();
        if fields.len() != 3 {
            continue;
        }
        let record = PackageRecord {
            name: fields[0].trim().to_string(),
            version: fields[1].trim().to_string(),
            architecture: fields[2].trim().to_string(),
        };
        if record.name.is_empty() || record.version.is_empty() {
            continue;
        }
        if packages.len() == max_packages {
            truncated = true;
            break;
        }
        packages.push(record);
    }

    PackageInventory {
        manager: Some("rpm"),
        count: packages.len(),
        packages,
        truncated,
        warning: None,
    }
}

/// SIGKILL, used to tear down a collector and everything it started.
const SIGKILL: i32 = 9;

extern "C" {
    /// POSIX kill(2). With a negative pid it signals the process group.
    fn kill(pid: i32, sig: i32) -> i32;
}

/// Start the collector in its own process group and, on failure or timeout,
/// signal the whole group.
///
/// `child.kill()` only reaches the direct child. A wrapper that spawns a
/// descendant (a shell script around a package manager, for example) leaves that
/// descendant running with the pipe open even after the child is gone. Starting
/// the child as its own group leader via `process_group(0)` makes
/// `kill(-pgid, SIGKILL)` reach every process the collector started.
fn kill_collector_group(child: &mut Child) {
    let group = child.id() as i32;
    // SAFETY: the child was spawned with process_group(0), so its pid is also
    // its process group id and a negative pid targets exactly that group. The
    // call touches no Rust memory and its result is intentionally ignored: the
    // group may already be gone, which is the outcome we want anyway.
    unsafe {
        kill(-pid_group(group), SIGKILL);
    }
    let _ = child.wait();
}

/// Kept separate so the negated pid is obvious at the call site.
fn pid_group(pid: i32) -> i32 {
    pid
}

fn run_read_only_command(candidates: &[&str], args: &[&str]) -> Result<Option<Vec<u8>>, String> {
    run_read_only_command_with_timeout(candidates, args, COMMAND_TIMEOUT)
}

fn run_read_only_command_with_timeout(
    candidates: &[&str],
    args: &[&str],
    timeout: Duration,
) -> Result<Option<Vec<u8>>, String> {
    let executable = candidates
        .iter()
        .copied()
        .find(|candidate| Path::new(candidate).is_file());
    let Some(executable) = executable else {
        return Ok(None);
    };

    let mut child = Command::new(executable)
        .args(args)
        // The collector must not inherit the caller's environment. Variables
        // such as DPKG_ADMINDIR or HOME (rpm reads ~/.rpmmacros, which can
        // redefine %_dbpath) let any wrapper redirect which package database is
        // read, and locale variables change sorting and error text. A cleared
        // environment with a fixed C locale keeps the inventory honest and
        // reproducible.
        .env_clear()
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .env("PATH", "/usr/bin:/bin")
        // own process group, so a timeout can tear down descendants too
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("could not run {}: {error}", executable))?;

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| format!("{} did not provide stdout", executable))?;
    let reader = thread::spawn(move || {
        let mut limited_stdout = stdout.take((MAX_COMMAND_OUTPUT_BYTES + 1) as u64);
        let mut bytes = Vec::new();
        limited_stdout
            .read_to_end(&mut bytes)
            .map(|_| bytes)
            .map_err(|error| format!("could not read command output: {error}"))
    });

    let started = Instant::now();
    let mut reader = Some(reader);
    let mut captured_output: Option<Result<Vec<u8>, String>> = None;
    let mut exit_status: Option<std::process::ExitStatus> = None;

    // The loop only ends when both the child has exited and its stdout has been
    // captured. Waiting for either one alone can block indefinitely: a wrapper
    // process can exit while a grandchild still holds the pipe open. The
    // deadline below therefore bounds the whole interaction, not just the child.
    while captured_output.is_none() || exit_status.is_none() {
        if captured_output.is_none() {
            let reader_finished = reader
                .as_ref()
                .map(|handle| handle.is_finished())
                .unwrap_or(false);
            if reader_finished {
                let handle = reader.take().expect("finished reader handle is present");
                captured_output = Some(match handle.join() {
                    Ok(result) => result,
                    Err(_) => {
                        kill_collector_group(&mut child);
                        return Err("output reader thread panicked".to_string());
                    }
                });
                match captured_output.as_ref().expect("output just stored") {
                    Ok(bytes) if bytes.len() > MAX_COMMAND_OUTPUT_BYTES => {
                        kill_collector_group(&mut child);
                        return Err(format!("{} output exceeded the safety limit", executable));
                    }
                    Err(error) => {
                        let error = error.clone();
                        kill_collector_group(&mut child);
                        return Err(error);
                    }
                    _ => {}
                }
            }
        }

        if exit_status.is_none() {
            match child.try_wait() {
                Ok(Some(status)) => exit_status = Some(status),
                Ok(None) => {}
                Err(error) => {
                    kill_collector_group(&mut child);
                    return Err(format!("could not check {} status: {error}", executable));
                }
            }
        }

        if captured_output.is_some() && exit_status.is_some() {
            break;
        }

        if started.elapsed() >= timeout {
            kill_collector_group(&mut child);
            // The reader thread is deliberately detached instead of joined: it
            // may be blocked on a pipe held open by a descendant process, and
            // waiting for it would defeat the timeout.
            drop(reader.take());
            return Err(format!(
                "{} exceeded the {} second time limit",
                executable,
                timeout.as_secs_f64()
            ));
        }

        thread::sleep(Duration::from_millis(25));
    }

    let status = exit_status.expect("exit status is present when the loop ends");
    let bytes = match captured_output {
        Some(Ok(bytes)) => bytes,
        Some(Err(error)) => return Err(error),
        None => return Err("command output was not captured".to_string()),
    };
    if !status.success() {
        return Err(format!("{} exited with status {}", executable, status));
    }
    Ok(Some(bytes))
}

fn collect_packages(max_packages: usize) -> PackageInventory {
    let dpkg_args = [
        "-W",
        "-f=${db:Status-Status}\\t${Package}\\t${Version}\\t${Architecture}\\n",
    ];
    match run_read_only_command(&["/usr/bin/dpkg-query", "/bin/dpkg-query"], &dpkg_args) {
        Ok(Some(bytes)) => {
            let output = String::from_utf8_lossy(&bytes);
            let mut inventory = parse_dpkg_output(&output, max_packages);
            // dpkg-query exits successfully and prints nothing when the status
            // database is missing. Reporting that as "no packages installed"
            // would turn into a false "nothing is affected" verdict later, so
            // an empty result without a status database is reported as unknown
            // data instead of a clean empty inventory.
            if inventory.count == 0 && !Path::new(DPKG_STATUS_DATABASE).is_file() {
                inventory.warning = Some(format!(
                    "dpkg status database not found at {DPKG_STATUS_DATABASE}; the empty inventory is not a statement about installed packages"
                ));
            }
            return inventory;
        }
        Err(error) => {
            return PackageInventory {
                manager: Some("dpkg"),
                count: 0,
                packages: Vec::new(),
                truncated: false,
                warning: Some(error),
            };
        }
        Ok(None) => {}
    }

    let rpm_args = [
        "-qa",
        "--qf",
        // %{EVR} emits "epoch:version-release" only when the epoch is non-zero,
        // so packages with epoch 1 (dbus-libs, gdbm-libs) compare correctly
        // against OSV ranges, which always carry the epoch.
        "%{NAME}\t%{EVR}\t%{ARCH}\n",
    ];
    match run_read_only_command(&["/usr/bin/rpm", "/bin/rpm"], &rpm_args) {
        Ok(Some(bytes)) => {
            let output = String::from_utf8_lossy(&bytes);
            parse_rpm_output(&output, max_packages)
        }
        Ok(None) => PackageInventory {
            manager: None,
            count: 0,
            packages: Vec::new(),
            truncated: false,
            warning: Some("no supported package manager found (dpkg-query or rpm)".to_string()),
        },
        Err(error) => PackageInventory {
            manager: Some("rpm"),
            count: 0,
            packages: Vec::new(),
            truncated: false,
            warning: Some(error),
        },
    }
}

fn parse_args_from<I>(arguments: I) -> Result<Args, String>
where
    I: IntoIterator<Item = String>,
{
    let mut include_packages = true;
    let mut max_packages = DEFAULT_MAX_PACKAGES;
    let mut args = arguments.into_iter();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                println!(
                    "Mendicant Bias Linux Agent {}\n\nUsage: mendicant-agent [--no-packages] [--max-packages N]\n\nOptions:\n  --no-packages      Skip installed package inventory\n  --max-packages N   Limit output to N package records\n  --help, -h         Show this help",
                    SCHEMA_VERSION
                );
                std::process::exit(0);
            }
            "--no-packages" => include_packages = false,
            "--max-packages" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--max-packages requires a number".to_string())?;
                max_packages = value
                    .parse::<usize>()
                    .map_err(|_| "--max-packages must be a positive integer".to_string())?;
                if !(1..=DEFAULT_MAX_PACKAGES).contains(&max_packages) {
                    return Err(format!(
                        "--max-packages must be between 1 and {DEFAULT_MAX_PACKAGES}"
                    ));
                }
            }
            _ => return Err(format!("unknown argument: {arg}; use --help")),
        }
    }

    Ok(Args {
        include_packages,
        max_packages,
    })
}

fn collected_at_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn build_inventory(args: &Args) -> HostInventory {
    let package_inventory = if args.include_packages {
        collect_packages(args.max_packages)
    } else {
        PackageInventory {
            manager: None,
            count: 0,
            packages: Vec::new(),
            truncated: false,
            warning: None,
        }
    };

    HostInventory {
        schema_version: SCHEMA_VERSION,
        collected_at_unix: collected_at_unix(),
        platform: env::consts::OS,
        architecture: env::consts::ARCH,
        os_pretty_name: read_pretty_name(),
        kernel_release: read_kernel_release(),
        collection_mode: "read-only-minimal",
        package_inventory,
    }
}

/// `mendicant-agent enroll status` - what state is this device in, and what next?
///
/// Deliberately read-only: it never creates a key, never claims and never signs. An
/// operator can always ask where a device stands without the risk of changing it.
fn run_enroll(args: Vec<String>) -> i32 {
    let storage = enrollment::Storage::default_location();

    match args.first().map(String::as_str) {
        Some("status") | None => {
            let state = match storage.load_state() {
                Ok(state) => state,
                Err(error) => {
                    eprintln!("error: {error}");
                    return 1;
                }
            };
            let has_key = storage.has_identity();
            println!("state:      {}", state.state);
            println!("identity:   {}", if has_key { "present" } else { "absent" });
            println!(
                "may transmit: {}",
                if state.state.may_transmit() {
                    "yes"
                } else {
                    "no"
                }
            );
            if let Some(device) = &state.device_id {
                println!("device id:  {device}");
            }
            if let Some(tenant) = &state.tenant_id {
                println!("tenant id:  {tenant}");
            }
            if let Some(version) = state.consent_version {
                println!("consent:    version {version}");
            }
            println!("directory:  {}", storage.directory().display());
            0
        }
        Some("init") => {
            // Creates the identity once. A second run must fail, not replace.
            match storage.create_identity() {
                Ok(signing) => {
                    println!("identity created in {}", storage.directory().display());
                    println!("public key: {}", enrollment::public_key_b64(&signing));
                    0
                }
                Err(enrollment::EnrollmentError::AlreadyEnrolled) => {
                    eprintln!("refused: an identity already exists - it will not be replaced");
                    1
                }
                Err(error) => {
                    eprintln!("error: {error}");
                    1
                }
            }
        }
        Some("path") => {
            println!("{}", storage.directory().display());
            0
        }
        Some("claim") | Some("complete") => {
            let action = args[0].clone();
            match parse_enroll_args(&args[1..]) {
                Ok(options) => run_enroll_flow(&storage, &action, &options),
                Err(message) => {
                    eprintln!("error: {message}");
                    2
                }
            }
        }
        Some(other) => {
            eprintln!("error: unknown enroll subcommand '{other}' (expected: status, init, path)");
            2
        }
    }
}

/// Options for `enroll claim` and `enroll complete`.
struct EnrollOptions {
    secret: String,
    server: String,
    ca: PathBuf,
    cert: PathBuf,
    key: PathBuf,
}

fn parse_enroll_args(args: &[String]) -> Result<EnrollOptions, String> {
    let mut secret = None;
    let mut server = None;
    let mut ca = None;
    let mut cert = None;
    let mut key = None;

    let mut index = 0;
    while index < args.len() {
        let flag = args[index].as_str();
        let value = args
            .get(index + 1)
            .ok_or_else(|| format!("{flag} needs a value"))?
            .clone();
        match flag {
            "--secret" => secret = Some(value),
            "--server" => server = Some(value),
            "--ca" => ca = Some(PathBuf::from(value)),
            "--cert" => cert = Some(PathBuf::from(value)),
            "--key" => key = Some(PathBuf::from(value)),
            other => return Err(format!("unknown option '{other}'")),
        }
        index += 2;
    }

    Ok(EnrollOptions {
        secret: secret.ok_or("--secret is required")?,
        server: server.ok_or("--server is required")?,
        ca: ca.ok_or("--ca is required")?,
        cert: cert.ok_or("--cert is required")?,
        key: key.ok_or("--key is required")?,
    })
}

/// Claim or complete, over mTLS. Prints what happened and why it did not.
fn run_enroll_flow(storage: &enrollment::Storage, action: &str, options: &EnrollOptions) -> i32 {
    let material = enroll_http::TlsMaterial {
        ca_pem: options.ca.clone(),
        cert_pem: options.cert.clone(),
        key_pem: options.key.clone(),
    };
    let api = match enroll_http::HttpEnrollApi::new(&options.server, &material) {
        Ok(api) => api,
        Err(error) => {
            eprintln!("error: {error}");
            return 1;
        }
    };

    let client = enrollment_flow::EnrollmentClient::new(storage, &api, env!("CARGO_PKG_VERSION"));

    let result = if action == "claim" {
        client.claim(&options.secret)
    } else {
        client.complete(&options.secret)
    };

    match result {
        Ok(state) => {
            println!("state: {}", state.state);
            println!(
                "may transmit: {}",
                if state.state.may_transmit() {
                    "yes"
                } else {
                    "no"
                }
            );
            if let Some(device) = state.device_id {
                println!("device id: {device}");
            }
            match client.next_step() {
                Ok(step) => println!("next: {step}"),
                Err(error) => eprintln!("warning: {error}"),
            }
            0
        }
        Err(error) => {
            eprintln!("error: {error}");
            1
        }
    }
}

fn main() {
    let mut raw: Vec<String> = env::args().skip(1).collect();
    if raw.first().map(String::as_str) == Some("vuln-check") {
        raw.remove(0);
        std::process::exit(run_vuln_check(raw));
    }
    if raw.first().map(String::as_str) == Some("enroll") {
        raw.remove(0);
        std::process::exit(run_enroll(raw));
    }

    match parse_args_from(raw) {
        Ok(args) => match serde_json::to_string_pretty(&build_inventory(&args)) {
            Ok(json) => println!("{json}"),
            Err(error) => {
                eprintln!("error: could not serialize inventory: {error}");
                std::process::exit(1);
            }
        },
        Err(error) => {
            eprintln!("error: {error}");
            std::process::exit(2);
        }
    }
}

/// Phase 2 entry point: match the local package inventory against advisories.
///
/// Default mode is offline and cache-only. `--online` is the only path that
/// touches the network, and `--dry-run` prints the exact payload first.
fn run_vuln_check(arguments: Vec<String>) -> i32 {
    let mut options = pipeline::Options::default();
    let mut cache_dir: Option<String> = None;
    let mut max_packages = DEFAULT_MAX_PACKAGES;
    let mut json_only = false;

    let mut iter = arguments.into_iter();
    while let Some(argument) = iter.next() {
        match argument.as_str() {
            "--online" => options.online = true,
            "--dry-run" => {
                options.dry_run = true;
                options.online = true;
            }
            "--refresh" => options.refresh = true,
            "--json" => json_only = true,
            "--cache-dir" => match iter.next() {
                Some(value) => cache_dir = Some(value),
                None => {
                    eprintln!("error: --cache-dir requires a path");
                    return 2;
                }
            },
            "--max-age-seconds" => match iter.next().and_then(|value| value.parse::<u64>().ok()) {
                Some(value) => options.max_age_seconds = value,
                None => {
                    eprintln!("error: --max-age-seconds requires a number");
                    return 2;
                }
            },
            "--max-packages" => match iter.next().and_then(|value| value.parse::<usize>().ok()) {
                Some(value) if (1..=DEFAULT_MAX_PACKAGES).contains(&value) => max_packages = value,
                _ => {
                    eprintln!("error: --max-packages must be between 1 and {DEFAULT_MAX_PACKAGES}");
                    return 2;
                }
            },
            "--help" | "-h" => {
                println!(
                    "mendant-agent vuln-check [--online] [--dry-run] [--refresh]\n\
                     \n  --online           query osv.dev (default: cache only, nothing leaves this host)\n  --dry-run          print the exact query payload and stop\n  --refresh          ignore cached advisory indexes\n  --cache-dir DIR    where cached advisories live\n  --max-age-seconds N  freshness limit (default {})\n  --max-packages N   limit the inventory\n  --json             only print JSON (no human summary)",
                    cache::DEFAULT_MAX_AGE_SECONDS
                );
                return 0;
            }
            other => {
                eprintln!("error: unknown argument '{other}'; use --help");
                return 2;
            }
        }
    }

    if options.refresh && !options.online {
        eprintln!("error: --refresh requires --online (an offline run has nothing to refresh)");
        return 2;
    }

    let inventory = collect_inventory(max_packages);
    let packages: Vec<pipeline::PackageRef> = inventory
        .packages
        .iter()
        .map(|record| pipeline::PackageRef {
            name: record.name.clone(),
            version: record.version.clone(),
            architecture: record.architecture.clone(),
        })
        .collect();
    let manager = inventory.manager.unwrap_or("none");
    let release = distro::OsRelease::read_default_path();
    let root = cache_dir.unwrap_or_else(default_cache_dir);
    let cache = cache::Cache::new(root);
    let transport = http::HttpsTransport::new();
    let client = osv::OsvClient::new(transport, pipeline::OSV_BASE_URL);

    let inventory_warning = inventory.warning.clone();
    let inventory_truncated = inventory.truncated;
    let mut outcome = pipeline::run(
        &cache,
        &client,
        &packages,
        &release,
        manager,
        &options,
        cache::now_unix(),
    );
    // A failing collector must not look like a clean result.
    pipeline::apply_inventory_status(
        &mut outcome.report,
        inventory_warning.as_deref(),
        inventory_truncated,
    );

    if let Some(preview) = outcome.preview {
        match serde_json::to_string_pretty(&preview) {
            Ok(json) => println!("{json}"),
            Err(error) => {
                eprintln!("error: could not serialize payload preview: {error}");
                return 1;
            }
        }
        eprintln!(
            "dry run: {} queries would be sent to {}; nothing was transmitted",
            preview.queries.len(),
            preview.endpoint
        );
        return 0;
    }

    let report = &outcome.report;
    if !json_only {
        eprintln!(
            "check complete: {} packages, {} advisories, {} affected, {} not affected, {} without match, {} unknown, {} stale",
            report.summary.packages_checked,
            report.summary.advisories_considered,
            report.summary.affected,
            report.summary.not_affected,
            report.summary.no_known_match,
            report.summary.unknown,
            report.summary.stale
        );
        if let Some(issue) = &report.mapping_issue {
            eprintln!("note: {} — {}", issue.code, issue.detail);
        }
    }
    match serde_json::to_string_pretty(report) {
        Ok(json) => {
            println!("{json}");
            if report.inventory_warning.is_some() {
                // documented in --help: 4 = the inventory could not be read
                4
            } else {
                0
            }
        }
        Err(error) => {
            eprintln!("error: could not serialize report: {error}");
            1
        }
    }
}

fn collect_inventory(max_packages: usize) -> PackageInventory {
    let args = Args {
        include_packages: true,
        max_packages,
    };
    build_inventory(&args).package_inventory
}

fn default_cache_dir() -> String {
    if let Ok(base) = env::var("XDG_CACHE_HOME") {
        if !base.is_empty() {
            return format!("{base}/mendicant-bias");
        }
    }
    let home = env::var("HOME").unwrap_or_else(|_| ".".to_string());
    format!("{home}/.cache/mendicant-bias")
}

#[cfg(test)]
mod tests {
    use super::{parse_args_from, parse_dpkg_output, parse_rpm_output, PackageRecord};
    use std::time::Instant;

    #[test]
    fn dpkg_parser_keeps_only_installed_packages() {
        let sample = concat!(
            "installed\tbash\t5.2.15-2+b2\tamd64\n",
            "config-files\toldpkg\t1.0\tamd64\n",
            "installed\tcoreutils\t9.1-1\tamd64\n"
        );
        let result = parse_dpkg_output(sample, 10);
        assert_eq!(result.manager, Some("dpkg"));
        assert_eq!(result.count, 2);
        assert_eq!(result.packages[0].name, "bash");
    }

    #[test]
    fn rpm_parser_obeys_package_limit() {
        let sample = "bash\t5.2-1\tx86_64\ncoreutils\t9.1-1\tx86_64\n";
        let result = parse_rpm_output(sample, 1);
        assert_eq!(result.count, 1);
        assert!(result.truncated);
    }

    #[test]
    fn json_serialization_round_trips_control_characters() {
        let original = "line one\nquote: \"slash: \\";
        let encoded = serde_json::to_string(original).expect("serialize string");
        let decoded: String = serde_json::from_str(&encoded).expect("parse string");
        assert_eq!(decoded, original);
    }

    #[test]
    fn dpkg_parser_marks_results_truncated_at_the_limit() {
        let sample = "installed\tbash\t5.2\tamd64\ninstalled\tcoreutils\t9.1\tamd64\n";
        let result = parse_dpkg_output(sample, 1);
        assert_eq!(result.count, 1);
        assert!(result.truncated);
    }

    #[test]
    fn argument_parser_accepts_package_inventory_options() {
        let args = parse_args_from([
            "--no-packages".to_string(),
            "--max-packages".to_string(),
            "250".to_string(),
        ])
        .expect("arguments should be accepted");
        assert!(!args.include_packages);
        assert_eq!(args.max_packages, 250);
    }

    #[test]
    fn argument_parser_rejects_zero_and_values_above_the_cap() {
        let zero = parse_args_from(["--max-packages".to_string(), "0".to_string()]);
        assert!(zero.is_err());

        let too_many = parse_args_from([
            "--max-packages".to_string(),
            (super::DEFAULT_MAX_PACKAGES + 1).to_string(),
        ]);
        assert!(too_many.is_err());
    }

    #[test]
    fn argument_parser_rejects_unknown_arguments() {
        let result = parse_args_from(["--run-command".to_string()]);
        assert!(result.is_err());
    }

    #[test]
    fn package_record_serializes_to_inventory_field_names() {
        let record = PackageRecord {
            name: "bash".to_string(),
            version: "5.2.15".to_string(),
            architecture: "amd64".to_string(),
        };
        let value = serde_json::to_value(record).expect("serialize package record");
        assert_eq!(value["name"], "bash");
        assert_eq!(value["version"], "5.2.15");
        assert_eq!(value["architecture"], "amd64");
    }

    // Regression: a hanging collector must not block past its deadline. Before
    // the fix the reader thread was joined even after the timeout fired, so a
    // child holding the pipe open kept the agent alive far beyond the limit.
    #[test]
    fn hanging_collector_is_abandoned_at_the_deadline() {
        let started = std::time::Instant::now();
        let result = super::run_read_only_command_with_timeout(
            &["/bin/sleep"],
            &["10"],
            std::time::Duration::from_secs(1),
        );
        let elapsed = started.elapsed();
        assert!(result.is_err(), "hanging command must report an error");
        assert!(
            elapsed < std::time::Duration::from_secs(4),
            "collector must be abandoned near its timeout, took {elapsed:?}"
        );
    }

    // Regression: a wrapper that exits immediately while a grandchild keeps the
    // stdout pipe open. The wait for output must be bounded as well.
    #[test]
    fn inherited_stdout_holder_cannot_stall_the_collector() {
        let started = std::time::Instant::now();
        let result = super::run_read_only_command_with_timeout(
            &["/bin/sh"],
            &["-c", "sleep 10 >&1 & exit 0"],
            std::time::Duration::from_secs(1),
        );
        let elapsed = started.elapsed();
        assert!(result.is_err(), "stalled pipe must report an error");
        assert!(
            elapsed < std::time::Duration::from_secs(4),
            "collector must not wait on inherited stdout, took {elapsed:?}"
        );
    }

    #[test]
    fn missing_binary_is_reported_as_unavailable() {
        let result = super::run_read_only_command_with_timeout(
            &["/nonexistent/definitely-not-here"],
            &[],
            std::time::Duration::from_millis(200),
        );
        assert!(matches!(result, Ok(None)));
    }

    // Regression: the RPM collector used "%{VERSION}-%{RELEASE}", which drops
    // the epoch. Three packages in this real Rocky 9 database carry epoch 1, and
    // without it every OSV range comparison treats them as epoch 0.
    // The fixture is genuine output of `rpm -qa --qf '%{NAME}\t%{EVR}\t%{ARCH}'`.
    #[test]
    fn rpm_parser_preserves_the_epoch_from_real_output() {
        let output = include_str!("../../../tests/fixtures/rpm-qa-rocky9.txt");
        let inventory = parse_rpm_output(output, 1000);
        assert!(
            inventory.count >= 40,
            "fixture should hold the full package set"
        );

        let dbus = inventory
            .packages
            .iter()
            .find(|package| package.name == "dbus-libs")
            .expect("dbus-libs is part of the fixture");
        assert_eq!(dbus.version, "1:1.12.20-10.el9");

        let with_epoch: Vec<&str> = inventory
            .packages
            .iter()
            .filter(|package| package.version.contains(':'))
            .map(|package| package.name.as_str())
            .collect();
        assert_eq!(
            with_epoch.len(),
            3,
            "openssl-libs, dbus-libs and gdbm-libs carry epoch 1"
        );
    }

    // Regression for the reported orphan case: a wrapper starts a descendant and
    // waits for it. Killing only the child left the descendant running with the
    // pipe open. The collector now starts in its own process group and the group
    // is signalled on timeout, so nothing survives.
    #[test]
    fn timeout_terminates_the_whole_collector_group() {
        let marker = "sleep 321";
        // precondition: no stale probe process from an earlier run
        let pre = std::process::Command::new("/bin/pgrep")
            .arg("-f")
            .arg(marker)
            .output()
            .expect("pgrep available");
        assert!(
            pre.stdout.is_empty(),
            "a probe process from an earlier run is still alive; clean it up first"
        );

        let started = Instant::now();
        let result = super::run_read_only_command_with_timeout(
            // sh stays alive waiting for its child and keeps stdout open
            &["/bin/sh"],
            &["-c", "sleep 321 & wait"],
            std::time::Duration::from_millis(500),
        );
        let elapsed = started.elapsed();
        assert!(result.is_err(), "the wrapper must be reported as timed out");
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "the deadline must hold, took {elapsed:?}"
        );

        // give the kernel a moment to reap the group
        std::thread::sleep(std::time::Duration::from_millis(250));
        let after = std::process::Command::new("/bin/pgrep")
            .arg("-f")
            .arg(marker)
            .output()
            .expect("pgrep available");
        assert!(
            after.stdout.is_empty(),
            "descendant survived the timeout: {}",
            String::from_utf8_lossy(&after.stdout)
        );
    }

    // Regression: the collector used to inherit the caller's environment, so a
    // wrapper could redirect package data (DPKG_ADMINDIR) or rpm macros (HOME)
    // and silently change what the inventory reports.
    #[test]
    fn collector_does_not_inherit_the_caller_environment() {
        std::env::set_var("MENDICANT_AUDIT_PROBE", "leaked");

        let result = super::run_read_only_command_with_timeout(
            &["/bin/sh"],
            &[
                "-c",
                "printf '%s|%s|%s' \"${MENDICANT_AUDIT_PROBE:-unset}\" \"${DPKG_ADMINDIR:-unset}\" \"${LC_ALL:-unset}\"",
            ],
            std::time::Duration::from_secs(5),
        )
        .expect("probe command should run")
        .expect("probe command should produce output");
        let text = String::from_utf8_lossy(&result).to_string();

        assert_eq!(
            text, "unset|unset|C",
            "collector inherited environment values: {text}"
        );
    }

    // The fixed locale must survive even if the caller exports a different one,
    // otherwise error text and sorting depend on the host setup.
    #[test]
    fn collector_forces_a_stable_locale() {
        std::env::set_var("LC_ALL", "de_DE.UTF-8");

        let result = super::run_read_only_command_with_timeout(
            &["/bin/sh"],
            &["-c", "printf '%s' \"${LC_ALL:-unset}\""],
            std::time::Duration::from_secs(5),
        )
        .expect("probe command should run")
        .expect("probe command should produce output");
        assert_eq!(String::from_utf8_lossy(&result), "C");
    }
}
