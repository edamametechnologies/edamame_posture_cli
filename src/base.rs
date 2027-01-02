use crate::ERROR_CODE_MISMATCH;
use crate::ERROR_CODE_PARAM;
use crate::ERROR_CODE_SERVER_ERROR;
use edamame_core::api::api_core::*;
use edamame_core::api::api_flodbadd::*;
use edamame_core::api::api_score::*;
use edamame_core::api::api_score_threats::*;
use edamame_core::api::api_trust::*;
use indicatif::{ProgressBar, ProgressStyle};
use serde_json;
use std::thread::sleep;
use std::time::Duration;
use sysinfo::{CpuRefreshKind, Disks, MemoryRefreshKind, Networks, RefreshKind, System};

pub fn base_get_score(progress_bar: bool) {
    // Request a score computation
    compute_score();

    let total_steps = 100;
    let pb = ProgressBar::new(total_steps);
    pb.set_style(ProgressStyle::default_bar()
        .template("{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {pos:>7}/{len:7} ({eta})")
        .expect("failed to set progress style")
        .progress_chars("#>-"));

    let mut score = get_score(false, false);
    while score.compute_in_progress {
        if progress_bar {
            pb.set_position(score.compute_progress_percent as u64);
        }
        sleep(Duration::from_millis(100));
        score = get_score(false, false);
    }

    // Make sure we have the final score
    score = get_score(true, false);
    let url = get_threats_url().to_string();
    // Pretty print the final score with important details
    println!("Security Score summary:");
    println!("{}", score);
    println!("Model URL: {}", url);
}

pub fn base_get_system_info() {
    // The memory and the CPUs: the only parts of it shown below.
    let sys = System::new_with_specifics(
        RefreshKind::nothing()
            .with_memory(MemoryRefreshKind::everything())
            .with_cpu(CpuRefreshKind::nothing()),
    );

    println!("System information:");
    // RAM and swap information
    if let Ok(sys) = &sys {
        println!("  - Total memory: {} bytes", sys.total_memory());
        println!("  - Used memory : {} bytes", sys.used_memory());
        println!("  - Total swap  : {} bytes", sys.total_swap());
        println!("  - Used swap   : {} bytes", sys.used_swap());
    }

    // Display system information
    println!("  - System name:             {:?}", System::name().ok());
    println!(
        "  - System kernel version:   {:?}",
        System::kernel_version().ok()
    );
    println!(
        "  - System OS version:       {:?}",
        System::os_version().ok()
    );
    println!(
        "  - System host name:        {:?}",
        System::host_name().ok()
    );

    // Number of CPUs
    if let Ok(sys) = &sys {
        println!("  - NB CPUs: {}", sys.cpus().len());
    }

    // We display all disks' information
    println!("  - Disks:");
    for disk in Disks::new_with_refreshed_list().iter().flatten() {
        println!("    - {disk:?}");
    }

    // Network interfaces name
    println!("  - Networks:");
    for (interface_name, _data) in Networks::new_with_refreshed_list().iter().flatten() {
        println!("    - {}", interface_name.to_string_lossy());
    }

    // Platform-specific information
    #[cfg(target_os = "macos")]
    {
        use std::process::Command;

        let output = Command::new("system_profiler")
            .arg("SPHardwareDataType")
            .output()
            .expect("Failed to execute command");

        println!("macOS specific information:");
        println!("  - System profiler hardware data:");
        println!("{}", String::from_utf8_lossy(&output.stdout));
    }

    #[cfg(target_os = "linux")]
    {
        use std::fs;

        let cpuinfo = fs::read_to_string("/proc/cpuinfo").expect("Failed to read /proc/cpuinfo");

        println!("Linux specific information:");
        println!("  - CPU information from /proc/cpuinfo:");
        println!("{}", cpuinfo);
    }

    #[cfg(target_os = "windows")]
    {
        use std::process::Command;

        let output = Command::new("powershell")
            .arg("-Command")
            .arg("Get-WmiObject -Class Win32_ComputerSystem | Select-Object -Property Model")
            .output()
            .expect("Failed to execute command");

        println!("Windows specific information:");
        println!("  - Computer system model from WMI:");
        println!("{}", String::from_utf8_lossy(&output.stdout));
    }
}

pub fn base_remediate_threat(threat_id: String) -> i32 {
    let result = remediate(threat_id.clone(), true);
    if result.success {
        if result.validated {
            println!("Threat {} remediated successfully", threat_id);
            0
        } else {
            eprintln!("Threat {} remediated, but validation failed", threat_id);
            return ERROR_CODE_MISMATCH;
        }
    } else {
        eprintln!("Error remediating threat: {}", threat_id);
        1
    }
}

pub fn base_rollback_threat(threat_id: String) -> i32 {
    let result = rollback(threat_id.clone(), true);
    if result.success {
        if result.validated {
            eprintln!("Threat {} rolled back, but validation failed", threat_id);
            return ERROR_CODE_MISMATCH;
        } else {
            println!("Threat {} rolled back successfully", threat_id);
            return 0;
        }
    } else {
        eprintln!("Error rolling back threat: {}", threat_id);
        return ERROR_CODE_PARAM;
    }
}

pub fn base_list_threats() {
    // Call the score API without computing
    let score = get_score(false, false);

    println!("Threats:");
    for threat in score.threats.iter() {
        println!("- {}", threat.name);
    }
}

pub fn base_get_threat_info(threat_id: String) {
    // Call the score API without computing
    let score = get_score(false, false);

    // Find the threat in the score
    let threat_info = match score.threats.iter().find(|t| t.name == threat_id) {
        Some(threat) => threat,
        None => {
            eprintln!("Threat {} not found", threat_id);
            return;
        }
    };

    println!("Threat information: {}", threat_info);
}

pub fn base_remediate(remediations_to_skip: &str) {
    println!("Score before remediation:");
    println!("-------------------------");
    println!();

    // Show the score before remediation
    base_get_score(false);

    // Get the score
    let score = get_score(true, false);

    // Print the threats that can be remediated
    println!("Threats that can be remediated:");
    for metric in score.auto_remediate.iter() {
        println!("  - {}", metric.name);
    }

    // Extract the remediations to skip
    let remediations_to_skip = remediations_to_skip.split(',').collect::<Vec<&str>>();

    println!();
    println!("Remediating threats:");
    for metric in score.auto_remediate.iter() {
        if !remediations_to_skip.contains(&metric.name.as_str()) {
            println!("  - {}", metric.name);
            remediate(metric.name.clone(), true);
        }
    }

    println!();
    println!("Score after remediation:");
    println!("------------------------");

    // Show the score after remediation
    base_get_score(false);
}

pub fn base_capture(seconds: u64, whitelist_name: &str, zeek_format: bool, local_traffic: bool) {
    // Start capturing packets
    set_whitelist(whitelist_name.to_string());
    // Filter sessions based on local_traffic
    set_filter(if local_traffic {
        SessionFilterAPI::All
    } else {
        SessionFilterAPI::GlobalOnly
    });
    start_capture();

    // Wait for the specified number of seconds
    sleep(Duration::from_secs(seconds));

    // Stop capturing packets
    stop_capture();

    // Display the captured connections
    let sessions = get_sessions();

    let sessions = if zeek_format {
        format_sessions_zeek(sessions)
    } else {
        format_sessions_log(sessions)
    };
    for session in sessions.iter() {
        println!("{}", session);
    }
}

pub fn base_lanscan() {
    // The network, has been set, consent has been granted and a scan has been requested if needed
    let total_steps = 100;
    let pb = ProgressBar::new(total_steps);
    pb.set_style(ProgressStyle::default_bar()
        .template("{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {pos:>7}/{len:7} ({eta})")
        .expect("failed to set progress style")
        .progress_chars("#>-"));

    // Wait completion of the scan
    let mut devices = get_lanscan(false, false, false);
    println!("Waiting for LAN scan to complete...");
    while devices.scan_in_progress {
        pb.set_position(devices.scan_progress_percent as u64);
        sleep(Duration::from_secs(5));
        devices = get_lanscan(false, false, false);
    }

    // Display the devices
    println!("LAN scan completed at: {}", devices.last_scan);
    println!("{}", devices);
}

pub fn base_request_pin(user: String, domain: String) -> i32 {
    set_credentials(user.clone(), domain.clone(), String::new());
    request_pin();
    sleep(Duration::from_secs(5));
    let connection_status = get_connection();
    if connection_status.is_success_pin {
        println!(
            "PIN successfully requested for user: {}, domain: {}",
            user, domain
        );
        0
    } else {
        eprintln!("Error requesting PIN for user: {}, domain: {}. Please make sure the domain is correct and enabled in the EDAMAME Hub and try again.", user, domain);
        ERROR_CODE_PARAM
    }
}

pub fn base_request_signature() -> i32 {
    let (signature, exit_code) = get_signature();
    if exit_code != 0 {
        return exit_code;
    }
    println!("Signature: {}", signature);
    0
}

pub fn base_request_report(email: String, signature: String) -> i32 {
    // Hub short-circuits certification for these addresses (no history
    // lookup). Success here does NOT prove the signature is queryable
    // by check-policy-for-domain. See edamame_core/HUB_POLICY_SIGNATURE.md.
    let email_lower = email.to_lowercase();
    if email_lower == "test@example.com" || email_lower == "dev@edamame.tech" {
        eprintln!(
            "Warning: Hub skips certification for {}; a successful request-report does not prove the signature is in HISTORY_DEVICE_REPORTS",
            email
        );
    }

    // Set up timeout variables
    let timeout_duration = Duration::from_secs(20);
    let retry_interval = Duration::from_secs(2);
    let start_time = std::time::Instant::now();

    loop {
        request_report_from_signature(email.clone(), signature.clone(), "JSON".to_string());

        // Check potential backend error
        let connection_status = get_connection();

        if connection_status.backend_error_code != "None" {
            // Check if we've exceeded our timeout
            if start_time.elapsed() >= timeout_duration {
                eprintln!(
                    "Timeout exceeded requesting report - error code: {}, error reason: {}",
                    connection_status.backend_error_code, connection_status.backend_error_reason
                );
                if connection_status.backend_error_code == "InvalidSignature" {
                    return ERROR_CODE_PARAM;
                } else {
                    return ERROR_CODE_SERVER_ERROR;
                }
            }

            // Wait before trying again
            sleep(retry_interval);
        } else {
            return 0;
        }
    }
}

pub fn base_get_core_version() {
    let version = get_core_version();
    println!("Core version: {}", version);
}

pub fn base_get_core_info() {
    let core_info = get_core_info();
    println!("Core information: {}", core_info);
}

pub fn base_get_device_info() {
    let info = get_device_info();
    println!("Device information as reported by the core:");
    println!("{}", info);
}

fn get_signature() -> (String, i32) {
    let signature = get_signature_from_score_with_email("anonymous@anonymous.eda".to_string());
    // Check potential backend error
    if signature == "" {
        let connection_status = get_connection();
        if connection_status.backend_error_code != "None" {
            eprintln!(
                "Error getting signature: {}, {}",
                connection_status.backend_error_code, connection_status.backend_error_reason
            );
            return (String::new(), ERROR_CODE_SERVER_ERROR);
        } else {
            eprintln!("Unknown error getting signature");
            return (String::new(), ERROR_CODE_SERVER_ERROR);
        }
    } else {
        (signature, 0)
    }
}

pub fn base_check_policy_for_domain(domain: String, policy_name: String) -> i32 {
    let (signature, exit_code) = get_signature();
    if exit_code != 0 {
        return exit_code;
    }

    // Brief settle only; with_signature polls for Hub history projection.
    sleep(Duration::from_secs(2));

    base_check_policy_for_domain_with_signature(signature, domain, policy_name)
}

pub fn base_check_policy_for_domain_with_signature(
    signature: String,
    domain: String,
    policy_name: String,
) -> i32 {
    println!(
        "Checking policy '{}' for domain '{}'...",
        policy_name, domain
    );

    // Hub policy looks up HISTORY_DEVICE_REPORTS by signature. That row is
    // written asynchronously after report_score (DynamoDB stream ->
    // es-report_score_history). NonExistentDevice here means "history miss",
    // not "Hub device missing" -- retry while the projection catches up.
    // See edamame_core/HUB_POLICY_SIGNATURE.md.
    //
    // Wall-clock budget must cover core's internal 4x10s retries per call
    // plus a few outer attempts.
    let timeout_duration = Duration::from_secs(120);
    let retry_interval = Duration::from_secs(5);
    let start_time = std::time::Instant::now();
    loop {
        let policy_check_result =
            check_policy_for_domain(signature.clone(), domain.clone(), policy_name.clone());

        // Check potential backend error
        let connection_status = get_connection();
        let error_code = connection_status.backend_error_code.as_str();

        if error_code != "None" {
            let is_history_propagation =
                error_code == "InvalidSignature" || error_code == "NonExistentDevice";

            if is_history_propagation {
                if start_time.elapsed() >= timeout_duration {
                    eprintln!(
                        "Timeout exceeded waiting for Hub history projection ({}): {}",
                        error_code, connection_status.backend_error_reason
                    );
                    return if error_code == "InvalidSignature" {
                        ERROR_CODE_PARAM
                    } else {
                        ERROR_CODE_SERVER_ERROR
                    };
                }

                eprintln!(
                    "[WARN] Hub history not ready yet ({}); retrying in {}s...",
                    error_code,
                    retry_interval.as_secs()
                );
                sleep(retry_interval);
                continue;
            } else if error_code == "InvalidPolicy" {
                eprintln!(
                    "Error checking policy: {}, {}",
                    connection_status.backend_error_code, connection_status.backend_error_reason
                );
                return ERROR_CODE_PARAM;
            } else {
                eprintln!(
                    "Error checking policy: {}, {}",
                    connection_status.backend_error_code, connection_status.backend_error_reason
                );
                return ERROR_CODE_SERVER_ERROR;
            }
        } else {
            // Display results
            if policy_check_result {
                println!(
                    "The system meets the policy requirements for domain '{}'",
                    domain
                );
                return 0;
            } else {
                println!(
                    "The system does not meet the policy requirements for domain '{}' (error code: {}, error reason: {})",
                    domain,
                    connection_status.backend_error_code,
                    connection_status.backend_error_reason
                );

                return 1;
            }
        }
    }
}

pub fn base_check_policy(minimum_score: f32, threat_ids: String, tag_prefixes: String) -> i32 {
    println!(
        "Checking policy with minimum score {:.1} and required threats to fix: {}{}",
        minimum_score,
        if threat_ids.is_empty() {
            "none"
        } else {
            &threat_ids
        },
        if tag_prefixes.is_empty() {
            "".to_string()
        } else {
            format!(", tag prefixes: {}", tag_prefixes)
        }
    );

    // Compute the score
    base_get_score(true);

    // Make sure we have the final score
    let score = get_score(true, false);

    println!("Current score: {:.1}", score.stars);

    // Convert the threat_ids and tag_prefixes to vectors
    let threat_ids = threat_ids
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let tag_prefixes = tag_prefixes
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    // Call the direct policy check API
    let policy_check_result = check_policy(minimum_score, threat_ids, tag_prefixes);

    // Display results
    if policy_check_result {
        println!("The system meets all policy requirements");
        return 0;
    } else {
        println!("The system does not meet all policy requirements");

        // Additional details about what requirements were not met
        if (score.stars - minimum_score as f64).abs() < 0.000001 {
            // Handle exact equality (accounting for floating point precision)
            println!(
                "Score requirement met: {:.1} = {:.1}",
                score.stars, minimum_score
            );
        } else if score.stars < minimum_score as f64 {
            println!(
                "Score requirement not met: {:.1} < {:.1}",
                score.stars, minimum_score
            );
        } else {
            println!(
                "Score requirement met: {:.1} > {:.1}",
                score.stars, minimum_score
            );
        }
        return ERROR_CODE_MISMATCH;
    }
}

pub fn base_get_tag_prefixes() {
    let tag_prefixes = get_tag_prefixes();
    println!("Tag prefixes: {:?}", tag_prefixes);
}

pub fn base_merge_custom_whitelists(whitelist1_json: String, whitelist2_json: String) -> i32 {
    let merged_json = merge_custom_whitelists(whitelist1_json, whitelist2_json);

    if merged_json.is_empty() {
        eprintln!("Failed to merge custom whitelists");
        return ERROR_CODE_SERVER_ERROR;
    }

    match serde_json::from_str::<serde_json::Value>(&merged_json) {
        Ok(json_value) => {
            match serde_json::to_string_pretty(&json_value) {
                Ok(pretty_json) => println!("{}", pretty_json),
                Err(_) => println!("{}", merged_json),
            }
            0
        }
        Err(e) => {
            eprintln!("Error parsing merged whitelist JSON: {}", e);
            ERROR_CODE_PARAM
        }
    }
}

pub fn base_compare_custom_whitelists(whitelist1_json: String, whitelist2_json: String) -> i32 {
    // A whitelist that does not parse cannot be compared: refuse it rather
    // than report a difference.
    for (which, json) in [("first", &whitelist1_json), ("second", &whitelist2_json)] {
        if let Err(e) = serde_json::from_str::<flodbadd::whitelists::WhitelistsJSON>(json) {
            eprintln!("The {} whitelist does not parse: {}", which, e);
            return ERROR_CODE_PARAM;
        }
    }
    comparison_exit(&compare_custom_whitelists(whitelist1_json, whitelist2_json))
}

/// Print the difference a `compare_custom_whitelists` answer carries and
/// exit 0, or print why there is none and exit `ERROR_CODE_SERVER_ERROR`.
fn comparison_exit(answer: &str) -> i32 {
    match comparison_difference(answer) {
        Ok(diff_percentage) => {
            println!("{:.2}%", diff_percentage);
            0
        }
        Err(e) => {
            // Never an empty comparison: 0.00% reads as "unchanged".
            eprintln!("The whitelists could not be compared: {}", e);
            ERROR_CODE_SERVER_ERROR
        }
    }
}

/// The difference in a `compare_custom_whitelists` answer
/// (`{"success": true, "difference": <percent>}`), or the core's error.
fn comparison_difference(answer: &str) -> Result<f64, String> {
    let answer = crate::background::whitelist_envelope(answer)?;
    answer
        .get("difference")
        .and_then(|difference| difference.as_f64())
        .ok_or_else(|| format!("the answer carries no difference: {}", answer))
}

#[cfg(test)]
mod whitelist_compare_tests {
    use super::*;

    /// A comparison the core could not make is an error, never a
    /// difference.
    #[test]
    fn comparison_errors_are_not_differences() {
        assert_eq!(
            comparison_difference(r#"{"success":true,"difference":12.5}"#),
            Ok(12.5)
        );
        assert_eq!(
            comparison_difference(r#"{"success":true,"difference":0.0}"#),
            Ok(0.0)
        );
        assert_eq!(
            comparison_difference(
                r#"{"success":false,"error":"Failed to parse first whitelist JSON"}"#
            ),
            Err("Failed to parse first whitelist JSON".to_string())
        );
        assert!(comparison_difference(r#"{"success":true}"#).is_err());
        assert!(comparison_difference(r#"{"success":true,"difference":null}"#).is_err());
        // The bare number an older core answered is not read as a difference.
        assert!(comparison_difference("0.0").is_err());
        assert!(comparison_difference("").is_err());
    }

    /// The command's exit code follows the core's answer: a difference
    /// exits 0, a comparison the core refused or could not make exits
    /// `ERROR_CODE_SERVER_ERROR`, never 0 ("unchanged").
    #[test]
    fn comparison_exit_code_follows_the_answer() {
        assert_eq!(comparison_exit(r#"{"success":true,"difference":12.5}"#), 0);
        assert_eq!(comparison_exit(r#"{"success":true,"difference":0.0}"#), 0);
        assert_eq!(
            comparison_exit(r#"{"success":false,"error":"another comparison is in progress"}"#),
            ERROR_CODE_SERVER_ERROR
        );
        assert_eq!(
            comparison_exit(r#"{"success":true}"#),
            ERROR_CODE_SERVER_ERROR
        );
        assert_eq!(comparison_exit("0.0"), ERROR_CODE_SERVER_ERROR);
    }

    /// A whitelist that does not parse must not compare as 0.00% (unchanged).
    #[test]
    fn compare_refuses_whitelists_that_do_not_parse() {
        let valid = r#"{"date":"d","signature":null,"whitelists":[]}"#.to_string();
        assert_eq!(
            base_compare_custom_whitelists("not json".to_string(), valid.clone()),
            ERROR_CODE_PARAM
        );
        assert_eq!(
            base_compare_custom_whitelists(
                valid,
                r#"{"date":"d","signature":null,"whitelists":[{"name":"x","extends":null,"endpoints":[{"colour":"red"}]}]}"#.to_string()
            ),
            ERROR_CODE_PARAM
        );
    }
}
