use std::process;

fn main() {
    let args: Vec<String> = std::env::args().collect();

    if args.iter().any(|a| a == "--json") {
        let statuses = sm_vpn_monitor::check_vpn_status();
        match serde_json::to_string_pretty(&statuses) {
            Ok(json) => println!("{}", json),
            Err(e) => {
                eprintln!("Error serializing: {}", e);
                process::exit(1);
            }
        }
    } else if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("sm-vpn-monitor — VPN detection and tunnel verification");
        println!();
        println!("Usage:");
        println!("  sm-vpn-monitor          Show VPN status (colored)");
        println!("  sm-vpn-monitor --json   Output as JSON");
        println!("  sm-vpn-monitor --help   Show this help");
    } else {
        sm_vpn_monitor::show_vpn_status();
    }
}
