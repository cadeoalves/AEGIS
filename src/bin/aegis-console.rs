//! `aegis-console` — Local recovery & administration console for AEGIS Firewall.
//! Operates directly via terminal even when the web interface is unavailable.
#![forbid(unsafe_code)]

use aegis::{
    auth::{AuthManager, Role},
    network::{discover_interfaces, render_networkd_unit},
    store::ConfigStore,
};
use std::{
    env, fs,
    io::{self, BufRead, Write},
    path::PathBuf,
    process::Command,
};

fn prompt(label: &str) -> String {
    print!("{label}");
    let _ = io::stdout().flush();
    let mut line = String::new();
    let _ = io::stdin().lock().read_line(&mut line);
    line.trim().to_string()
}

fn main() {
    let data_dir = PathBuf::from(env::var("AEGIS_DATA_DIR").unwrap_or_else(|_| "/var/lib/aegis".into()));
    if env::args().nth(1).as_deref() == Some("--list-menu") {
        print_menu();
        return;
    }

    loop {
        print_menu();
        let choice = prompt("Select option [0-10]: ");
        match choice.as_str() {
            "1" => {
                for i in discover_interfaces() {
                    println!(
                        "  {} [{}] mac={} mtu={} ipv4={:?}",
                        i.name, i.operstate, i.mac, i.mtu, i.ipv4
                    );
                }
            }
            "2" | "3" => {
                let role = if choice == "2" { "LAN" } else { "WAN" };
                let iface = prompt(&format!("{role} interface name: "));
                let dhcp = prompt("Use DHCP? (y/N): ").eq_ignore_ascii_case("y");
                let addr = if dhcp { None } else { Some(prompt("Static IP/CIDR: ")) };
                let gw = if dhcp { None } else {
                    let g = prompt("Gateway (empty for none): ");
                    if g.is_empty() { None } else { Some(g) }
                };
                match render_networkd_unit(&iface, dhcp, addr.as_deref(), gw.as_deref(), &[], None, &[]) {
                    Ok(unit) => {
                        let target = format!("/etc/systemd/network/20-aegis-{role}.network");
                        println!("Generated unit for {target}:\n{unit}");
                        if prompt("Apply now? (y/N): ").eq_ignore_ascii_case("y") {
                            if let Err(e) = fs::write(&target, unit.as_bytes()) {
                                eprintln!("write failed: {e}");
                            } else {
                                let _ = Command::new("systemctl").args(["restart", "systemd-networkd"]).status();
                            }
                        }
                    }
                    Err(e) => eprintln!("invalid config: {e}"),
                }
            }
            "4" => {
                let u = prompt("Admin username [admin]: ");
                let user = if u.is_empty() { "admin" } else { &u };
                let pass = prompt("New password (min 10 chars): ");
                let mut auth = AuthManager::load(&data_dir);
                let audit = aegis::audit::AuditLog::new(data_dir.join("audit.log"), 10_000);
                if auth.needs_setup() {
                    match auth.setup_initial_admin(user, &pass) {
                        Ok(()) => {
                            audit.record("console", user, "administrator", "console_setup_admin", user, "ok", "initial admin created preserving ownership");
                            println!("Initial admin '{user}' created.");
                        }
                        Err(e) => {
                            audit.record("console", user, "administrator", "console_setup_admin", user, "err", &e);
                            eprintln!("Error: {e}");
                        }
                    }
                } else {
                    match auth.reset_or_create_user(user, &pass, Role::Administrator) {
                        Ok(()) => {
                            audit.record("console", user, "administrator", "console_reset_admin", user, "ok", "admin credentials updated preserving ownership");
                            println!("Admin password updated for '{user}'.");
                        }
                        Err(e) => {
                            audit.record("console", user, "administrator", "console_reset_admin", user, "err", &e);
                            eprintln!("Error: {e}");
                        }
                    }
                }
            }
            "5" => {
                let _ = Command::new("systemctl").args(["restart", "aegis-web", "nginx"]).status();
                println!("Panel access services restarted (check https://<lan-ip>/).");
            }
            "6" => {
                let store = ConfigStore::new(&data_dir);
                let snaps = store.list_snapshots();
                println!("Available snapshots: {:?}", snaps);
                let path = prompt("Backup JSON path to restore: ");
                if !path.is_empty() {
                    match fs::read_to_string(&path)
                        .map_err(|e| e.to_string())
                        .and_then(|s| aegis::json::parse(&s).map_err(|e| e.to_string()))
                        .and_then(|b| store.restore_backup(&b))
                    {
                        Ok(snap) => println!("Restored! Safety snapshot: {snap}"),
                        Err(e) => eprintln!("Restore failed: {e}"),
                    }
                }
            }
            "7" => {
                for svc in ["aegis-fw-agent", "aegis-web", "aegis-dns-proxy", "unbound", "nginx"] {
                    let _ = Command::new("systemctl").args(["restart", svc]).status();
                }
                println!("Restart commands issued.");
            }
            "8" => {
                println!("Updates require verified signed artifacts (auto-update disabled).");
            }
            "9" => {
                if prompt("Type REBOOT to confirm: ") == "REBOOT" {
                    let _ = Command::new("systemctl").arg("reboot").status();
                }
            }
            "10" => {
                if prompt("Type POWEROFF to confirm: ") == "POWEROFF" {
                    let _ = Command::new("systemctl").arg("poweroff").status();
                }
            }
            "0" => break,
            _ => println!("Unknown option."),
        }
    }
}

fn print_menu() {
    println!("\n=== AEGIS Firewall Local Recovery Console ===");
    println!(" 1) List network interfaces");
    println!(" 2) Configure LAN interface");
    println!(" 3) Configure WAN interface");
    println!(" 4) Reset / bootstrap administrator password (Argon2id)");
    println!(" 5) Restore web panel access (aegis-web + nginx)");
    println!(" 6) Restore configuration backup");
    println!(" 7) Restart all AEGIS services");
    println!(" 8) Check system update status");
    println!(" 9) Reboot appliance");
    println!("10) Power off appliance");
    println!(" 0) Exit");
}
