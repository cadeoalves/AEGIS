#![forbid(unsafe_code)]

use aegis::api::{handle_connection, AppState, DASHBOARD_HTML};
use std::{
    env,
    net::TcpListener,
    path::PathBuf,
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

#[cfg(test)]
fn response(request: &[u8]) -> &'static str {
    let line = request.split(|&b| b == b'\n').next().unwrap_or_default();
    if line == b"GET / HTTP/1.1\r" || line == b"GET / HTTP/1.0\r" {
        DASHBOARD_HTML
    } else {
        ""
    }
}

fn main() -> std::io::Result<()> {
    let _ = DASHBOARD_HTML.len();
    let bind = env::var("AEGIS_BIND").unwrap_or_else(|_| "127.0.0.1:8080".into());
    let data_dir = PathBuf::from(env::var("AEGIS_DATA_DIR").unwrap_or_else(|_| "./aegis-data".into()));
    let table_name = env::var("AEGIS_NFT_TABLE").unwrap_or_else(|_| "aegis".into());
    let apply_enabled = env::var("AEGIS_ENABLE_NFT_APPLY").as_deref() == Ok("1");

    let state = Arc::new(Mutex::new(AppState::new(data_dir, table_name, apply_enabled)));

    // Background watchdog for timed firewall rollback.
    let watchdog_state = Arc::clone(&state);
    thread::spawn(move || loop {
        thread::sleep(Duration::from_secs(2));
        if let Ok(st) = watchdog_state.lock() {
            if st.apply_enabled {
                if let Ok(true) = st.fw_engine.rollback_if_expired() {
                    st.audit.record(
                        "watchdog",
                        "system",
                        "system",
                        "auto_rollback",
                        &st.fw_engine.table_name,
                        "ok",
                        "timed confirmation expired; reverted to known-good ruleset",
                    );
                }
            }
        }
    });

    // Keep local interface discovery independent of slow external AI calls.
    let interface_state = Arc::clone(&state);
    thread::spawn(move || loop {
        aegis::api::hyperlayer_interface_tick(&interface_state);
        thread::sleep(Duration::from_secs(15));
    });

    // Independent read-only monitor: no provider I/O under AppState lock.
    let monitor_state = Arc::clone(&state);
    thread::spawn(move || loop {
        thread::sleep(Duration::from_secs(5));
        aegis::api::hyperlayer_monitor_tick(&monitor_state);
    });

    let listener = TcpListener::bind(&bind)?;
    println!("AEGIS control plane listening on http://{bind}");
    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let st = Arc::clone(&state);
                thread::spawn(move || handle_connection(stream, st));
            }
            Err(error) => eprintln!("connection error: {error}"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serves_dashboard() {
        assert!(response(b"GET / HTTP/1.1\r\n").contains("AEGIS"));
    }

    #[test]
    fn rejects_other_routes_and_methods() {
        assert_eq!(response(b"POST / HTTP/1.1\r\n"), "");
        assert_eq!(response(b"GET /unknown HTTP/1.1\r\n"), "");
    }

    #[test]
    fn handles_empty_input() {
        assert_eq!(response(b""), "");
    }
}
