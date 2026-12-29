#![forbid(unsafe_code)]

pub mod access_control;
pub mod active_defense;
pub mod adaptive_defense;
pub mod agl;
pub mod agp;
pub mod ai;
pub mod api;
pub mod asce;
pub mod audit;
pub mod avi;
pub mod auth;
pub mod backup;
pub mod cloudflare;
pub mod cluster;
pub mod command_center;
pub mod connect;
pub mod defense_fabric;
pub mod diagnostics;
pub mod browser_shield;
pub mod content_shield;
pub mod dns;
pub mod dns_shield;
pub mod dns_intel;
pub mod endpoint_guardian;
pub mod firewall;
pub mod hyperlayer;
pub mod ipc;
pub mod ipam;
pub mod json;
pub mod lab_monitor;
pub mod lb;
pub mod local_manager;
pub mod logs;
pub mod monitoring;
pub mod network;
pub mod nft;
pub mod omnidefense;
pub mod openapi;
pub mod performance;
pub mod policy;
pub mod protocols;
pub mod qos;
pub mod quantum;
pub mod reports;
pub mod sdwan;
pub mod services;
pub mod signing;
pub mod soc;
pub mod store;
pub mod suricata;
pub mod sys_manager;
pub mod telemetry;
pub mod threat_intel;
pub mod tunnel_guardian;
pub mod tls;
pub mod updater;
pub mod vpn;

pub const BUILD_VERSION: &str = match option_env!("AEGIS_BUILD_VERSION") {
    Some(v) => v,
    None => "1.0.1-rc.5",
};
pub const FRONTEND_BUILD_VERSION: &str = env!("AEGIS_FRONTEND_BUILD_VERSION");
pub const GIT_COMMIT: &str = match option_env!("AEGIS_GIT_COMMIT") {
    Some(v) => v,
    None => "dev",
};
