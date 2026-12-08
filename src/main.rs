#![forbid(unsafe_code)]
//! SigmaOS-networkmanager-openvpn — OpenVPN profile manager CLI.
//!
//! Commands:
//!   import <file.ovpn> [name]   Parse an .ovpn file into a saved profile
//!   list                        List saved profiles
//!   show <name>                 Show profile details
//!   export <name>               Print generated .ovpn config
//!   delete <name>               Remove a profile
//!   validate <file.ovpn>        Parse + validate an .ovpn file
//!
//! Profiles persist to --store <path>, $SIGMAOS_OPENVPN_STORE, or
//! $XDG_STATE_HOME/sigmaos/networkmanager-openvpn/profiles.json
//! (fallback ~/.local/state/...).

use std::path::PathBuf;
use std::process::ExitCode;

use networkmanager_openvpn::{OpenVpnConfig, OpenVpnManager};

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("nm-openvpn: {msg}");
    ExitCode::FAILURE
}

fn usage() -> ! {
    eprintln!(
        "usage: sigmaos-nm-openvpn [--store <path>] <command> [args]\n\
         commands:\n\
         \x20 import <file.ovpn> [name]\n\
         \x20 list\n\
         \x20 show <name>\n\
         \x20 export <name>\n\
         \x20 delete <name>\n\
         \x20 validate <file.ovpn>"
    );
    std::process::exit(2);
}

fn store_path(args: &[String]) -> Result<(PathBuf, usize), ExitCode> {
    if args.first().map(String::as_str) == Some("--store") {
        if let Some(p) = args.get(1) {
            return Ok((PathBuf::from(p), 2));
        }
        return Err(fail("--store requires a path"));
    }
    if let Ok(p) = std::env::var("SIGMAOS_OPENVPN_STORE") {
        return Ok((PathBuf::from(p), 0));
    }
    let base = std::env::var("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|_| std::env::var("HOME").map(|h| PathBuf::from(h).join(".local/state")))
        .unwrap_or_else(|_| PathBuf::from("/tmp"));
    Ok((base.join("sigmaos/networkmanager-openvpn/profiles.json"), 0))
}

fn load_manager(path: &std::path::Path) -> Result<OpenVpnManager, ExitCode> {
    let m = OpenVpnManager::new();
    if path.exists() {
        m.load_from(path)
            .map_err(|e| fail(format!("load {}: {e}", path.display())))?;
    }
    Ok(m)
}

fn save_manager(m: &OpenVpnManager, path: &std::path::Path) -> Result<(), ExitCode> {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    m.save_to(path)
        .map_err(|e| fail(format!("save {}: {e}", path.display())))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        usage();
    }
    let (store, off) = match store_path(&args) {
        Ok(v) => v,
        Err(c) => return c,
    };
    let rest = &args[off..];
    if rest.is_empty() {
        usage();
    }
    let cmd = rest[0].as_str();
    let a = &rest[1..];

    // Commands that don't need the profile store.
    if cmd == "validate" {
        let Some(f) = a.first() else { usage() };
        let text = match std::fs::read_to_string(f) {
            Ok(t) => t,
            Err(e) => return fail(format!("{f}: {e}")),
        };
        return match OpenVpnConfig::from_config(&text) {
            Ok(cfg) => {
                println!(
                    "{f}: remote={} port={} proto={}",
                    cfg.remote, cfg.port, cfg.proto
                );
                match cfg.validate() {
                    Ok(()) => println!("config: valid"),
                    Err(e) => println!("config warning: {e}"),
                }
                ExitCode::SUCCESS
            }
            Err(e) => fail(format!("{f}: {e}")),
        };
    }

    let mgr = match load_manager(&store) {
        Ok(m) => m,
        Err(c) => return c,
    };

    match cmd {
        "import" => {
            let (Some(file), name) = (a.first(), a.get(1)) else {
                usage()
            };
            let text = match std::fs::read_to_string(file) {
                Ok(t) => t,
                Err(e) => return fail(format!("{file}: {e}")),
            };
            let cfg = match OpenVpnConfig::from_config(&text) {
                Ok(c) => c,
                Err(e) => return fail(format!("{file}: {e}")),
            };
            let profile_name = name.cloned().unwrap_or_else(|| {
                std::path::Path::new(file)
                    .file_stem()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "imported".into())
            });
            mgr.import_profile(&profile_name, cfg.clone());
            if let Err(e) = cfg.validate() {
                eprintln!("note: connect-time credentials required ({e})");
            }
            if let Err(c) = save_manager(&mgr, &store) {
                return c;
            }
            println!(
                "imported '{profile_name}': {}:{} ({})",
                cfg.remote, cfg.port, cfg.proto
            );
            ExitCode::SUCCESS
        }
        "list" => {
            let mut names = mgr.list_profiles();
            names.sort();
            for n in names {
                println!("{n}");
            }
            ExitCode::SUCCESS
        }
        "show" => {
            let Some(name) = a.first() else { usage() };
            match mgr.load_profile(name) {
                Some(cfg) => {
                    println!("name:      {name}");
                    println!("remote:    {}:{}", cfg.remote, cfg.port);
                    println!("proto:     {}", cfg.proto);
                    println!("cipher:    {}", cfg.cipher.as_str());
                    println!("auth:      {}", cfg.auth_type.as_str());
                    println!("redirect:  {}", cfg.redirect_all);
                    if let Some(u) = &cfg.username {
                        println!("user:      {u}");
                    }
                    for (k, v) in [
                        ("cert", &cfg.cert_path),
                        ("key", &cfg.key_path),
                        ("ca", &cfg.ca_path),
                        ("tls-auth", &cfg.tls_auth_path),
                    ] {
                        if let Some(p) = v {
                            println!("{k}: {p}");
                        }
                    }
                    ExitCode::SUCCESS
                }
                None => fail(format!("profile not found: {name}")),
            }
        }
        "export" => {
            let Some(name) = a.first() else { usage() };
            match mgr.load_profile(name) {
                Some(cfg) => {
                    print!("{}", cfg.to_config());
                    ExitCode::SUCCESS
                }
                None => fail(format!("profile not found: {name}")),
            }
        }
        "delete" => {
            let Some(name) = a.first() else { usage() };
            if mgr.delete_profile(name) {
                if let Err(c) = save_manager(&mgr, &store) {
                    return c;
                }
                println!("deleted '{name}'");
                ExitCode::SUCCESS
            } else {
                fail(format!("profile not found: {name}"))
            }
        }
        _ => usage(),
    }
}
