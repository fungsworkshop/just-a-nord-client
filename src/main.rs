mod cred_store;
mod crypto;
mod elevate;
mod firewall;
mod json;
mod nord_api;
mod oauth_cb;
mod settings;
mod tray;
mod wg;
mod winhttp;

use std::env;
use std::io::{self, Write};
use winhttp::WinHttpClient;

fn print_usage() {
    println!(
        "nordlite — Just a NordVPN Client (Windows WireGuardNT)\n\
         \n\
         USAGE:\n\
         \x20 nordlite login                           OAuth browser login (auto nordvpn:// callback)\n\
         \x20 nordlite login --token <TOKEN>           Login with NordVPN Access Token\n\
         \x20 nordlite login --manual                  OAuth login (paste exchange_token manually)\n\
         \x20 nordlite logout                          Remove saved credentials\n\
         \x20 nordlite dedicated                       List Dedicated IP server(s) on your account\n\
         \x20 nordlite connect [country] [--no-killswitch]\n\
         \x20 nordlite connect --dedicated [--no-killswitch]\n\
         \x20 nordlite connect --server-id <ID> [--no-killswitch]\n\
         \x20 nordlite tray                            Launch minimal Win32 system tray UI\n\
         \x20 nordlite disconnect                      Stop active nordlite adapter & kill switch\n\
         \x20 nordlite reset-firewall                  Emergency restore firewall outbound policy\n\
         \x20 nordlite status                          Show tunnel status & byte counters\n"
    );
}

fn open_browser(url: &str) {
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("rundll32")
            .args(["url.dll,FileProtocolHandler", url])
            .spawn();
    }
    #[cfg(not(windows))]
    {
        let _ = url;
    }
}

fn read_line_prompt(prompt: &str) -> Result<String, String> {
    print!("{prompt}");
    io::stdout().flush().map_err(|e| e.to_string())?;
    let mut buf = String::new();
    io::stdin()
        .read_line(&mut buf)
        .map_err(|e| format!("failed to read input: {e}"))?;
    Ok(buf.trim().to_string())
}

fn ensure_admin(full_args: &[String]) -> Result<bool, String> {
    if elevate::is_elevated() {
        return Ok(true);
    }
    println!("Requesting Administrator privileges (UAC)...");
    elevate::relaunch_as_admin(full_args)?;
    Ok(false)
}

fn cmd_login(args: &[String]) -> Result<(), String> {
    let http = WinHttpClient;

    let token = if let Some(pos) = args.iter().position(|a| a == "--token") {
        let tok = args
            .get(pos + 1)
            .ok_or("missing token value after --token")?;
        tok.trim().to_string()
    } else {
        let manual = args.iter().any(|a| a == "--manual");
        let auto_cb = if !manual {
            match oauth_cb::reg::register_handler() {
                Ok(()) => {
                    let _ = std::fs::remove_file(oauth_cb::callback_file_path());
                    true
                }
                Err(e) => {
                    eprintln!("Warning: could not register nordvpn:// handler ({e}); falling back to manual paste.");
                    false
                }
            }
        } else {
            false
        };

        println!("Starting NordVPN OAuth login flow...");
        let session = nord_api::oauth_start(&http)?;
        println!(
            "\nOpen this URL in your browser and sign in:\n  {}\n",
            session.redirect_uri
        );
        open_browser(&session.redirect_uri);

        let callback_input = if auto_cb {
            println!("Waiting for automatic browser callback (timeout 180s)...");
            let received = oauth_cb::wait_for_callback(180);
            oauth_cb::reg::unregister_handler();
            match received {
                Some(url) => {
                    println!("Callback received automatically!");
                    url
                }
                None => read_line_prompt(
                    "Timed out. Paste the callback URL or exchange_token here: ",
                )?,
            }
        } else {
            read_line_prompt("After signing in, paste the callback URL or exchange_token here: ")?
        };

        nord_api::oauth_exchange(&http, &session, &callback_input)?
    };

    println!("Fetching NordLynx private key...");
    let private_key = nord_api::fetch_nordlynx_private_key(&http, &token)?;

    cred_store::save(cred_store::TARGET_TOKEN, &token)?;
    cred_store::save(cred_store::TARGET_PRIVATE_KEY, &private_key)?;
    println!("Login complete. Credentials saved to Windows Credential Manager.");
    Ok(())
}

fn cmd_logout() {
    cred_store::delete(cred_store::TARGET_TOKEN);
    cred_store::delete(cred_store::TARGET_PRIVATE_KEY);
    oauth_cb::reg::unregister_handler();
    println!("Saved credentials removed.");
}

fn cmd_dedicated() -> Result<(), String> {
    let http = WinHttpClient;
    let token = cred_store::load(cred_store::TARGET_TOKEN)?;
    let dips = nord_api::fetch_dedicated_ip_services(&http, &token)?;

    if dips.is_empty() {
        println!("No Dedicated IP services found on this account.");
        return Ok(());
    }

    println!("Dedicated IP server(s):");
    for d in &dips {
        match nord_api::fetch_server_by_id(&http, d.server_id) {
            Ok(s) => println!(
                "  id={}  {}  ip={}  load={}%",
                s.id, s.hostname, s.station, s.load
            ),
            Err(_) => println!(
                "  id={}  {}  ip={}",
                d.server_id,
                d.service_name,
                d.ip.as_deref().unwrap_or("unknown")
            ),
        }
    }
    println!("\nNote: Dedicated IP via NordLynx/WireGuard allows 1 simultaneous connection.");
    Ok(())
}

fn cmd_connect(args: &[String]) -> Result<(), String> {
    let http = WinHttpClient;
    let private_key = cred_store::load(cred_store::TARGET_PRIVATE_KEY)?;
    let killswitch = !args.iter().any(|a| a == "--no-killswitch");

    let server = if let Some(pos) = args.iter().position(|a| a == "--server-id") {
        let id_str = args
            .get(pos + 1)
            .ok_or("missing server ID after --server-id")?;
        let id: u64 = id_str
            .parse()
            .map_err(|_| format!("invalid server ID: '{id_str}'"))?;
        nord_api::fetch_server_by_id(&http, id)?
    } else if args.iter().any(|a| a == "--dedicated") {
        let token = cred_store::load(cred_store::TARGET_TOKEN)?;
        let dips = nord_api::fetch_dedicated_ip_services(&http, &token)?;
        let first = dips
            .first()
            .ok_or("No Dedicated IP found on this account.")?;
        if dips.len() > 1 {
            println!(
                "Multiple Dedicated IPs found; connecting to id={}. Use --server-id <ID> to choose another.",
                first.server_id
            );
        }
        nord_api::fetch_server_by_id(&http, first.server_id)?
    } else {
        let country = args
            .iter()
            .find(|a| !a.starts_with('-'))
            .map(String::as_str);
        nord_api::fetch_recommended_server(&http, country)?
    };

    println!(
        "Selected server: {} (id={}, ip={}, load={}%)",
        server.hostname, server.id, server.station, server.load
    );
    wg::connect_and_wait(&private_key, &server, killswitch)
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        if !ensure_admin(&["tray".to_string()])? {
            return Ok(());
        }
        return tray::run_tray();
    };
    let rest = &args[1..];

    match cmd {
        "--oauth-callback" => {
            let url = rest
                .first()
                .ok_or("missing callback URL after --oauth-callback")?;
            oauth_cb::write_callback_url(url)
        }
        "login" => cmd_login(rest),
        "logout" => {
            cmd_logout();
            Ok(())
        }
        "dedicated" => cmd_dedicated(),
        "connect" => {
            if !ensure_admin(&args)? {
                return Ok(());
            }
            cmd_connect(rest)
        }
        "tray" => {
            if !ensure_admin(&args)? {
                return Ok(());
            }
            tray::run_tray()
        }
        "disconnect" => {
            if !ensure_admin(&args)? {
                return Ok(());
            }
            wg::disconnect_existing()
        }
        "reset-firewall" => {
            if !ensure_admin(&args)? {
                return Ok(());
            }
            firewall::disable_killswitch();
            println!("Firewall outbound policy restored and nordlite Kill Switch rules removed.");
            Ok(())
        }
        "status" => wg::show_status(),
        "-h" | "--help" | "help" => {
            print_usage();
            Ok(())
        }
        other => Err(format!("unknown command: '{other}' (try 'nordlite help')")),
    }
}

fn main() {
    if let Err(err) = run() {
        eprintln!("Error: {err}");
        std::process::exit(1);
    }
}
