mod cred_store;
mod crypto;
mod json;
mod nord_api;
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
         \x20 nordlite login                      OAuth browser login (default, paste exchange_token)\n\
         \x20 nordlite login --token <TOKEN>      Login with NordVPN Access Token\n\
         \x20 nordlite logout                     Remove saved credentials\n\
         \x20 nordlite dedicated                  List Dedicated IP server(s) on your account\n\
         \x20 nordlite connect [country]          Connect to recommended server (e.g. tw, jp, us)\n\
         \x20 nordlite connect --dedicated        Connect in Dedicated IP mode\n\
         \x20 nordlite connect --server-id <ID>   Connect to a specific server ID\n\
         \x20 nordlite disconnect                 Stop active nordlite adapter\n\
         \x20 nordlite status                     Show tunnel status & byte counters\n"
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

fn cmd_login(args: &[String]) -> Result<(), String> {
    let http = WinHttpClient;

    let token = if let Some(pos) = args.iter().position(|a| a == "--token") {
        let tok = args
            .get(pos + 1)
            .ok_or("missing token value after --token")?;
        tok.trim().to_string()
    } else {
        println!("Starting NordVPN OAuth login flow...");
        let session = nord_api::oauth_start(&http)?;
        println!("\nOpen this URL in your browser and sign in:\n  {}\n", session.redirect_uri);
        open_browser(&session.redirect_uri);
        let input = read_line_prompt(
            "After signing in, paste the callback URL or exchange_token here: ",
        )?;
        nord_api::oauth_exchange(&http, &session, &input)?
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
        let country = args.first().map(String::as_str);
        nord_api::fetch_recommended_server(&http, country)?
    };

    println!(
        "Selected server: {} (id={}, ip={}, load={}%)",
        server.hostname, server.id, server.station, server.load
    );
    wg::connect_and_wait(&private_key, &server)
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return Ok(());
    };
    let rest = &args[1..];

    match cmd {
        "login" => cmd_login(rest),
        "logout" => {
            cmd_logout();
            Ok(())
        }
        "dedicated" => cmd_dedicated(),
        "connect" => cmd_connect(rest),
        "disconnect" => wg::disconnect_existing(),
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
