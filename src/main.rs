mod keychain;
mod ssh;
mod sshconfig;
mod store;

use std::env;
use std::io::{self, IsTerminal, Write};
use std::path::Path;
use std::process::ExitCode;

use store::{Auth, Server, Store};

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
compile_error!("moor runs on macOS, Linux, and Windows");

const HELP: &str = "\
moor remembers SSH servers and connects to them by name.

Usage:
  moor list
  moor add <name>
  moor rm <name>
  moor ssh <name>
  moor import [file]

Login kinds, chosen when you add a server:
  password   host, port, user, and a password kept for your user
  key        host, port, user, and a path to a private key
  plain      host, port, and user; SSH uses your agent, default keys, or ~/.ssh/config

The server list is ~/.moor/servers.toml.
A password is typed at the prompt. macOS keeps it in Keychain, Linux in the
desktop keyring, and Windows in Credential Manager.

moor import reads Host entries from ~/.ssh/config. Pass a file to use another
config. Entries already in moor are left as they are. Wildcard patterns, Match
blocks, and hosts that use ProxyJump or ProxyCommand are skipped.

Examples:
  moor import
  moor add prod-web
  moor list
  moor ssh prod-web
  moor rm prod-web
";

fn main() -> ExitCode {
    // OpenSSH runs this binary as SSH_ASKPASS, with the prompt as argv[1].
    if is_askpass() {
        return askpass();
    }
    let args = env::args().skip(1).collect::<Vec<_>>();
    if let Err(message) = run(args) {
        eprintln!("moor: {message}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

fn is_askpass() -> bool {
    if env::var("MOOR_ASKPASS").ok().as_deref() != Some("1") {
        return false;
    }
    let command = env::args().nth(1);
    !matches!(
        command.as_deref(),
        None | Some(
            "list"
                | "add"
                | "rm"
                | "ssh"
                | "import"
                | "help"
                | "--help"
                | "-h"
                | "--version"
                | "-V"
        )
    )
}

fn askpass() -> ExitCode {
    let name = env::var("MOOR_SERVER").unwrap_or_default();
    match keychain::get_password(&name) {
        Ok(password) => {
            println!("{password}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("moor: {message}");
            ExitCode::from(1)
        }
    }
}

fn run(args: Vec<String>) -> Result<(), String> {
    let mut args = args.into_iter();
    match args.next().as_deref() {
        None | Some("help" | "--help" | "-h") => {
            print!("{HELP}");
            Ok(())
        }
        Some("--version" | "-V") => {
            println!("moor {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some("list") => {
            reject_extra(&mut args, "list takes no arguments")?;
            cmd_list()
        }
        Some("add") => {
            let name = args.next().ok_or("usage: moor add <name>")?;
            reject_extra(&mut args, "add takes one server name")?;
            cmd_add(&name)
        }
        Some("rm") => {
            let name = args.next().ok_or("usage: moor rm <name>")?;
            reject_extra(&mut args, "rm takes one server name")?;
            cmd_rm(&name)
        }
        Some("ssh") => {
            let name = args.next().ok_or("usage: moor ssh <name>")?;
            reject_extra(&mut args, "ssh takes one server name")?;
            cmd_ssh(&name)
        }
        Some("import") => {
            let file = args.next();
            reject_extra(&mut args, "import takes an optional config path")?;
            cmd_import(file.as_deref())
        }
        Some(other) => Err(format!("unknown command '{other}'\n\n{HELP}")),
    }
}

fn reject_extra(args: &mut impl Iterator<Item = String>, message: &str) -> Result<(), String> {
    if args.next().is_some() {
        Err(message.into())
    } else {
        Ok(())
    }
}

fn cmd_list() -> Result<(), String> {
    let store = Store::load(&store::data_dir()?)?;
    print!("{}", format_list(&store));
    Ok(())
}

fn format_list(store: &Store) -> String {
    if store.servers.is_empty() {
        return "No servers yet. Register one with moor add <name>.\n".into();
    }
    let rows: Vec<[String; 3]> = store
        .servers
        .iter()
        .map(|(name, server)| [name.clone(), server.auth.to_string(), server.target()])
        .collect();
    let headers = ["NAME", "LOGIN", "TARGET"];
    let widths = [0, 1, 2].map(|column| {
        headers[column].chars().count().max(
            rows.iter()
                .map(|row| row[column].chars().count())
                .max()
                .unwrap_or(0),
        )
    });
    let mut out = String::new();
    out.push_str(&table_border('┌', '┬', '┐', widths));
    out.push('\n');
    out.push_str(&table_row(headers, widths));
    out.push('\n');
    out.push_str(&table_border('├', '┼', '┤', widths));
    out.push('\n');
    for row in &rows {
        out.push_str(&table_row(
            [row[0].as_str(), row[1].as_str(), row[2].as_str()],
            widths,
        ));
        out.push('\n');
    }
    out.push_str(&table_border('└', '┴', '┘', widths));
    out.push('\n');
    out
}

fn table_border(left: char, middle: char, right: char, widths: [usize; 3]) -> String {
    let mut line = String::new();
    line.push(left);
    for (index, width) in widths.iter().enumerate() {
        line.push_str(&"─".repeat(width + 2));
        line.push(if index + 1 == widths.len() {
            right
        } else {
            middle
        });
    }
    line
}

fn table_row(cells: [&str; 3], widths: [usize; 3]) -> String {
    let mut line = String::from("│");
    for (cell, width) in cells.iter().zip(widths) {
        let pad = width.saturating_sub(cell.chars().count());
        line.push(' ');
        line.push_str(cell);
        line.push_str(&" ".repeat(pad));
        line.push(' ');
        line.push('│');
    }
    line
}

fn cmd_add(name: &str) -> Result<(), String> {
    require_name(name)?;
    let dir = store::data_dir()?;
    let mut saved = Store::load(&dir)?;
    if saved.servers.contains_key(name) {
        return Err(format!("{name} already exists"));
    }
    let server = prompt_server()?;
    if server.auth == Auth::Password {
        let password = ask_password()?;
        keychain::set_password(name, &password)?;
    }
    let auth = server.auth;
    saved.servers.insert(name.to_string(), server);
    if let Err(error) = saved.save(&dir) {
        if auth == Auth::Password {
            let _ = keychain::delete_password(name);
        }
        return Err(error);
    }
    println!("Saved {name}.");
    Ok(())
}

fn cmd_rm(name: &str) -> Result<(), String> {
    require_name(name)?;
    let dir = store::data_dir()?;
    let mut saved = Store::load(&dir)?;
    let Some(server) = saved.servers.get(name).cloned() else {
        return Err(format!("no server named {name}"));
    };
    saved.servers.remove(name);
    saved.save(&dir)?;
    if server.auth == Auth::Password
        && let Err(error) = keychain::delete_password(name)
    {
        saved.servers.insert(name.to_string(), server);
        let _ = saved.save(&dir);
        return Err(error);
    }
    println!("Removed {name}.");
    Ok(())
}

fn cmd_ssh(name: &str) -> Result<(), String> {
    require_name(name)?;
    let store = Store::load(&store::data_dir()?)?;
    let Some(server) = store.servers.get(name) else {
        return Err(format!("no server named {name}"));
    };
    if server.auth == Auth::Password {
        keychain::get_password(name)?;
    }
    if server.auth == Auth::Key {
        let key = server.key.as_deref().ok_or("this server has no key path")?;
        if !Path::new(key).is_file() {
            return Err(format!("no key file at {key}"));
        }
    }
    let error = ssh::exec(name, server);
    if error.kind() == io::ErrorKind::NotFound {
        return Err("ssh was not found. Install OpenSSH and make sure it is on PATH.".into());
    }
    Err(format!("ssh: {error}"))
}

fn require_name(name: &str) -> Result<(), String> {
    if store::valid_name(name) {
        Ok(())
    } else {
        Err("server name must start with a letter, number, or '_', and use only letters, numbers, '.', '_' or '-'".into())
    }
}

fn prompt_server() -> Result<Server, String> {
    let host = ask_host()?;
    let port = ask_port()?;
    let user = ask_user()?;
    let auth = ask_auth()?;
    let key = if auth == Auth::Key {
        Some(ask_key()?)
    } else {
        None
    };
    Ok(Server {
        host,
        port,
        user,
        auth,
        key,
    })
}

fn ask_host() -> Result<String, String> {
    loop {
        let host = store::normalize_host(&ask_line("Host: ")?);
        if store::valid_host(&host) {
            return Ok(host);
        }
        eprintln!("moor: enter a host name or IP address.");
    }
}

fn ask_port() -> Result<u16, String> {
    loop {
        let value = ask_line("Port [22]: ")?;
        if value.is_empty() {
            return Ok(22);
        }
        match value.parse::<u16>() {
            Ok(port) if port > 0 => return Ok(port),
            _ => eprintln!("moor: port must be a number from 1 to 65535."),
        }
    }
}

fn ask_user() -> Result<String, String> {
    loop {
        let user = ask_line("User: ")?;
        if store::valid_user(&user) {
            return Ok(user);
        }
        eprintln!("moor: enter a user name.");
    }
}

fn ask_auth() -> Result<Auth, String> {
    loop {
        match ask_line("Login (password/key/plain): ")?
            .to_ascii_lowercase()
            .as_str()
        {
            "password" => return Ok(Auth::Password),
            "key" => return Ok(Auth::Key),
            "plain" => return Ok(Auth::Plain),
            _ => eprintln!("moor: login must be password, key, or plain."),
        }
    }
}

fn ask_key() -> Result<String, String> {
    loop {
        let typed = ask_line("Key path: ")?;
        if typed.is_empty() {
            eprintln!("moor: enter a key path.");
            continue;
        }
        let path = store::expand_tilde(&typed);
        match std::fs::metadata(&path) {
            Ok(meta) if meta.is_file() => {
                let full = path
                    .canonicalize()
                    .map_err(|error| format!("could not read {}: {error}", path.display()))?;
                return Ok(store::plain_absolute(full).display().to_string());
            }
            Ok(_) => eprintln!("moor: {} is not a file.", path.display()),
            Err(_) => eprintln!("moor: no key file at {}.", path.display()),
        }
    }
}

fn ask_password() -> Result<String, String> {
    if !io::stdin().is_terminal() {
        return Err("type the password in a terminal".into());
    }
    loop {
        let password = rpassword::prompt_password("Password: ")
            .map_err(|error| format!("could not read the password: {error}"))?;
        if password.is_empty() {
            eprintln!("moor: enter a password.");
            continue;
        }
        if password.contains('\n') || password.contains('\r') {
            eprintln!("moor: password cannot contain a newline.");
            continue;
        }
        return Ok(password);
    }
}

fn cmd_import(file: Option<&str>) -> Result<(), String> {
    let home = store::home_dir()?;
    let path = match file {
        Some(file) => store::expand_tilde(file),
        None => home.join(".ssh").join("config"),
    };
    let candidates = sshconfig::load(&path)?;
    let dir = store::data_dir()?;
    let mut saved = Store::load(&dir)?;
    let env = sshconfig::ImportEnv {
        home: &home,
        local_user: &local_user(),
        existing: &saved.servers,
    };
    let (ready, skipped) = sshconfig::select(&candidates, &env);
    let mut imported = Store::default();
    for item in &ready {
        saved.servers.insert(item.name.clone(), item.server.clone());
        imported
            .servers
            .insert(item.name.clone(), item.server.clone());
    }
    if !ready.is_empty() {
        saved.save(&dir)?;
    }
    print!(
        "{}",
        format_import(&imported, &skipped, &display_path(&path, &home))
    );
    Ok(())
}

fn local_user() -> String {
    for key in ["USER", "USERNAME"] {
        if let Ok(user) = env::var(key)
            && store::valid_user(&user)
        {
            return user;
        }
    }
    String::new()
}

fn display_path(path: &Path, home: &Path) -> String {
    match path.strip_prefix(home) {
        Ok(rest) if !rest.as_os_str().is_empty() => format!("~/{}", rest.display()),
        _ => path.display().to_string(),
    }
}

fn format_import(imported: &Store, skipped: &[sshconfig::Skipped], from: &str) -> String {
    let count = imported.servers.len();
    if count == 0 && skipped.is_empty() {
        return format!("No Host entries to import from {from}.\n");
    }
    let mut out = String::new();
    if count == 0 {
        out.push_str(&format!("Imported nothing new from {from}.\n"));
    } else if count == 1 {
        out.push_str(&format!("Imported 1 server from {from}.\n"));
    } else {
        out.push_str(&format!("Imported {count} servers from {from}.\n"));
    }
    if count > 0 {
        out.push('\n');
        out.push_str(&format_list(imported));
    }
    if !skipped.is_empty() {
        out.push('\n');
        out.push_str("Skipped:\n");
        for item in skipped {
            out.push_str(&format!("  {}  {}\n", item.name, item.reason));
        }
    }
    out
}

fn ask_line(label: &str) -> Result<String, String> {
    print!("{label}");
    io::stdout().flush().map_err(|error| error.to_string())?;
    let mut line = String::new();
    let read = io::stdin()
        .read_line(&mut line)
        .map_err(|error| error.to_string())?;
    if read == 0 {
        return Err("cancelled".into());
    }
    Ok(line.trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_columns_line_up() {
        let mut saved = Store::default();
        saved.servers.insert(
            "prod-web".into(),
            Server {
                host: "203.0.113.10".into(),
                port: 22,
                user: "deploy".into(),
                auth: Auth::Password,
                key: None,
            },
        );
        saved.servers.insert(
            "db".into(),
            Server {
                host: "198.51.100.20".into(),
                port: 22,
                user: "ubuntu".into(),
                auth: Auth::Key,
                key: Some("/keys/id_ed25519".into()),
            },
        );
        saved.servers.insert(
            "staging".into(),
            Server {
                host: "10.0.0.8".into(),
                port: 2222,
                user: "dev".into(),
                auth: Auth::Plain,
                key: None,
            },
        );
        let text = format_list(&saved);
        assert_eq!(
            text,
            "\
┌──────────┬──────────┬─────────────────────────┐
│ NAME     │ LOGIN    │ TARGET                  │
├──────────┼──────────┼─────────────────────────┤
│ db       │ key      │ ubuntu@198.51.100.20:22 │
│ prod-web │ password │ deploy@203.0.113.10:22  │
│ staging  │ plain    │ dev@10.0.0.8:2222       │
└──────────┴──────────┴─────────────────────────┘
"
        );
    }

    #[test]
    fn import_report_lists_new_servers_and_skips() {
        let mut imported = Store::default();
        imported.servers.insert(
            "prod-web".into(),
            Server {
                host: "203.0.113.10".into(),
                port: 22,
                user: "deploy".into(),
                auth: Auth::Key,
                key: Some("/keys/id_ed25519".into()),
            },
        );
        imported.servers.insert(
            "db".into(),
            Server {
                host: "198.51.100.20".into(),
                port: 22,
                user: "ubuntu".into(),
                auth: Auth::Plain,
                key: None,
            },
        );
        let skipped = vec![sshconfig::Skipped {
            name: "bastion".into(),
            reason: "ProxyJump or ProxyCommand is set, and moor connects directly".into(),
        }];
        assert_eq!(
            format_import(&imported, &skipped, "~/.ssh/config"),
            "\
Imported 2 servers from ~/.ssh/config.

┌──────────┬───────┬─────────────────────────┐
│ NAME     │ LOGIN │ TARGET                  │
├──────────┼───────┼─────────────────────────┤
│ db       │ plain │ ubuntu@198.51.100.20:22 │
│ prod-web │ key   │ deploy@203.0.113.10:22  │
└──────────┴───────┴─────────────────────────┘

Skipped:
  bastion  ProxyJump or ProxyCommand is set, and moor connects directly
"
        );
    }
}
