use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::store::{self, Auth, Server};

/// One concrete `Host` name from an OpenSSH client config, with the settings
/// `ssh` would use for that name. The first value in the file wins, except
/// `IdentityFile`, which is kept in file order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub name: String,
    pub hostname: Option<String>,
    pub port: Option<String>,
    pub user: Option<String>,
    pub identity_files: Vec<String>,
    pub proxy: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedServer {
    pub name: String,
    pub server: Server,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    pub name: String,
    pub reason: String,
}

pub struct ImportEnv<'a> {
    pub home: &'a Path,
    pub local_user: &'a str,
    pub existing: &'a BTreeMap<String, Server>,
}

struct Directive {
    keyword: String,
    args: Vec<String>,
}

struct Section {
    /// Empty patterns match every host. That is the block before the first `Host`.
    patterns: Vec<String>,
    ignored: bool,
    hostname: Option<String>,
    user: Option<String>,
    port: Option<String>,
    identities: Vec<String>,
    proxy: Option<String>,
}

/// Read an OpenSSH client config and the files it includes.
pub fn load(path: &Path) -> Result<Vec<Candidate>, String> {
    if !path.is_file() {
        return Err(format!("no SSH config at {}", path.display()));
    }
    let mut seen = HashSet::new();
    let directives = read_directives(path, 0, &mut seen)?;
    Ok(candidates_from(&directives))
}

/// Turn candidates into servers. Names already in moor are left untouched.
pub fn select(
    candidates: &[Candidate],
    env: &ImportEnv<'_>,
) -> (Vec<ImportedServer>, Vec<Skipped>) {
    let mut ready = Vec::new();
    let mut skipped = Vec::new();
    for candidate in candidates {
        match materialize(candidate, env) {
            Ok(server) => ready.push(ImportedServer {
                name: candidate.name.clone(),
                server,
            }),
            Err(reason) => skipped.push(Skipped {
                name: candidate.name.clone(),
                reason,
            }),
        }
    }
    (ready, skipped)
}

fn materialize(candidate: &Candidate, env: &ImportEnv<'_>) -> Result<Server, String> {
    if !store::valid_name(&candidate.name) {
        return Err(
            "server name must start with a letter, number, or '_', and use only letters, numbers, '.', '_' or '-'"
                .into(),
        );
    }
    if proxy_set(candidate.proxy.as_deref()) {
        return Err("ProxyJump or ProxyCommand is set, and moor connects directly".into());
    }
    if env.existing.contains_key(&candidate.name) {
        return Err("already in moor".into());
    }
    let port = match candidate.port.as_deref() {
        None => 22,
        Some(value) => parse_port(value)?,
    };
    let user = expand_user(candidate.user.as_deref(), candidate, env, port)?;
    let host = expand_host(candidate, env, &user, port)?;
    let key = first_key(candidate, env, &user, port);
    let (auth, key) = match key {
        Some(path) => (Auth::Key, Some(path)),
        None => (Auth::Plain, None),
    };
    Ok(Server {
        host,
        port,
        user,
        auth,
        key,
    })
}

fn proxy_set(value: Option<&str>) -> bool {
    match value.map(str::trim) {
        None | Some("") => false,
        Some(value) => !value.eq_ignore_ascii_case("none"),
    }
}

fn parse_port(value: &str) -> Result<u16, String> {
    match value.parse::<u16>() {
        Ok(port) if port > 0 => Ok(port),
        _ => Err("port must be a number from 1 to 65535".into()),
    }
}

fn expand_user(
    raw: Option<&str>,
    candidate: &Candidate,
    env: &ImportEnv<'_>,
    port: u16,
) -> Result<String, String> {
    let source = raw.unwrap_or(env.local_user);
    let user = expand_tokens(source, &candidate.name, "", env.local_user, env.home, port);
    let user = if user.is_empty() {
        env.local_user.to_string()
    } else {
        user
    };
    if store::valid_user(&user) {
        Ok(user)
    } else {
        Err("no user".into())
    }
}

fn expand_host(
    candidate: &Candidate,
    env: &ImportEnv<'_>,
    user: &str,
    port: u16,
) -> Result<String, String> {
    let raw = candidate.hostname.as_deref().unwrap_or(&candidate.name);
    let host = expand_tokens(raw, &candidate.name, user, env.local_user, env.home, port);
    let host = store::normalize_host(host.trim());
    if host.is_empty() || host.contains('%') || host.contains('*') || host.contains('?') {
        return Err("host is missing or not usable".into());
    }
    if store::valid_host(&host) {
        Ok(host)
    } else {
        Err("host is missing or not usable".into())
    }
}

fn first_key(candidate: &Candidate, env: &ImportEnv<'_>, user: &str, port: u16) -> Option<String> {
    candidate.identity_files.iter().find_map(|raw| {
        let expanded = expand_tokens(raw, &candidate.name, user, env.local_user, env.home, port);
        existing_key(&expanded, env.home)
    })
}

fn existing_key(raw: &str, home: &Path) -> Option<String> {
    let path = expand_home(raw.trim(), home);
    let candidates = if path.is_absolute() {
        vec![path]
    } else {
        vec![home.join(".ssh").join(&path), path]
    };
    candidates.iter().find_map(|candidate| {
        let meta = fs::metadata(candidate).ok()?;
        if !meta.is_file() {
            return None;
        }
        let full = fs::canonicalize(candidate).ok()?;
        Some(store::plain_absolute(full).display().to_string())
    })
}

fn expand_home(path: &str, home: &Path) -> PathBuf {
    if path == "~" {
        return home.to_path_buf();
    }
    if let Some(rest) = path.strip_prefix("~/") {
        return home.join(rest);
    }
    #[cfg(windows)]
    if let Some(rest) = path.strip_prefix("~\\") {
        return home.join(rest);
    }
    PathBuf::from(path)
}

fn expand_tokens(
    input: &str,
    alias: &str,
    remote_user: &str,
    local_user: &str,
    home: &Path,
    port: u16,
) -> String {
    let mut out = String::new();
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('%') => out.push('%'),
            Some('h' | 'n') => out.push_str(alias),
            Some('r') => out.push_str(remote_user),
            Some('u') => out.push_str(local_user),
            Some('d') => out.push_str(&home.display().to_string()),
            Some('p') => out.push_str(&port.to_string()),
            Some(other) => {
                out.push('%');
                out.push(other);
            }
            None => out.push('%'),
        }
    }
    out
}

fn candidates_from(directives: &[Directive]) -> Vec<Candidate> {
    let sections = sections_from(directives);
    let mut names = Vec::new();
    let mut seen = HashSet::new();
    for section in &sections {
        if section.ignored {
            continue;
        }
        for name in literals(&section.patterns) {
            if seen.insert(name.clone()) {
                names.push(name);
            }
        }
    }
    names
        .into_iter()
        .map(|name| resolve(&name, &sections))
        .collect()
}

fn sections_from(directives: &[Directive]) -> Vec<Section> {
    let mut sections = vec![Section::prelude()];
    for directive in directives {
        if directive.keyword == "host" {
            if directive.args.is_empty() {
                continue;
            }
            sections.push(Section::host(directive.args.clone()));
            continue;
        }
        if directive.keyword == "match" {
            sections.push(Section::ignored());
            continue;
        }
        if let Some(section) = sections.last_mut() {
            section.apply(&directive.keyword, &directive.args);
        }
    }
    sections
}

fn resolve(name: &str, sections: &[Section]) -> Candidate {
    let mut hostname = None;
    let mut user = None;
    let mut port = None;
    let mut identity_files = Vec::new();
    let mut proxy = None;
    for section in sections {
        if section.ignored || !section.matches(name) {
            continue;
        }
        if hostname.is_none() {
            hostname.clone_from(&section.hostname);
        }
        if user.is_none() {
            user.clone_from(&section.user);
        }
        if port.is_none() {
            port.clone_from(&section.port);
        }
        if proxy.is_none() {
            proxy.clone_from(&section.proxy);
        }
        identity_files.extend(section.identities.iter().cloned());
    }
    Candidate {
        name: name.to_string(),
        hostname,
        port,
        user,
        identity_files,
        proxy,
    }
}

impl Section {
    fn prelude() -> Self {
        Self {
            patterns: Vec::new(),
            ignored: false,
            hostname: None,
            user: None,
            port: None,
            identities: Vec::new(),
            proxy: None,
        }
    }

    fn host(patterns: Vec<String>) -> Self {
        Self {
            patterns,
            ignored: false,
            hostname: None,
            user: None,
            port: None,
            identities: Vec::new(),
            proxy: None,
        }
    }

    fn ignored() -> Self {
        Self {
            patterns: Vec::new(),
            ignored: true,
            hostname: None,
            user: None,
            port: None,
            identities: Vec::new(),
            proxy: None,
        }
    }

    fn apply(&mut self, keyword: &str, args: &[String]) {
        if self.ignored || args.is_empty() {
            return;
        }
        match keyword {
            "hostname" => set_first(&mut self.hostname, &args[0]),
            "user" => set_first(&mut self.user, &args[0]),
            "port" => set_first(&mut self.port, &args[0]),
            "identityfile" => self
                .identities
                .extend(args.iter().filter(|arg| !arg.is_empty()).cloned()),
            "proxyjump" | "proxycommand" => set_first(&mut self.proxy, &args.join(" ")),
            _ => {}
        }
    }

    fn matches(&self, host: &str) -> bool {
        if self.patterns.is_empty() {
            return true;
        }
        let mut positive = false;
        for pattern in pattern_pieces(&self.patterns) {
            if let Some(negated) = pattern.strip_prefix('!') {
                if glob_match(negated, host) {
                    return false;
                }
            } else if glob_match(&pattern, host) {
                positive = true;
            }
        }
        positive
    }
}

fn set_first(slot: &mut Option<String>, value: &str) {
    if slot.is_none() && !value.is_empty() {
        *slot = Some(value.to_string());
    }
}

fn literals(patterns: &[String]) -> Vec<String> {
    pattern_pieces(patterns)
        .filter(|pattern| {
            !pattern.starts_with('!') && !pattern.contains('*') && !pattern.contains('?')
        })
        .collect()
}

fn pattern_pieces(patterns: &[String]) -> impl Iterator<Item = String> + '_ {
    patterns.iter().flat_map(|pattern| {
        pattern
            .split(',')
            .map(str::trim)
            .filter(|piece| !piece.is_empty())
            .map(str::to_string)
    })
}

fn glob_match(pattern: &str, text: &str) -> bool {
    fn rec(pattern: &[u8], text: &[u8]) -> bool {
        match (pattern.first(), text.first()) {
            (None, None) => true,
            (Some(b'*'), _) => {
                rec(&pattern[1..], text) || (!text.is_empty() && rec(pattern, &text[1..]))
            }
            (Some(b'?'), Some(_)) => rec(&pattern[1..], &text[1..]),
            (Some(a), Some(b)) if a.eq_ignore_ascii_case(b) => rec(&pattern[1..], &text[1..]),
            _ => false,
        }
    }
    rec(pattern.as_bytes(), text.as_bytes())
}

fn read_directives(
    path: &Path,
    depth: usize,
    seen: &mut HashSet<PathBuf>,
) -> Result<Vec<Directive>, String> {
    if depth > 16 {
        return Err(format!(
            "SSH config includes nest too deeply at {}",
            path.display()
        ));
    }
    let canon = fs::canonicalize(path)
        .map_err(|error| format!("could not read {}: {error}", path.display()))?;
    if !seen.insert(canon.clone()) {
        return Err(format!("SSH config include loop at {}", canon.display()));
    }
    let text = fs::read_to_string(&canon)
        .map_err(|error| format!("could not read {}: {error}", canon.display()))?;
    let mut directives = Vec::new();
    let body = text.strip_prefix('\u{feff}').unwrap_or(&text);
    for line in body.lines() {
        let Some((keyword, args)) = parse_line(line) else {
            continue;
        };
        if keyword == "include" {
            for included in include_paths(&args)? {
                directives.extend(read_directives(&included, depth + 1, seen)?);
            }
            continue;
        }
        directives.push(Directive { keyword, args });
    }
    seen.remove(&canon);
    Ok(directives)
}

fn include_paths(args: &[String]) -> Result<Vec<PathBuf>, String> {
    let home = store::home_dir()?;
    let mut paths = Vec::new();
    for arg in args {
        paths.extend(expand_include(arg, &home)?);
    }
    Ok(paths)
}

fn expand_include(arg: &str, home: &Path) -> Result<Vec<PathBuf>, String> {
    let expanded = expand_tokens(arg, "", "", "", home, 22);
    let path = expand_home(expanded.trim(), home);
    let path = if path.is_absolute() {
        path
    } else {
        home.join(".ssh").join(path)
    };
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return Err(format!("could not read include {}", path.display()));
    };
    if !name.contains('*') && !name.contains('?') {
        if path.is_file() {
            return Ok(vec![path]);
        }
        return Err(format!("could not read include {}", path.display()));
    }
    let Some(parent) = path.parent() else {
        return Ok(Vec::new());
    };
    let Ok(entries) = fs::read_dir(parent) else {
        return Ok(Vec::new());
    };
    let mut matched = Vec::new();
    for entry in entries {
        let Ok(entry) = entry else {
            continue;
        };
        let Ok(file_name) = entry.file_name().into_string() else {
            continue;
        };
        if file_name == "." || file_name == ".." {
            continue;
        }
        if !glob_match(name, &file_name) {
            continue;
        }
        let full = entry.path();
        if full.is_file() {
            matched.push(full);
        }
    }
    matched.sort();
    Ok(matched)
}

fn parse_line(line: &str) -> Option<(String, Vec<String>)> {
    let line = line.trim().trim_end_matches('\r');
    let mut args = tokenize(line);
    if args.is_empty() {
        return None;
    }
    let first = args.remove(0);
    let (keyword, inline) = match first.split_once('=') {
        Some((keyword, value)) => (keyword.to_string(), Some(value.to_string())),
        None => (first, None),
    };
    if let Some(value) = inline
        && !value.is_empty()
    {
        args.insert(0, value);
    }
    if args.first().is_some_and(|arg| arg == "=") {
        args.remove(0);
    }
    let keyword = keyword.trim().to_ascii_lowercase();
    if keyword.is_empty() {
        None
    } else {
        Some((keyword, args))
    }
}

fn tokenize(line: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    for c in line.chars() {
        if quoted {
            if c == '"' {
                quoted = false;
            } else {
                current.push(c);
            }
            continue;
        }
        if c == '"' {
            quoted = true;
            continue;
        }
        if c == '#' {
            break;
        }
        if c.is_whitespace() {
            if !current.is_empty() {
                args.push(std::mem::take(&mut current));
            }
            continue;
        }
        current.push(c);
    }
    if !current.is_empty() {
        args.push(current);
    }
    args
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{self, Auth, Server};
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP: AtomicU64 = AtomicU64::new(0);

    fn temp_dir() -> PathBuf {
        let n = TEMP.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("moor-sshconfig-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
        let path = dir.join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, text).unwrap();
        path
    }

    fn candidate<'a>(items: &'a [Candidate], name: &str) -> &'a Candidate {
        items.iter().find(|item| item.name == name).unwrap()
    }

    #[test]
    fn parses_hosts_with_first_value_winning() {
        let dir = temp_dir();
        let config = write(
            &dir,
            "config",
            "\
# lab box
Host prod
  HostName 203.0.113.10
  User deploy
  Port 2222
  IdentityFile ~/.ssh/id_ed25519

Host lab,db extra
  HostName=198.51.100.20
  User deploy

Host *.cloud
  User root

Host *
  User ubuntu
  IdentityFile ~/.ssh/id_default

Host bastion
  HostName 203.0.113.5
  ProxyJump other

Match host secret
  User nope
",
        );
        let found = load(&config).unwrap();
        let names: Vec<_> = found.iter().map(|item| item.name.as_str()).collect();
        assert_eq!(names, ["prod", "lab", "db", "extra", "bastion"]);

        let prod = candidate(&found, "prod");
        assert_eq!(prod.hostname.as_deref(), Some("203.0.113.10"));
        assert_eq!(prod.user.as_deref(), Some("deploy"));
        assert_eq!(prod.port.as_deref(), Some("2222"));
        assert_eq!(
            prod.identity_files,
            [
                "~/.ssh/id_ed25519".to_string(),
                "~/.ssh/id_default".to_string()
            ]
        );
        assert!(prod.proxy.is_none());

        let lab = candidate(&found, "lab");
        assert_eq!(lab.user.as_deref(), Some("deploy"));
        assert_eq!(lab.identity_files, ["~/.ssh/id_default".to_string()]);

        let bastion = candidate(&found, "bastion");
        assert_eq!(bastion.proxy.as_deref(), Some("other"));
        assert_eq!(bastion.user.as_deref(), Some("ubuntu"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn later_host_star_fills_missing_user_only() {
        let dir = temp_dir();
        let config = write(
            &dir,
            "config",
            "\
Host prod
  HostName 203.0.113.10

Host *
  User ubuntu
  Port 2200
",
        );
        let found = load(&config).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].user.as_deref(), Some("ubuntu"));
        assert_eq!(found[0].port.as_deref(), Some("2200"));
        assert_eq!(found[0].hostname.as_deref(), Some("203.0.113.10"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn negation_and_quotes() {
        let dir = temp_dir();
        let config = write(
            &dir,
            "config",
            "\
Host * !prod
  ProxyJump jump

Host prod
  HostName 203.0.113.10
  User deploy
  IdentityFile \"~/keys/my key\"
",
        );
        let found = load(&config).unwrap();
        assert_eq!(found.len(), 1);
        assert!(found[0].proxy.is_none());
        assert_eq!(found[0].identity_files, ["~/keys/my key".to_string()]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn include_is_read_in_place() {
        let dir = temp_dir();
        let extra = write(
            &dir,
            "extra.conf",
            "\
Host extra
  HostName 198.51.100.8
  User dev
",
        );
        let config = write(
            &dir,
            "config",
            &format!(
                "\
Include \"{}\"
Host prod
  HostName 203.0.113.10
  User deploy
",
                extra.display()
            ),
        );
        let found = load(&config).unwrap();
        assert_eq!(
            found
                .iter()
                .map(|item| item.name.as_str())
                .collect::<Vec<_>>(),
            ["extra", "prod"]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn include_glob_is_sorted() {
        let dir = temp_dir();
        write(
            &dir,
            "config.d/b.conf",
            "Host b\n  HostName 198.51.100.2\n  User dev\n",
        );
        write(
            &dir,
            "config.d/a.conf",
            "Host a\n  HostName 198.51.100.1\n  User dev\n",
        );
        let glob = dir.join("config.d").join("*.conf");
        let config = write(&dir, "config", &format!("Include \"{}\"\n", glob.display()));
        let found = load(&config).unwrap();
        assert_eq!(
            found
                .iter()
                .map(|item| item.name.as_str())
                .collect::<Vec<_>>(),
            ["a", "b"]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn select_keeps_existing_and_skips_proxy() {
        let home = temp_dir();
        let key = home.join("id_ed25519");
        fs::write(&key, "key").unwrap();
        let missing = home.join("missing");
        let candidates = vec![
            Candidate {
                name: "prod".into(),
                hostname: Some("203.0.113.10".into()),
                port: Some("2222".into()),
                user: Some("deploy".into()),
                identity_files: vec![missing.display().to_string(), key.display().to_string()],
                proxy: None,
            },
            Candidate {
                name: "lab".into(),
                hostname: Some("198.51.100.20".into()),
                port: None,
                user: None,
                identity_files: Vec::new(),
                proxy: None,
            },
            Candidate {
                name: "bastion".into(),
                hostname: Some("203.0.113.5".into()),
                port: None,
                user: Some("jump".into()),
                identity_files: Vec::new(),
                proxy: Some("other".into()),
            },
            Candidate {
                name: "lab".into(),
                hostname: None,
                port: None,
                user: Some("deploy".into()),
                identity_files: Vec::new(),
                proxy: None,
            },
        ];
        let mut existing = BTreeMap::new();
        existing.insert(
            "lab".into(),
            Server {
                host: "198.51.100.20".into(),
                port: 22,
                user: "ubuntu".into(),
                auth: Auth::Plain,
                key: None,
            },
        );
        let env = ImportEnv {
            home: &home,
            local_user: "dev",
            existing: &existing,
        };
        let (ready, skipped) = select(&candidates, &env);
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0].name, "prod");
        assert_eq!(ready[0].server.host, "203.0.113.10");
        assert_eq!(ready[0].server.port, 2222);
        assert_eq!(ready[0].server.user, "deploy");
        assert_eq!(ready[0].server.auth, Auth::Key);
        let full = store::plain_absolute(fs::canonicalize(&key).unwrap())
            .display()
            .to_string();
        assert_eq!(ready[0].server.key.as_deref(), Some(full.as_str()));
        assert_eq!(skipped[0].name, "lab");
        assert_eq!(skipped[0].reason, "already in moor");
        assert_eq!(skipped[1].name, "bastion");
        assert!(skipped[1].reason.contains("ProxyJump"));
        assert_eq!(skipped[2].reason, "already in moor");
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn missing_key_is_a_plain_login() {
        let home = temp_dir();
        let candidates = vec![Candidate {
            name: "prod".into(),
            hostname: None,
            port: None,
            user: Some("deploy".into()),
            identity_files: vec![home.join("no-such-key").display().to_string()],
            proxy: None,
        }];
        let existing = BTreeMap::new();
        let env = ImportEnv {
            home: &home,
            local_user: "dev",
            existing: &existing,
        };
        let (ready, skipped) = select(&candidates, &env);
        assert!(skipped.is_empty());
        assert_eq!(ready[0].server.auth, Auth::Plain);
        assert_eq!(ready[0].server.host, "prod");
        assert_eq!(ready[0].server.port, 22);
        assert!(ready[0].server.key.is_none());
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn include_loop_is_an_error() {
        let dir = temp_dir();
        let config = dir.join("config");
        fs::write(&config, format!("Include \"{}\"\n", config.display())).unwrap();
        let error = load(&config).unwrap_err();
        assert!(error.contains("include loop"), "{error}");
        let _ = fs::remove_dir_all(&dir);
    }
}
