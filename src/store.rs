use std::collections::BTreeMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Auth {
    Password,
    Key,
    Plain,
}

impl Auth {
    pub fn as_str(self) -> &'static str {
        match self {
            Auth::Password => "password",
            Auth::Key => "key",
            Auth::Plain => "plain",
        }
    }
}

impl std::fmt::Display for Auth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.pad(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Server {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub auth: Auth,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
}

impl Server {
    pub fn target(&self) -> String {
        format!("{}:{}", destination(&self.user, &self.host), self.port)
    }
}

pub fn destination(user: &str, host: &str) -> String {
    if host.contains(':') {
        format!("{user}@[{host}]")
    } else {
        format!("{user}@{host}")
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Store {
    #[serde(default)]
    pub servers: BTreeMap<String, Server>,
}

pub fn data_dir() -> Result<PathBuf, String> {
    if let Some(dir) = env::var_os("MOOR_HOME")
        && !dir.is_empty()
    {
        return Ok(PathBuf::from(dir));
    }
    Ok(home_dir()?.join(".moor"))
}

pub fn home_dir() -> Result<PathBuf, String> {
    for key in ["HOME", "USERPROFILE"] {
        if let Some(dir) = env::var_os(key)
            && !dir.is_empty()
        {
            return Ok(PathBuf::from(dir));
        }
    }
    Err("HOME is not set".into())
}

impl Store {
    pub fn load(dir: &Path) -> Result<Self, String> {
        let path = dir.join("servers.toml");
        match fs::read_to_string(&path) {
            Ok(text) if text.trim().is_empty() => Ok(Store::default()),
            Ok(text) => toml::from_str(&text)
                .map_err(|error| format!("could not read {}: {error}", path.display())),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Store::default()),
            Err(error) => Err(format!("could not read {}: {error}", path.display())),
        }
    }

    pub fn save(&self, dir: &Path) -> Result<(), String> {
        fs::create_dir_all(dir)
            .map_err(|error| format!("could not create {}: {error}", dir.display()))?;
        set_mode(dir, 0o700)?;
        let path = dir.join("servers.toml");
        let tmp = dir.join(".servers.toml.tmp");
        let text = toml::to_string_pretty(self)
            .map_err(|error| format!("could not write the server list: {error}"))?;
        write_private(&tmp, text.as_bytes())?;
        fs::rename(&tmp, &path)
            .map_err(|error| format!("could not write {}: {error}", path.display()))?;
        set_mode(&path, 0o600)?;
        Ok(())
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|error| format!("could not write {}: {error}", path.display()))?;
    file.write_all(bytes)
        .map_err(|error| format!("could not write {}: {error}", path.display()))?;
    Ok(())
}

fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|error| format!("could not set permissions on {}: {error}", path.display()))
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
        Ok(())
    }
}

pub fn plain_absolute(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        let text = path.as_os_str().to_string_lossy();
        if let Some(rest) = text.strip_prefix(r"\\?\") {
            if let Some(unc) = rest.strip_prefix(r"UNC\") {
                return PathBuf::from(format!(r"\\{unc}"));
            }
            return PathBuf::from(rest.to_string());
        }
    }
    path
}

pub fn valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphanumeric() || first == '_')
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

pub fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('-')
        && !host
            .chars()
            .any(|c| c.is_whitespace() || c == '/' || c == '@')
}

pub fn valid_user(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= 64
        && !user.starts_with('-')
        && !user
            .chars()
            .any(|c| c.is_whitespace() || c == '@' || c == ':')
}

pub fn normalize_host(host: &str) -> String {
    if host.starts_with('[') && host.ends_with(']') && host.len() > 2 {
        host[1..host.len() - 1].to_string()
    } else {
        host.to_string()
    }
}

pub fn expand_tilde(path: &str) -> PathBuf {
    let Ok(home) = home_dir() else {
        return PathBuf::from(path);
    };
    if path == "~" {
        return home;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn names_hosts_and_users() {
        assert!(valid_name("prod-web"));
        assert!(valid_name("db"));
        assert!(valid_name("_lab"));
        assert!(!valid_name(""));
        assert!(!valid_name("-web"));
        assert!(!valid_name("has space"));
        assert!(!valid_name(&"a".repeat(65)));

        assert!(valid_host("203.0.113.10"));
        assert!(valid_host("example.com"));
        assert!(valid_host("2001:db8::1"));
        assert!(!valid_host(""));
        assert!(!valid_host("-bad"));
        assert!(!valid_host("has space"));

        assert_eq!(normalize_host("[2001:db8::1]"), "2001:db8::1");
        assert_eq!(normalize_host("203.0.113.10"), "203.0.113.10");

        assert!(valid_user("deploy"));
        assert!(!valid_user(""));
        assert!(!valid_user("a b"));
        assert!(!valid_user("user@host"));
    }

    #[test]
    fn target_brackets_ipv6() {
        let server = Server {
            host: "2001:db8::1".into(),
            port: 22,
            user: "root".into(),
            auth: Auth::Plain,
            key: None,
        };
        assert_eq!(server.target(), "root@[2001:db8::1]:22");
        assert_eq!(destination("deploy", "203.0.113.10"), "deploy@203.0.113.10");
    }

    #[test]
    fn roundtrip_is_private_and_sorted() {
        let n = TEMP.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!("moor-test-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        let mut store = Store::default();
        store.servers.insert(
            "prod-web".into(),
            Server {
                host: "203.0.113.10".into(),
                port: 22,
                user: "deploy".into(),
                auth: Auth::Password,
                key: None,
            },
        );
        store.servers.insert(
            "db".into(),
            Server {
                host: "198.51.100.20".into(),
                port: 22,
                user: "ubuntu".into(),
                auth: Auth::Key,
                key: Some("/Users/omer/.ssh/id_ed25519".into()),
            },
        );
        store.save(&dir).unwrap();

        let path = dir.join("servers.toml");
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.find("[servers.db]").unwrap() < text.find("[servers.prod-web]").unwrap());
        assert!(!text.contains("password ="));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }

        let loaded = Store::load(&dir).unwrap();
        assert_eq!(loaded, store);
        assert!(loaded.servers["prod-web"].key.is_none());

        let missing = dir.join("absent");
        assert!(Store::load(&missing).unwrap().servers.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}
