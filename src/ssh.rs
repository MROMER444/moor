use std::io;
use std::process::Command;

use crate::store::{Auth, Server};

pub fn command_args(server: &Server) -> Vec<String> {
    let mut args = Vec::new();
    if server.auth == Auth::Password {
        option(
            &mut args,
            "PreferredAuthentications=keyboard-interactive,password",
        );
        option(&mut args, "PubkeyAuthentication=no");
        option(&mut args, "PasswordAuthentication=yes");
        option(&mut args, "KbdInteractiveAuthentication=yes");
        option(&mut args, "NumberOfPasswordPrompts=1");
        option(&mut args, "StrictHostKeyChecking=accept-new");
    }
    if server.auth == Auth::Key
        && let Some(key) = &server.key
    {
        args.push("-i".into());
        args.push(key.clone());
        option(&mut args, "IdentitiesOnly=yes");
    }
    args.push("-p".into());
    args.push(server.port.to_string());
    args.push(crate::store::destination(&server.user, &server.host));
    args
}

fn option(args: &mut Vec<String>, value: &str) {
    args.push("-o".into());
    args.push(value.into());
}

pub fn exec(name: &str, server: &Server) -> io::Error {
    let mut cmd = Command::new("ssh");
    cmd.args(command_args(server));
    if server.auth == Auth::Password {
        match std::env::current_exe() {
            Ok(exe) => {
                cmd.env("MOOR_ASKPASS", "1");
                cmd.env("MOOR_SERVER", name);
                cmd.env("SSH_ASKPASS", exe);
                cmd.env("SSH_ASKPASS_REQUIRE", "force");
            }
            Err(error) => return error,
        }
    }
    // Unix replaces this process so the terminal stays attached to ssh.
    // Windows waits for ssh and exits with its status.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.exec()
    }
    #[cfg(windows)]
    {
        match cmd.status() {
            Ok(status) => std::process::exit(status.code().unwrap_or(1)),
            Err(error) => error,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server(auth: Auth, port: u16, key: Option<&str>) -> Server {
        Server {
            host: "203.0.113.10".into(),
            port,
            user: "deploy".into(),
            auth,
            key: key.map(str::to_string),
        }
    }

    #[test]
    fn plain_is_user_host_and_port() {
        let args = command_args(&server(Auth::Plain, 2222, None));
        assert_eq!(args, ["-p", "2222", "deploy@203.0.113.10"]);
    }

    #[test]
    fn key_uses_only_that_identity() {
        let args = command_args(&server(Auth::Key, 22, Some("/keys/id_ed25519")));
        assert!(
            args.windows(2)
                .any(|pair| pair == ["-i", "/keys/id_ed25519"])
        );
        assert!(args.iter().any(|arg| arg == "IdentitiesOnly=yes"));
        assert!(!args.iter().any(|arg| arg.contains("PubkeyAuthentication")));
        assert_eq!(args.last().map(String::as_str), Some("deploy@203.0.113.10"));
    }

    #[test]
    fn password_does_not_offer_a_key() {
        let args = command_args(&server(Auth::Password, 22, None));
        assert!(args.iter().any(|arg| arg == "PubkeyAuthentication=no"));
        assert!(
            args.iter()
                .any(|arg| arg == "StrictHostKeyChecking=accept-new")
        );
        assert!(!args.iter().any(|arg| arg == "-i"));
        assert_eq!(args[args.len() - 3], "-p");
        assert_eq!(args[args.len() - 2], "22");
        assert_eq!(args[args.len() - 1], "deploy@203.0.113.10");
    }
}
