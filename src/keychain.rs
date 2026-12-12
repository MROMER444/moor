use std::io::{self, Write};
use std::os::unix::process::CommandExt;
use std::process::{Command, Output, Stdio};

const SERVICE: &str = "moor";

unsafe extern "C" {
    fn setsid() -> i32;
}

pub fn set_password(account: &str, password: &str) -> Result<(), String> {
    if password.is_empty() || password.contains('\n') || password.contains('\r') {
        return Err("password cannot be empty or contain a newline".into());
    }
    let label = format!("moor: {account}");
    let comment = format!("SSH password for {account}");
    // `-w` with no value makes `security` read the password and a confirmation
    // from stdin, so the password is not a process argument.
    let mut child = command(&[
        "add-generic-password",
        "-U",
        "-s",
        SERVICE,
        "-a",
        account,
        "-l",
        &label,
        "-j",
        &comment,
        "-w",
    ])
    .stdin(Stdio::piped())
    .spawn()
    .map_err(|error| format!("could not run /usr/bin/security: {error}"))?;
    {
        let stdin = child
            .stdin
            .as_mut()
            .ok_or("could not write the password to Keychain")?;
        writeln!(stdin, "{password}")
            .and_then(|()| writeln!(stdin, "{password}"))
            .map_err(|error| format!("could not write the password to Keychain: {error}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|error| format!("could not save the password to Keychain: {error}"))?;
    if !output.status.success() {
        return Err(failure("save the password to Keychain", &output));
    }
    match get_password(account) {
        Ok(stored) if stored == password => Ok(()),
        Ok(_) => {
            let _ = delete_password(account);
            Err("Keychain did not keep the password".into())
        }
        Err(error) => Err(error),
    }
}

pub fn get_password(account: &str) -> Result<String, String> {
    let output = run(&["find-generic-password", "-s", SERVICE, "-a", account, "-w"])?;
    if missing(&output) {
        return Err(format!("no password in Keychain for {account}"));
    }
    if !output.status.success() {
        return Err(failure("read the password from Keychain", &output));
    }
    decode_secret(&output.stdout)
}

pub fn delete_password(account: &str) -> Result<(), String> {
    let output = run(&["delete-generic-password", "-s", SERVICE, "-a", account])?;
    if output.status.success() || missing(&output) {
        return Ok(());
    }
    Err(failure("delete the password from Keychain", &output))
}

fn command(args: &[&str]) -> Command {
    let mut cmd = Command::new("/usr/bin/security");
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    unsafe {
        cmd.pre_exec(|| {
            if setsid() == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    cmd
}

fn run(args: &[&str]) -> Result<Output, String> {
    command(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|error| format!("could not run /usr/bin/security: {error}"))
}

fn missing(output: &Output) -> bool {
    output.status.code() == Some(44) || stderr(output).contains("could not be found")
}

fn failure(action: &str, output: &Output) -> String {
    let detail = stderr(output);
    if detail.is_empty() {
        format!("could not {action}")
    } else {
        format!("could not {action}: {detail}")
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).trim().to_string()
}

fn decode_secret(bytes: &[u8]) -> Result<String, String> {
    let text = String::from_utf8(bytes.to_vec())
        .map_err(|_| "password in Keychain is not text".to_string())?;
    Ok(match text.strip_suffix('\n') {
        Some(rest) => rest.to_string(),
        None => text,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_keeps_spaces_and_drops_one_newline() {
        assert_eq!(decode_secret(b"p@ss w0rd!\n").unwrap(), "p@ss w0rd!");
        assert_eq!(decode_secret(b"plain").unwrap(), "plain");
        assert!(decode_secret(&[0xff]).is_err());
    }
}
