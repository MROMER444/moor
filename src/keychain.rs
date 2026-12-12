#[cfg(target_os = "macos")]
use std::io::{self, Write};
#[cfg(target_os = "macos")]
use std::os::unix::process::CommandExt;
#[cfg(target_os = "macos")]
use std::process::{Command, Output, Stdio};

const SERVICE: &str = "moor";

pub fn store_name() -> &'static str {
    if cfg!(target_os = "macos") {
        "Keychain"
    } else if cfg!(target_os = "windows") {
        "Credential Manager"
    } else {
        "keyring"
    }
}

pub fn set_password(account: &str, password: &str) -> Result<(), String> {
    if password.is_empty() || password.contains('\n') || password.contains('\r') {
        return Err("password cannot be empty or contain a newline".into());
    }
    set_password_native(account, password)
}

pub fn get_password(account: &str) -> Result<String, String> {
    get_password_native(account)
}

pub fn delete_password(account: &str) -> Result<(), String> {
    delete_password_native(account)
}

#[cfg(target_os = "macos")]
fn set_password_native(account: &str, password: &str) -> Result<(), String> {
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
            .ok_or_else(|| format!("could not write the password to {}", store_name()))?;
        writeln!(stdin, "{password}")
            .and_then(|()| writeln!(stdin, "{password}"))
            .map_err(|error| {
                format!("could not write the password to {}: {error}", store_name())
            })?;
    }
    let output = child
        .wait_with_output()
        .map_err(|error| format!("could not save the password to {}: {error}", store_name()))?;
    if !output.status.success() {
        return Err(failure("save the password", &output));
    }
    match get_password(account) {
        Ok(stored) if stored == password => Ok(()),
        Ok(_) => {
            let _ = delete_password(account);
            Err(format!("{} did not keep the password", store_name()))
        }
        Err(error) => Err(error),
    }
}

#[cfg(target_os = "macos")]
fn get_password_native(account: &str) -> Result<String, String> {
    let output = run(&["find-generic-password", "-s", SERVICE, "-a", account, "-w"])?;
    if missing(&output) {
        return Err(format!("no password in {} for {account}", store_name()));
    }
    if !output.status.success() {
        return Err(failure("read the password", &output));
    }
    decode_secret(&output.stdout)
}

#[cfg(target_os = "macos")]
fn delete_password_native(account: &str) -> Result<(), String> {
    let output = run(&["delete-generic-password", "-s", SERVICE, "-a", account])?;
    if output.status.success() || missing(&output) {
        return Ok(());
    }
    Err(failure("delete the password", &output))
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn setsid() -> i32;
}

#[cfg(target_os = "macos")]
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

#[cfg(target_os = "macos")]
fn run(args: &[&str]) -> Result<Output, String> {
    command(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|error| format!("could not run /usr/bin/security: {error}"))
}

#[cfg(target_os = "macos")]
fn missing(output: &Output) -> bool {
    output.status.code() == Some(44) || stderr(output).contains("could not be found")
}

#[cfg(target_os = "macos")]
fn failure(action: &str, output: &Output) -> String {
    let detail = stderr(output);
    let name = store_name();
    if detail.is_empty() {
        format!("could not {action} in {name}")
    } else {
        format!("could not {action} in {name}: {detail}")
    }
}

#[cfg(target_os = "macos")]
fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).trim().to_string()
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn set_password_native(account: &str, password: &str) -> Result<(), String> {
    let saved = entry(account)?;
    saved
        .set_password(password)
        .map_err(|error| platform("save the password", &error))?;
    // A second entry reads the store again, so a failed write cannot look saved.
    let stored = entry(account)?
        .get_password()
        .map_err(|error| platform("read the password", &error))?;
    if stored == password {
        Ok(())
    } else {
        let _ = delete_password(account);
        Err(format!("{} did not keep the password", store_name()))
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn get_password_native(account: &str) -> Result<String, String> {
    match entry(account)?.get_password() {
        Ok(password) => Ok(password),
        Err(keyring::Error::NoEntry) => {
            Err(format!("no password in {} for {account}", store_name()))
        }
        Err(error) => Err(platform("read the password", &error)),
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn delete_password_native(account: &str) -> Result<(), String> {
    match entry(account)?.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(error) => Err(platform("delete the password", &error)),
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn entry(account: &str) -> Result<keyring::Entry, String> {
    keyring::Entry::new(SERVICE, account)
        .map_err(|error| platform("open the password store", &error))
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn platform(action: &str, error: &keyring::Error) -> String {
    let message = format!("could not {action} in {}: {error}", store_name());
    #[cfg(target_os = "linux")]
    if matches!(
        error,
        keyring::Error::NoStorageAccess(_)
            | keyring::Error::NoDefaultStore
            | keyring::Error::PlatformFailure(_)
    ) {
        return format!(
            "{message}. Start a Secret Service such as GNOME Keyring or KWallet, then try again."
        );
    }
    message
}

#[cfg(any(test, target_os = "macos"))]
fn decode_secret(bytes: &[u8]) -> Result<String, String> {
    let text = String::from_utf8(bytes.to_vec())
        .map_err(|_| format!("password in {} is not text", store_name()))?;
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
