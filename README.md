# moor

<p align="center">
  <img src="docs/moor-logo.jpg" alt="moor logo" width="180">
</p>

moor remembers SSH servers and connects to them by a short name.

A server is a name you pick, a host, a port, a user, and how you log in. The list lives in `~/.moor/servers.toml` (`%USERPROFILE%\.moor\servers.toml` on Windows). Private keys stay in the files you already have; moor stores the path.

It runs on macOS, Linux, and Windows. bash, zsh, fish, PowerShell, and cmd can all launch it, because it is an ordinary program on `PATH`.

## Install

Install Rust, then:

```sh
git clone https://github.com/MROMER444/moor.git
cd moor
cargo install --path . --root ~/.local
```

On macOS and Linux that puts `moor` at `~/.local/bin/moor`. On Windows, install with Cargo's own bin directory instead, which is already on `PATH`:

```powershell
cargo install --path .
```

`moor ssh` needs OpenSSH (`ssh` on `PATH`). Windows calls this the OpenSSH Client optional feature.

## Commands

Register a server. Port `22` is the default. The password is typed at the prompt.

```text
$ moor add prod-web
Host: 203.0.113.10
Port [22]:
User: deploy
Login (password/key/plain): password
Password:
Saved prod-web.

$ moor add db
Host: 198.51.100.20
Port [22]:
User: ubuntu
Login (password/key/plain): key
Key path: ~/.ssh/id_ed25519
Saved db.

$ moor add staging
Host: 10.0.0.8
Port [22]: 2222
User: dev
Login (password/key/plain): plain
Saved staging.
```

Three login kinds:

- **password.** Host, port, user, and a password saved for your user.
- **key.** Host, port, user, and the path to a private key.
- **plain.** Host, port, and user. This is the `ssh user@host` case: your ssh-agent, default keys, or `~/.ssh/config` do the rest.

List them:

```text
$ moor list
┌──────────┬──────────┬─────────────────────────┐
│ NAME     │ LOGIN    │ TARGET                  │
├──────────┼──────────┼─────────────────────────┤
│ db       │ key      │ ubuntu@198.51.100.20:22 │
│ prod-web │ password │ deploy@203.0.113.10:22  │
│ staging  │ plain    │ dev@10.0.0.8:2222       │
└──────────┴──────────┴─────────────────────────┘
```

Connect:

```text
$ moor ssh db
```

`moor ssh prod-web` logs in as `deploy` and uses the saved password. `moor ssh staging` runs `ssh -p 2222 dev@10.0.0.8`.

Delete one server. A password server loses its saved password too.

```text
$ moor rm staging
Removed staging.
```

## Where secrets live

`~/.moor/servers.toml` holds names, hosts, ports, users, login kinds, and key paths. On macOS and Linux that file is readable only by you.

A password is not written in the server list and is not passed as a command argument.

- **macOS.** The login Keychain, through `/usr/bin/security`.
- **Linux.** The desktop keyring (Secret Service: GNOME Keyring or KWallet). Key and plain logins work without it. A password login needs the keyring running.
- **Windows.** Credential Manager.

The first connection to a password server stores a new host key. A host key that changes later is refused. Key and plain logins use SSH's normal host-key check.

Set `MOOR_HOME` to keep the server list somewhere other than `~/.moor`.

## Develop

```sh
cargo test
```
