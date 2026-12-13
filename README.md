<div align="center">

<img src="docs/moor-logo.png" alt="moor logo" width="156">

# moor

Remember SSH servers. Connect by name.

<img alt="MIT license" src="https://img.shields.io/badge/license-MIT-0A1D3B?style=flat-square">
<img alt="Rust 1.88 or newer" src="https://img.shields.io/badge/rust-1.88%2B-CB9F58?style=flat-square&labelColor=0A1D3B">
<img alt="macOS, Linux, and Windows" src="https://img.shields.io/badge/macOS%20%7C%20Linux%20%7C%20Windows-0A1D3B?style=flat-square">

</div>

moor keeps a list of servers on your machine and opens one by the short name you chose. A server is a name, a host, a port, a user, and how you log in. bash, zsh, fish, PowerShell, and cmd can all launch it once `moor` is on `PATH`.

## Commands

| Command | What it does |
| --- | --- |
| `moor list` | Show every server |
| `moor add <name>` | Register one. The password is typed at the prompt |
| `moor import [file]` | Add servers from an SSH config. The default file is `~/.ssh/config` |
| `moor ssh <name>` | Connect with the saved details |
| `moor rm <name>` | Remove one server, and its saved password |

`moor list` prints a table:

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

With no servers yet, moor prints `No servers yet. Register one with moor add <name>.`

## Import from SSH config

`moor import` reads `Host` names from `~/.ssh/config` and saves the ones moor does not already have. A later import leaves those entries as they are. Pass a path to read a different file.

A host with `IdentityFile` is saved as a key login when that file exists, and as plain otherwise. The user comes from the config, or from your user name when the config does not set one. Wildcard patterns and `Match` blocks are skipped. A host that uses `ProxyJump` or `ProxyCommand` is skipped too, because moor connects directly.

```text
$ moor import
Imported 2 servers from ~/.ssh/config.

┌──────────┬───────┬─────────────────────────┐
│ NAME     │ LOGIN │ TARGET                  │
├──────────┼───────┼─────────────────────────┤
│ db       │ plain │ ubuntu@198.51.100.20:22 │
│ prod-web │ key   │ deploy@203.0.113.10:22  │
└──────────┴───────┴─────────────────────────┘
```

## Register a server

Port `22` is the default. Pick a login kind at the prompt.

<table>
  <tr>
    <td valign="top" width="33%">
      <strong>password</strong><br><br>
      Host, port, user, and a password saved for your user.
    </td>
    <td valign="top" width="33%">
      <strong>key</strong><br><br>
      Host, port, user, and the path to a private key you already have.
    </td>
    <td valign="top" width="33%">
      <strong>plain</strong><br><br>
      Host, port, and user. Your ssh-agent, default keys, or <code>~/.ssh/config</code> do the rest.
    </td>
  </tr>
</table>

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

## Connect and remove

```text
$ moor ssh db
```

`moor ssh prod-web` logs in as `deploy` and uses the saved password. `moor ssh staging` runs `ssh -p 2222 dev@10.0.0.8`.

```text
$ moor rm staging
Removed staging.
```

Removing a password server also deletes the saved password.

`moor ssh` needs OpenSSH (`ssh` on `PATH`). On Windows that is the OpenSSH Client optional feature.

## Install

Install Rust 1.88 or newer, then:

```sh
git clone https://github.com/MROMER444/moor.git
cd moor
cargo install --path . --root ~/.local
```

On macOS and Linux that puts `moor` at `~/.local/bin/moor`. Add `~/.local/bin` to `PATH` if it is not there yet.

On Windows, install into Cargo's own bin directory, which is already on `PATH`:

```powershell
cargo install --path .
```

## Where secrets live

The server list is `~/.moor/servers.toml` (`%USERPROFILE%\.moor\servers.toml` on Windows). It holds names, hosts, ports, users, login kinds, and key paths. On macOS and Linux the directory is mode `0700` and the file is mode `0600`.

A password is typed at the prompt. It is left out of the server list and out of the command line.

| System | Password store |
| --- | --- |
| macOS | Login Keychain, through `/usr/bin/security` |
| Linux | Desktop keyring (Secret Service: GNOME Keyring or KWallet) |
| Windows | Credential Manager |

On Linux, key and plain logins work without the keyring. A password login needs the keyring running.

The first connection to a password server stores a new host key. A host key that changes later is refused. Key and plain logins use SSH's normal host-key check.

Set `MOOR_HOME` to keep the server list somewhere other than `~/.moor`.

## Develop

```sh
cargo test
```

GitHub Actions runs that test on macOS, Linux, and Windows for every push and pull request.
