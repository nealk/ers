# ers

`ers` is a cross-platform, single-binary file copy tool that works like
`scp`/`rsync` for the common case of copying a file or directory tree
to or from a remote host over SSH, with optional client-side
encryption so a remote server never has to see plaintext data.

It has no runtime dependencies on system tools (`ssh`, `rsync`,
`openssl`, etc.) — everything is implemented in Go and compiles to a
single static binary for any OS/architecture Go supports.

## Install / build

```sh
go build -o ers .
```

Cross-compile for another platform, e.g. Linux on Apple Silicon:

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o ers-linux-amd64 .
```

## Usage

```sh
ers [flags] SOURCE DESTINATION
```

`SOURCE` and `DESTINATION` are either local paths, or `user@host:path`
for a remote path (exactly one side may be remote). Remote access uses
SFTP over SSH; the remote host only needs a standard SSH server, no
`ers` binary or agent installed there.

Flags:

| Flag                | Description                                                        |
|---------------------|---------------------------------------------------------------------|
| `-r`, `--recursive` | Copy directories recursively                                       |
| `--encrypt`         | Encrypt the file(s) client-side before writing to the destination  |
| `--decrypt`         | Decrypt the file(s) client-side as they're read from the source    |
| `--compress`        | Gzip-compress before encrypting; detected and decompressed automatically with `--decrypt` |
| `--cypher <name>`   | Cipher to use: `aes128`, `aes256` (default), or `chacha20`         |
| `--encrypt-names`   | With `--encrypt`, store files under random names and embed the original name (encrypted) in the container; restored automatically on `--decrypt` |
| `-v`, `--verbose`   | Print each file as it's copied                                     |
| `-j`, `--threads <n>` | Concurrent file transfers for recursive copies (default: `1`)    |

### Examples

```sh
# Local copy
ers /path/to/source/file.txt /path/to/destination

# Copy to a remote host over SSH (agent / default keys / ~/.ssh/config
# are tried first, falling back to a password prompt)
ers /path/to/source/file.txt user@server:/path/to/destination

# Encrypt client-side before uploading (prompts for and confirms a
# password; the server only ever sees ciphertext)
ers /path/to/source/file.txt user@server:/path/to/destination --encrypt --cypher aes128

# Compress then encrypt before uploading. The container header records
# compression, so --decrypt decompresses automatically.
ers /path/to/source/file.txt user@server:/path/to/destination --encrypt --compress

# Decrypt client-side while downloading (prompts for the password)
ers user@server:/path/to/source/file.txt /path/to/local/destination --decrypt --cypher aes128

# Recursively download and decrypt a whole directory
ers -r user@server:/path/to/source/ /path/to/local/destination --decrypt --cypher aes128

# Encrypt and also hide the original file names: each file is stored
# remotely under a random name, with its real name embedded (encrypted)
# inside the container. --decrypt automatically restores the original
# names, no extra flag needed on the way back.
ers -r /path/to/source/ user@server:/path/to/destination --encrypt --encrypt-names
ers -r user@server:/path/to/destination /path/to/restored --decrypt
```

## Security notes

- Encryption uses AES-128-GCM, AES-256-GCM, or ChaCha20-Poly1305
  (authenticated encryption), with the key derived from your password
  via scrypt and a random per-file salt. Each encrypted file is a
  self-contained container (magic header + salt + KDF params +
  authenticated chunks), so a password is all that's needed to decrypt
  it elsewhere.
- `--compress` uses gzip before encryption. Compression is recorded in the
  container header and is automatically reversed by `--decrypt`;
  `--compress` is otherwise rejected unless encryption is requested.
- Encrypted files are chunked, and each chunk's authentication also
  binds it to being (or not being) the last chunk, so truncating or
  appending to an encrypted file is always detected on decrypt rather
  than silently producing corrupt output.
- `--encrypt-names` hides file names, not directory structure: each
  file's original base name is sealed inside the container with the
  same AEAD key (under a nonce that can never collide with content
  chunks) and the file itself is written under a random name; subdirectory
  names/layout are left as-is. `--decrypt` recovers the embedded name
  automatically and renames the output, overwriting whatever
  destination name was used during the copy.
- SSH host keys are verified against `~/.ssh/known_hosts`, prompting to
  trust new hosts on first connect (like OpenSSH) and refusing to
  connect if a known host's key ever changes.
- SSH authentication tries, in order: ssh-agent (Unix only), private
  keys named in `~/.ssh/config`/default key files (`id_ed25519`,
  `id_ecdsa`, `id_rsa`), then falls back to an interactive
  password/keyboard-interactive prompt. If a host has one or more
  `IdentityFile` entries configured in `~/.ssh/config`, only those are
  used (the default key files are not also tried), matching how `ssh`
  avoids diluting an explicitly configured identity. `IdentitiesOnly
  yes` is also respected, skipping the ssh-agent entirely for that
  host. Run with `-v` to print which auth methods and identity files
  are being tried.

## Known limitations

- Whole files are transferred; this is not rsync's block-level delta
  algorithm. ers deliberately does not trust remote size or timestamp
  metadata to decide that a transfer can be skipped.
- `--threads` parallelizes independent files in recursive transfers. It
  does not split a single file into concurrent pieces.
- `-r` never deletes files at the destination that were removed from
  the source.
- Remote-to-remote copies are not supported; one side must be local.
- ssh-agent support is Unix-only (no Windows named-pipe agent support).
