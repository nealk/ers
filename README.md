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

Go 1.26.5 or newer is required, and `go.mod` enforces it. Local
destinations are confined with `os.Root` (see *Security notes*), and
1.26.5 is the release that fixes [GO-2026-4970](https://pkg.go.dev/vuln/GO-2026-4970),
a bug letting a symlink with a trailing slash escape exactly that
confinement.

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
| `--follow-symlinks` | Follow source symbolic links instead of skipping them               |
| `--encrypt`         | Encrypt the file(s) client-side before writing to the destination  |
| `--decrypt`         | Decrypt the file(s) client-side as they're read from the source    |
| `--compress`        | Gzip-compress before encrypting; detected and decompressed automatically with `--decrypt` |
| `--cypher <name>`   | Cipher to use: `aes128`, `aes256` (default), or `chacha20`         |
| `--encrypt-names`   | With `--encrypt`, store every file and directory path component under a stable password-protected opaque name and embed each file's original relative path in its container; restored automatically on `--decrypt` |
| `--allow-legacy-format` | With `--decrypt`, also read `ERS1` containers written by earlier versions (see *Container format versions*) |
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

# Encrypt and also hide the original file and directory names: every path
# component is stored remotely under a deterministic keyed hash of its full
# relative path, while the original relative file path is embedded (encrypted)
# inside the container. Repeated uploads replace the same opaque paths.
# --decrypt restores the complete directory tree automatically.
ers -r /path/to/source/ user@server:/path/to/destination --encrypt --encrypt-names
ers -r user@server:/path/to/destination /path/to/restored --decrypt
```

## Security

Encryption uses authenticated encryption (AES-128-GCM, AES-256-GCM, or
ChaCha20-Poly1305) with a per-file key derived from your password via
scrypt and HKDF-SHA256. Each encrypted file is a self-contained container,
so a password is all that's needed to decrypt it elsewhere. Encrypted
files are chunked, and each chunk's authentication binds it to its
position, so truncating or appending to an encrypted file is always
detected on decrypt.

For the full details — key derivation, the byte-level container format,
nonce scheme, legacy format handling, and the complete list of known
limitations — see [`docs/README.md`](docs/README.md).

## Known limitations (summary)

- This is not rsync: whole files are transferred, and `-r` does not delete
  files at the destination removed from the source.
- Remote-to-remote copies are not supported; one side must be local.
- Filesystem metadata (permissions, times, ownership, xattrs) is not
  preserved; output files use mode `0600`, new directories `0700`.
- Source symlinks are skipped by default and reported as warnings after the
  transfer. Use `--follow-symlinks` to follow them explicitly; this can copy
  files outside the source tree.
- `--compress` has no limit on decompressed size; take care when
  decrypting untrusted archives.
- Password/keyphrase prompts require an interactive terminal; there is no
  password file, environment variable, or askpass mechanism.

The full list is in [`docs/README.md`](docs/README.md).
