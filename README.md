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
| `--encrypt`         | Encrypt the file(s) client-side before writing to the destination  |
| `--decrypt`         | Decrypt the file(s) client-side as they're read from the source    |
| `--compress`        | Gzip-compress before encrypting; detected and decompressed automatically with `--decrypt` |
| `--cypher <name>`   | Cipher to use: `aes128`, `aes256` (default), or `chacha20`         |
| `--encrypt-names`   | With `--encrypt`, store files under random names and embed the original name (encrypted) in the container; restored automatically on `--decrypt` |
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

# Encrypt and also hide the original file names: each file is stored
# remotely under a random name, with its real name embedded (encrypted)
# inside the container. --decrypt automatically restores the original
# names, no extra flag needed on the way back.
ers -r /path/to/source/ user@server:/path/to/destination --encrypt --encrypt-names
ers -r user@server:/path/to/destination /path/to/restored --decrypt
```

## Security notes

- Encryption uses AES-128-GCM, AES-256-GCM, or ChaCha20-Poly1305
  (authenticated encryption). scrypt turns your password and a random
  per-file salt into a master secret, and HKDF-SHA256 expands that into
  the AEAD key. Each encrypted file is a self-contained container (magic
  header + salt + KDF params + key commitment + authenticated chunks), so
  a password is all that's needed to decrypt it elsewhere. *Container
  format* below documents the byte-level layout.
- The suite id and the container's flags are bound into the HKDF step, so
  the three suites derive independent keys, and the header carries a key
  commitment that is verified before any ciphertext is touched. Together
  those mean nobody can craft a container that decrypts into two different
  plaintexts under two different passwords, and that every header field is
  authenticated despite being stored in the clear.
- Cost parameters are read from the file being decrypted, so they are
  bounded on both memory and total work. A hostile container can demand at
  most twice the memory and roughly four times the KDF work of a file ers
  writes itself, rather than the ~95x that per-dimension limits alone
  would permit.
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
- SSH host keys are verified against `~/.ssh/known_hosts`. The
  trust-on-first-use prompt appears for exactly one case, a host that is
  not listed at all. A changed key, a key marked `@revoked`, and a
  `known_hosts` file that cannot be interpreted are all refused outright,
  since in those cases either verification failed or it never happened.
- Local destinations are confined with `os.Root`: every write, rename and
  removal is resolved against a directory handle opened at the destination
  before the copy starts. A symlink appearing inside the destination tree
  mid-copy therefore cannot redirect a write outside it, and the check can
  no longer be raced against the operation it guards. Symlinks in the
  destination path you type are still followed, as `cp` and `scp` do —
  `/tmp` and `/var` are themselves symlinks on macOS. Remote (SFTP)
  destinations have no equivalent; see *Known limitations*.
- Output is written to a temporary file that is created with a
  restrictive mode from the outset, then renamed into place once the
  transfer succeeds.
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

## Container format

Every encrypted file is self-contained: its header carries everything
needed to turn your password back into the key, so a file can be
decrypted anywhere with nothing but the password. **No key material is
stored in the file.** What the header holds is a random salt, the KDF cost
parameters, and a commitment value — enough to re-derive the key, and
enough to reject a wrong password before decrypting anything.

All integers are big-endian.

### Header (57 bytes)

| Offset | Size | Field | Notes |
|-------:|-----:|-------|-------|
| 0 | 4 | magic | ASCII `ERS2` |
| 4 | 1 | version + flags | packs the variant and the compression bit; see below |
| 5 | 1 | cipher suite id | `1` = AES-128-GCM, `2` = AES-256-GCM, `3` = ChaCha20-Poly1305 |
| 6 | 16 | scrypt salt | drawn fresh from the CSPRNG for every single file |
| 22 | 1 | scrypt log2(N) | written as `15`, i.e. N = 32768 |
| 23 | 1 | scrypt r | written as `8` |
| 24 | 1 | scrypt p | written as `1` |
| 25 | 32 | key commitment | verified before any ciphertext is touched |

`log2(N)` is stored rather than `N` so the cost can be retuned later
without a format change.

### The version and flags byte

One byte at offset 4, carrying two independent things:

| Bits | Meaning |
|------|---------|
| low 7 | container variant: `1` = no embedded name, `2` = original file name embedded |
| high (`0x80`) | set when the plaintext was gzip-compressed before encryption |

So a plain `--encrypt` writes `0x01`, `--encrypt-names` writes `0x02`, and
adding `--compress` to that writes `0x82`.

This byte is in the clear but is not forgeable, because it feeds key
derivation. That matters specifically for the compression bit: were it
unprotected, clearing it would make a decryptor hand you raw gzip bytes
instead of your file, and setting it would make it try to gunzip data that
was never compressed. Flip it and key derivation diverges, so the
commitment check fails instead.

### Body

All three suites use a 16-byte authentication tag, so every length field
below is 16 bytes larger than the plaintext it covers.

When the variant is `2`, an embedded-name block comes first:

| Size | Field |
|-----:|-------|
| 2 | length of the name ciphertext, tag included |
| *N* | the file's original base name, encrypted |

The 2-byte length caps an embeddable name at 65519 bytes (65535 minus the
16-byte tag).

Then content chunks repeat to end of file:

| Size | Field |
|-----:|-------|
| 4 | length of the chunk ciphertext, tag included |
| *N* | up to 1 MiB of plaintext, encrypted |

Chunking keeps memory bounded on arbitrarily large files and lets the
stream be authenticated incrementally. On decrypt, a length outside
`[16, 1 MiB + 16]` is rejected before anything is allocated, so a hostile
length field cannot force a large allocation.

There is always at least one chunk. An empty file is stored as a single
empty chunk carrying nothing but its tag, giving a 77-byte container: the
57-byte header, a 4-byte length of `0x00000010`, and the 16-byte tag.

### Key derivation

```
master     = scrypt(password, salt, N=2^logN, r, p, dkLen=32)
key        = HKDF-Expand(SHA-256, master, "ers/v2 key suite=<id> flags=<byte>",    keyLen)
commitment = HKDF-Expand(SHA-256, master, "ers/v2 commit suite=<id> flags=<byte>", 32)
```

`keyLen` is 16 for AES-128 and 32 for the other two suites. `<id>` and
`<byte>` are the decimal values of the two header bytes at offsets 5 and 4,
so a plain AES-256 container derives under `"ers/v2 key suite=2 flags=1"`.

The HKDF step is there for two reasons:

- **Domain separation.** scrypt, like PBKDF2, returns short outputs that
  are prefixes of longer ones. Taking the key straight from it would make
  the AES-128 key a literal prefix of the AES-256 key, and the ChaCha20
  key byte-identical to the AES-256 key. Binding the suite id into the
  info string makes the three independent.
- **Key commitment.** AES-GCM and ChaCha20-Poly1305 are not committing on
  their own, so without a commitment, whoever picks the password can craft
  one container that decrypts successfully under two different passwords
  into two different plaintexts — and, with `--encrypt-names`, two
  different file names.

A useful side effect: since the salt, the three cost parameters, the suite
id and the flags byte all feed this derivation, the commitment check
authenticates the entire header. There is no separate header MAC because
none is needed.

Because the cost parameters are read from the file being decrypted, they
are bounded: `log2(N) ≤ 20`, `r ≤ 32`, `p ≤ 16`, and beyond those,
`128·N·r ≤ 64 MiB` and `N·r·p ≤ 1048576` (4× what ers writes). The
per-dimension limits alone are not enough — `log2(N)=20, r=1, p=16`
satisfies all three while costing about 95× the default.

### Nonces

12 bytes each. Every file has its own key, via its own salt, so nonces
only need to be unique within one file:

| Used for | Bytes 0–10 | Byte 11 |
|----------|-----------|---------|
| content chunk | big-endian chunk counter, starting at 0 | `0x00`, or `0x01` on the final chunk |
| embedded name | all zero | `0x02` |

The counter binds each chunk to its position, so chunks cannot be
reordered. The final-chunk flag is what makes truncation detectable: drop
the last chunk and whatever is now last was sealed with flag `0` but gets
opened with flag `1`, so authentication fails. Appending fails the same
way. Because content chunks only ever put `0x00` or `0x01` in the last
byte, the name block's `0x02` can never collide with one.

For compressed containers the version/flags byte is additionally passed as
AEAD associated data on every content chunk.

### Worked example

`hello world`, encrypted as `notes.txt` with `--encrypt --encrypt-names
--cypher aes256` — 115 bytes total:

```
offset  bytes                                             meaning
0000    45 52 53 32                                       magic "ERS2"
0004    02                                                variant 2 (name embedded), not compressed
0005    02                                                suite 2 (AES-256-GCM)
0006    8d 10 f6 1f 96 33 96 a3 f7 c5 7c 28 5f 67 a5 b8   scrypt salt
0022    0f                                                log2(N) = 15
0023    08                                                r = 8
0024    01                                                p = 1
0025    2d 47 c0 9b … 13 40 0e 2f          (32 bytes)     key commitment
0057    00 19                                             name ciphertext is 25 bytes
0059    fc a9 12 d0 1c … d2                (25 bytes)     "notes.txt" (9) + tag (16)
0084    00 00 00 1b                                       chunk ciphertext is 27 bytes
0088    0a 5a 51 a7 b1 … 2a                (27 bytes)     "hello world" (11) + tag (16)
```

Only the salt and the commitment change between runs; every other field is
fixed for these options.

### Format versions

Current versions of `ers` write `ERS2`. `ERS1`, written by earlier
versions, used the same layout **minus the 32-byte commitment** — a
25-byte header — and derived the AEAD key straight from scrypt with no
HKDF step, so it has neither of the two properties described above.

`ERS1` files are still readable, but only with `--allow-legacy-format`.
The opt-in is the point: a container names its own format, so reading
`ERS1` automatically would let a hostile file opt out of the commitment
check just by claiming to be old.

```sh
# Read an archive encrypted by an older ers
ers -r user@server:/backup /restore --decrypt --allow-legacy-format
```

Re-encrypting an existing archive is a decrypt followed by an encrypt;
there is no in-place upgrade.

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
- Remote (SFTP) destinations cannot be confined the way local ones are.
  SFTP resolves every path on the server with no handle to anchor
  against, so remote writes rely on per-path symlink checks, which are
  checked and then acted on as two separate steps.
- A remote temporary file's mode is set immediately after it is created,
  but SFTP's OPEN cannot carry the mode, so there is a one-round-trip
  window in which the server's default applies. Someone with an account on
  the remote host who opens the file inside that window keeps a readable
  descriptor. Use `--encrypt` when the remote host is shared.
- Encryption authenticates each container, but does not authenticate an
  archive as a whole. An untrusted server can delete files, replay an older
  valid version of a file, or substitute another valid container encrypted
  with the same password. It cannot forge or alter a container without
  detection. Use an independently authenticated manifest or snapshot scheme
  when rollback, deletion, and cross-file substitution detection matter.
- `--compress` has no limit on the decompressed output size or compression
  ratio. A valid compressed container can therefore consume substantial local
  disk space and CPU while it is decrypted; take care when decrypting
  untrusted archives.
- The cipher suite is stored in and authenticated by each container. During
  decryption, that suite is selected from the container, so `--cypher` is not
  currently a policy constraint that rejects containers using another suite.
- Password-based encryption is only as strong as the password. The current
  scrypt profile uses 32 MiB of memory per derivation; choose a unique,
  high-entropy passphrase, especially for long-lived archives.
