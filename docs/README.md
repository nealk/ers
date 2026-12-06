# ers — technical reference

This document covers the encryption, container format, and operational
details of `ers`. For build and usage, see the top-level [README](../README.md).

## Security notes

> **In plain English:** your password is scrambled with a one-time random
> "salt" into a secret key, which then locks (and unlocks) each file.
> Files remember enough in their own header to be unlocked anywhere with
> the password alone. The design quietly stops a long list of attacks:
> a wrong password is caught instantly, a password swapped in partway
> fails, a file that's been cut short or had bytes added is detected,
> and the three encryption options each produce their own unrelated key.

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
- `--encrypt-names` hides file and directory names. Each file's complete
  original relative path is sealed inside the container with the same AEAD key
  (under a nonce that can never collide with content chunks). Every stored path
  component is a keyed hash of its archive-relative prefix, using a separate
  naming key derived from the password and the archive salt in `.ers-archive`.
  Repeated uploads therefore replace the same opaque path without revealing
  the original names. `--decrypt` authenticates and skips `.ers-archive`,
  recovers each embedded path, and rebuilds the output tree.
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

### Name-hiding archive metadata

> **In plain English:** when hiding file names, ers puts a small
> "key file" (`.ers-archive`) at the destination root on the first
> upload. Re-uploading the same path maps to the same hidden name, so
> updates replace files instead of piling up, while someone staring at
> the destination still can't recover the real names without the
> password. This key file is small and important — don't delete it.

The first `--encrypt-names` write to an empty destination creates a 56-byte
`.ers-archive` file at its root. It contains the magic `ERSA1`, a random
16-byte archive salt, the three scrypt parameters, and a 32-byte key
commitment. No secret key material or plaintext file name is stored there.

The client authenticates this file with the password on every later upload and
derives a stable naming key:

```
master     = scrypt(password, archiveSalt, N=32768, r=8, p=1, dkLen=32)
nameKey    = HKDF-Expand(SHA-256, master, "ers/name-archive/v1 key", 32)
commitment = HKDF-Expand(SHA-256, master, "ers/name-archive/v1 commit", 32)
storedName = hex(HMAC-SHA256(nameKey, slash-separated-relative-path))
```

The full relative path makes equal basenames in different directories map to
different opaque names. Directory components are obfuscated as well, using
their full relative prefixes; the encrypted container carries the complete
original relative file path so recursive decryption can rebuild directories.
The archive salt makes the same path and password map to unrelated names in
different archives. `.ers-archive` must be retained:
if it is missing, ers refuses to add `--encrypt-names` files to a non-empty
destination rather than creating a second namespace and possible duplicates.

## Container format

> **In plain English:** an encrypted file is a self-contained box. Its
> header holds everything — except the password — needed to open it
> anywhere. That means a file can be moved, copied, or decrypted on any
> machine, and a password you didn't mean to use is rejected before any
> data is touched.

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
| low 7 | container variant: `1` = no embedded name, `2` = original name or relative path embedded |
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
| *N* | the file's original name (or relative path for a name-hiding archive), encrypted |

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
--cypher aes256` — 115 bytes total. In a recursive name-hiding archive, this
field instead contains the file's full relative path:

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

The salt, commitment, encrypted-name bytes, and content ciphertext change
between runs because the fresh salt produces a fresh per-file key. The
structural fields and lengths are fixed for these options.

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

> **In plain English:** ers moves whole files (not just the changed
> parts), never deletes files at the destination, and copies one full
> file at a time even with `--threads`. Remote transfers aren't quite as
> locked-down as local ones, file metadata like timestamps isn't kept,
> and security is only as good as your password. The rest of this section
> lists these and other edge cases in detail.

- Whole files are transferred; this is not rsync's block-level delta
  algorithm. ers deliberately does not trust remote size or timestamp
  metadata to decide that a transfer can be skipped.
- `--threads` parallelizes independent files in recursive transfers. It
  does not split a single file into concurrent pieces.
- `-r` never deletes files at the destination that were removed from the
  source.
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
- Source symlinks are skipped by default and reported as warnings after the
  transfer. `--follow-symlinks` follows them explicitly, including any target
  outside the source tree. The local source-side symlink check is also separate
  from the subsequent open, so a process that can modify the source directory
  concurrently could replace a checked file with a symlink in between. Do not
  copy from a source tree writable by a less-trusted local user when other
  files readable by the ers process are sensitive.
- Source entries are distinguished only as directories, symlinks, or other
  files; there is no explicit regular-file check. A FIFO can therefore block
  waiting for a writer, a device may be read as a byte stream, and a socket
  normally fails only when ers tries to open it.
- Filesystem metadata is not preserved. Output files are deliberately set to
  mode `0600`, and new local directories use mode `0700`; modification times,
  executable bits, ownership, ACLs, extended attributes, hard-link identity,
  and sparse-file layout are not reproduced.
- Recursive transfers are atomic per file, not per tree. On the first error,
  files already completed remain at the destination and newly created
  directories are not rolled back. There is no resume facility, so retrying
  retransfers whole files.
- Deterministic opaque names let the remote observe that the same file path is
  being updated across runs, although it cannot recover that path without the
  password. Name-hiding archives created by older ers versions have no
  `.ers-archive` namespace and cannot be updated in place: decrypt them and
  re-upload them to a fresh destination to migrate.
- An embedded original name is validated before it is used as an output path,
  but only on the shape of the string: relative paths may contain
  slash-separated components, while each component rejects empty, `.`/`..`,
  traversal, backslashes, NUL, absolute, and volume-prefixed names. It does
  not reject Windows-reserved device names (`CON`, `PRN`, `AUX`, `NUL`,
  `COM1`–`COM9`, `LPT1`–`LPT9`) or trailing dots/spaces, which Windows treats
  specially. A crafted container decrypted on a Windows destination could
  therefore target a device (a write to `NUL` succeeds and is discarded) or land
  at a silently normalized name. It cannot escape the confinement root, but the
  result may not be the ordinary file the sender intended.
- On `--decrypt`, the recovered embedded name is installed with a rename that
  replaces any existing file at that path. Two containers whose embedded names
  collide in one destination directory silently overwrite each other rather than
  erroring; the name-hiding opaque stored names cannot collide, but a hand-
  crafted archive (or one missing its `.ers-archive` marker) can.
- Encryption and decryption run one scrypt derivation per active file. The
  approximately 32 MiB default memory cost (up to the permitted 64 MiB when
  reading a container) is multiplied by `--threads`, whose value has no upper
  bound; an excessive setting can exhaust memory. `--encrypt-names` also runs
  one archive-level derivation before transferring files.
- Replacing an existing file on a remote destination requires either the
  OpenSSH `posix-rename` SFTP extension or server-specific replacement
  behavior. On servers without it, the standard SFTP rename fallback may
  reject an existing destination.
- SSH connections and SFTP operations have no application-level timeout,
  retry, or cancellation policy, so an unresponsive peer can leave a transfer
  waiting for the operating system or protocol connection to fail.
- Only a subset of OpenSSH configuration is implemented. In particular,
  direct dialing means `ProxyJump` and `ProxyCommand` are not supported, and
  options such as alternate known-hosts files are not honored. An unreadable
  or malformed `~/.ssh/config` is silently ignored rather than reported.
- When neither the address nor `~/.ssh/config` supplies a username, the default
  is read from the `USER` environment variable via `os.Getenv` rather than from
  the operating system's user database (`os/user`). The variable can be
  overridden, which only affects the username offered to the remote server (the
  server decides who is allowed), but it is a divergence from how `ssh` and
  `os/user` derive the default identity.
- Remote path parsing does not support bracketed IPv6 address literals. A
  one-character host or SSH-config alias such as `x:/path` is treated as a
  local Windows drive path on every platform. As with scp, an otherwise local
  name containing a colon can also be interpreted as a remote specification;
  prefix it with `./` to disambiguate it.
- A trailing slash on a recursive source has no semantic effect. Unlike
  rsync's distinction between `source` and `source/`, ers always merges the
  source directory's contents directly into the destination path.
- Password and private-key passphrase prompts require an interactive terminal.
  The CLI has no password file, environment variable, askpass, or file-
  descriptor mechanism for unattended operation.
