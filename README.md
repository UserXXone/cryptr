# Cryptr

Cryptr is a command-line tool for Linux that encrypts files with a layered
cipher cascade: AES-256-GCM, then XChaCha20-Poly1305, then a Cryptr-specific
custom layer. Sealed output is plain printable text with no fixed signature,
so it can be stored or sent wherever text is accepted.

## Build

    go build ./cmd/cryptr

This produces the `cryptr` binary in the current directory (Go 1.24 or newer).

## WARNING: do not lose your key file or password

Your data is encrypted with a master key stored in the key file, which is
itself protected by your password. **If the key file or the password is lost,
the data can never be recovered.** There is no backdoor and no reset. Keep a
copy of the key file somewhere safe and off the server, and remember the
password.

## Usage

Create a key file (asks for a password twice):

    ./cryptr keygen -o my.key

Seal files into a directory of text files:

    ./cryptr seal -k my.key -o sealed/ report.pdf photos/a.jpg

Open them again:

    ./cryptr open -k my.key -o restored/ sealed/*

Flags must come before the paths. `open` refuses to overwrite existing files
unless `--force` is given.

### Passwords

The password is taken from, in order: `--password-file FILE` (one trailing
newline is removed), the `CRYPTR_PASSWORD` environment variable, or an
interactive prompt. Without any of these and without a terminal, cryptr stops
with an error.

### Key file options

`keygen` protects the key file with Argon2id (default 256 MiB, 4 passes,
4 threads). Tune with `--argon-memory KiB`, `--argon-time N`,
`--argon-threads N`. `keygen` never overwrites an existing file.

### Strength

`seal --strength` sets how many rounds the custom layer runs. Any strength
opens with the same command.

| Strength | Speed      | Time per GB | Use for                                   |
|----------|------------|-------------|-------------------------------------------|
| `fast`   | ~19 MB/s   | ~1 minute   | default, everything                       |
| `medium` | ~5 MB/s    | ~3-4 minutes| larger safety margin                      |
| `ultra`  | ~0.08 MB/s | ~2 hours    | only small, very sensitive files          |

### Output size and padding

`--min-length N` sets the minimum length of the output text in characters
(default 2048), so short files do not reveal their size. Sizes are rounded
with Padme padding; `--paranoid` adds a further random amount of up to a
quarter of the padded size.

### Removing originals

`--remove-original` deletes an original only after its sealed copy has been
decrypted and the SHA-256 of the result matched the original.

## Live mode (encrypted folder)

Documented once available.

## Security notes

- The real protection comes from the two standard authenticated ciphers,
  AES-256-GCM and XChaCha20-Poly1305 (from Go's standard libraries and
  `golang.org/x/crypto`), and from the secrecy of the key file and password.
- The custom layer and the absence of a file signature make an attacker's job
  harder, but they are not secret once the program is distributed: the
  algorithm can be recovered by reverse engineering, and the design assumes
  that. The custom layer provides no authentication of its own; integrity
  comes from the two inner AEAD layers.
- Tampered, truncated, reordered or wrongly keyed data is always reported as
  an error, never decrypted to wrong bytes.
- The custom layer uses table lookups and is not constant-time. Its input is
  already AEAD ciphertext and its key is independent, so a timing leak can
  expose only the custom-layer key.
- Not protected:
  - A mounted folder while the server is compromised: while mounted, the
    system reads the data anyway. This limit applies to every encryption
    product.
  - Data leaked at the application level, for example through SQL injection.
  - Cryptr has no FIPS or other official certification.
