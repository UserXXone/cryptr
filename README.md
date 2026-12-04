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

Live mode keeps a folder encrypted on disk and shows its decrypted view at a
mountpoint, through FUSE on Linux. Programs work at the mountpoint as in any
folder, with random reads and writes, so databases such as MySQL and SQLite
run on it unchanged. The encrypted folder holds only encrypted names and
encrypted 4 KiB blocks (raw bytes, not text: 58 bytes of overhead per block).

It needs FUSE 3 (`fusermount3`, package `fuse3` on Debian and Ubuntu).

Set up a folder once. It is created if missing and must be empty; the
strength (default `fast`) is stored inside it, encrypted, and used for every
write:

    ./cryptr init -k my.key --strength fast /srv/vault

Mount it. `mount` runs in the foreground until Ctrl-C (or `cryptr umount`),
so start it under a service manager such as systemd on a server, with the
password in `--password-file` or `CRYPTR_PASSWORD`:

    mkdir -p /mnt/vault
    ./cryptr mount -k my.key /srv/vault /mnt/vault

Unmount it from another terminal:

    ./cryptr umount /mnt/vault

A wrong key file or password is reported, and nothing is mounted. Do not
change the encrypted folder itself while it is mounted.

### MySQL and MariaDB

1. Mount with `--allow-other`, so that the `mysql` user (and root) can use
   the mount. When `cryptr mount` does not run as root, first add the line
   `user_allow_other` to `/etc/fuse.conf`. With `--allow-other` the kernel
   enforces the usual owners and permissions, and when cryptr runs as root,
   files created through the mount belong to the user who created them.

       ./cryptr mount -k my.key --allow-other /srv/vault /mnt/vault

2. Create the data directory inside the mount and give it to MySQL:

       mkdir /mnt/vault/mysql
       chown mysql:mysql /mnt/vault/mysql
       chmod 750 /mnt/vault/mysql

3. Set `datadir = /mnt/vault/mysql` in the `[mysqld]` section of the MySQL
   configuration, then initialise a new data directory or copy an existing
   one in while mysqld is stopped. On systems with AppArmor (Ubuntu), allow
   the new path in mysqld's profile.

4. The mount must be up before mysqld starts, and mysqld must stop before the
   folder is unmounted. With systemd, run `cryptr mount` as its own service
   and give the MySQL service `Requires=` and `After=` on it.

### Speed

Measured with `dd` (64 MiB in 1 MiB blocks, then 16 MiB in 4 KiB blocks) on
a 4-core virtual machine whose disk takes about 1 GB/s directly:

| Strength | Write (1 MiB blocks) | Read (caches dropped) | Write (4 KiB blocks) |
|----------|----------------------|-----------------------|----------------------|
| `fast`   | ~22 MB/s             | ~60 MB/s              | ~8 MB/s              |
| `medium` | ~12 MB/s             | ~32 MB/s              | ~5 MB/s              |

Nearly all of the time goes into encrypting blocks (mostly the custom layer),
not into FUSE, and one file is encrypted on one CPU core at a time. Every
write re-encrypts each 4 KiB block it touches, so small writes cost more.
`ultra` is slower still.

### Limits

- While the folder is mounted, its data is readable: anyone who controls the
  server (root, or an attacker who has taken over the database) can read it.
  The encryption protects the folder while it is not mounted: stolen disks,
  copies and backups of the encrypted folder.
- Tampered, truncated or swapped blocks read as an I/O error (EIO). Not
  detected: someone with write access to the encrypted folder can roll back a
  single 4 KiB block to an older copy of that same block.
- Writes are not crash-atomic. After a crash or power loss, a block that was
  being written may be incomplete; it then reads as an I/O error, never as
  wrong data. Keep backups. A damaged file can always be deleted (and, when
  mounted without `--allow-other`, also emptied with `truncate -s 0`).
- Symbolic links, hard links, special files and extended attributes are not
  supported (the calls fail with "Operation not supported"). Names are at
  most 175 bytes long.
- There are no sparse files: growing a file, by writing far past its end or
  with `truncate -s`, writes encrypted zeros for the whole gap.
- Visible on disk: the number of files and directories, the tree structure,
  file sizes, approximate name lengths, timestamps, owners and permissions.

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
