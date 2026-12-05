# Cryptr

Cryptr is a command-line tool for Linux and Windows that encrypts files with
a layered cipher cascade: AES-256 (GCM, or XAES-256-GCM in live mode), then
XChaCha20-Poly1305, then a Cryptr-specific custom layer. It has two modes:

- **Backup mode** (`seal`, `open`): files and folders become plain printable
  text with no fixed signature, which can be stored or sent wherever text is
  accepted.
- **Live mode** (`init`, `mount`): an encrypted folder that programs,
  databases included, use through a mountpoint while only encrypted data
  reaches the disk.

This is format version 2. Backups and folders made by format 1 (development
builds before 0.2) cannot be opened; key files of any version keep working.

## Build

With Go 1.24 or newer:

    CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" ./cmd/cryptr

This produces a single static `cryptr` binary in the current directory.
`CGO_ENABLED=0` leaves out the C library, so the same file runs on any Linux
with the same CPU architecture (Debian, Ubuntu, RHEL, Alpine, ...) without
installing anything: copy it to the server, use it, and delete it again if
you like. `-trimpath` keeps the paths of the build machine out of the binary
and `-s -w` drops debug symbols, which makes it smaller. For ARM servers add
`GOARCH=arm64`. Live mode additionally needs FUSE 3 on the server (see below).

For Windows, build with `GOOS=windows` the same way: the result is a single
`cryptr.exe` that needs no C compiler either (live mode needs WinFsp on the
machine, see [Windows](#windows)).

`scripts/build-release.sh 1.0.0` builds all release binaries into `dist/`
(Linux and Windows, amd64 and arm64) with the version set, plus `SHA256SUMS`,
`LICENSE` and the third-party notices.

`cryptr version` prints the version. Release builds set it with
`-ldflags "-s -w -X github.com/UserXXone/cryptr/internal/cli.Version=1.0.0"`.
Licenses of the libraries inside the binaries are in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Cryptr itself is
proprietary software; see [LICENSE](LICENSE).

### Tests

    go test ./...
    CGO_ENABLED=1 go test -tags cgofuse ./internal/livefs/ ./internal/cli/

The second line runs the same mount tests against the path-based file
system that Windows uses, on Linux through libfuse (package `libfuse-dev`).

## WARNING: do not lose your key file or password

Your data is encrypted with a master key stored in the key file, which is
itself protected by your password. **If the key file or the password is lost,
the data can never be recovered.** There is no backdoor and no reset. Keep a
copy of the key file somewhere safe and off the server, and remember the
password.

## WARNING: do not keep the key file and the password together on the server

The key file is protected only by the password. If the key file **and** the
password (in a `--password-file`, a script, a service file or an environment
setting) are on the same disk as the encrypted data, then anyone who gets that
disk has everything needed to decrypt it: a stolen or discarded disk, a copied
virtual machine image, a backup of the whole server, a powered-off server.
Against those, the encryption then protects nothing. Keep at least the
password off the server's disk; see [Unlocking at boot](#unlocking-at-boot).

## Usage

Create a key file (asks for a password twice):

    ./cryptr keygen -o my.key

Seal files into a directory of text files:

    ./cryptr seal -k my.key -o sealed/ report.pdf photos/a.jpg

Open them again:

    ./cryptr open -k my.key -o restored/ sealed/*

Flags must come before the paths. `open` refuses to overwrite existing files
unless `--force` is given. `open` stops at the first sealed file it cannot
restore; with `--keep-going` it reports such files, restores all the others
and then exits with status 1.

`seal` and `open` print one line per file to stderr that names the original
path next to its random sealed name. Run from cron, these lines end up in log
files and mails, which then give away the names the random file names hide.
`--quiet` leaves them out; warnings and errors are still printed.

### Repeated backups

Use a fresh, empty output directory for every backup run, for example one
named after the date (`sealed/2026-12-04/`). Sealed file names are random, so
sealing the same file again into the same directory adds a second sealed copy
next to the first; `seal` warns when the output directory is not empty.

When the files given to `open` hold several versions of the same file (the
same stored path), only the version with the newest modification time is
restored and the others are listed in a warning. If two versions have the
same modification time, `open` cannot tell which is newer and stops with an
error naming both sealed files, before restoring anything; open one of them
on its own. `--force` only allows overwriting existing files on disk; it does
not change which version is chosen.

Two inputs that would be stored under the same name in one run (for example
`seal ... a/report.pdf b/report.pdf`) are refused before anything is written.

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

`seal --strength` sets how many rounds the custom layer runs. The round count
is picked at random for each file within the range of its strength, so the
speed varies from file to file. Any strength opens with the same command, at
about the same speed as it was sealed.

| Strength | Rounds  | Speed         | Time per GB, average | Time per GB, worst case | Use for                     |
|----------|---------|---------------|----------------------|-------------------------|-----------------------------|
| `fast`   | 16-64   | ~45-80 MB/s   | ~12-20 seconds       | ~25 seconds             | default, everything         |
| `medium` | 64-256  | ~18-45 MB/s   | ~25-50 seconds       | ~1 minute               | larger safety margin        |
| `ultra`  | 16-4096 | ~1.5-12 MB/s  | ~6 minutes           | ~11 minutes             | small, very sensitive files |

Measured on a 4-core virtual machine, which seals and opens the 64 KiB
chunks of a file on all cores at once; a 1 GiB file sealed with `fast` took
15 seconds each way. The rounds of the custom layer take nearly all of the
time.

### Output size and padding

`--min-length N` sets the minimum length of the output text in characters
(default 2048), so short files do not reveal their size. Sizes are rounded
with Padme padding; `--paranoid` adds a further random amount of up to a
quarter of the padded size.

### Removing originals

`--remove-original` deletes an original only after its sealed copy has been
decrypted and the SHA-256 of the result matched the original. If that check
fails, the sealed copy is deleted instead and the original kept. An original
whose size, modification time or inode changed while it was being sealed is
kept too, with a warning.

### What gets sealed

Paths named on the command line must be regular files or directories; a
symbolic link or special file there is an error. Inside directories,
symbolic links and special files are skipped with a message. The output
directory may not be one of the input directories; when it lies inside one,
it is skipped.

## Live mode (encrypted folder)

Live mode keeps a folder encrypted on disk and shows its decrypted view at a
mountpoint, through FUSE on Linux (WinFsp on Windows, see
[Windows](#windows)). Programs work at the mountpoint as in any folder, with
random reads and writes. It has been tested with SQLite (rollback journal
and WAL modes) and with MariaDB 10.11 (InnoDB: 50 000 rows, 2 000 separate
commits, recovery after the server was killed mid-write, identical data
after unmount and remount); MySQL and PostgreSQL should work the same way
but have not been tested. The encrypted folder holds only encrypted names
and encrypted 4 KiB blocks (raw bytes, not text: 58 bytes of overhead per
block).

On Linux it needs FUSE 3 (`fusermount3`, package `fuse3` on Debian and
Ubuntu).

Set up a folder once. It is created if missing and must be empty; the
strength (default `fast`) is stored inside it, encrypted, and used for every
write:

    ./cryptr init -k my.key --strength fast /srv/vault

Mount it. `mount` runs in the foreground until Ctrl-C (or `cryptr umount`),
so start it under a service manager such as systemd on a server (see
[Unlocking at boot](#unlocking-at-boot) for where the password should come
from):

    mkdir -p /mnt/vault
    ./cryptr mount -k my.key /srv/vault /mnt/vault

Unmount it from another terminal:

    ./cryptr umount /mnt/vault

`mount` unmounts cleanly on Ctrl-C, SIGTERM or SIGHUP. A wrong key file or
password is reported, and nothing is mounted. A folder can be mounted only
once at a time: a second `mount` of it is refused while the first runs. Do
not change the encrypted folder itself while it is mounted.

### MySQL and MariaDB

These steps were tested with MariaDB 10.11 on Ubuntu 24.04; MySQL itself has
not been tested.

1. Mount with `--allow-other`, so that the `mysql` user (and root) can use
   the mount. When `cryptr mount` does not run as root, first add the line
   `user_allow_other` to `/etc/fuse.conf`. With `--allow-other` the kernel
   enforces the usual owners and permissions, and when cryptr runs as root,
   files created through the mount belong to the user who created them.

       ./cryptr mount -k my.key --allow-other /srv/vault /mnt/vault

2. Let other users pass through the mount root. Its mode and owner are those
   of the encrypted folder itself, which `init` created as 0700, so mysqld
   could not reach its data directory. Mode 711 lets it pass without listing
   the root. This changes the mode of the encrypted folder `/srv/vault` too
   (its names stay encrypted):

       chmod 711 /mnt/vault

3. Create the data directory inside the mount and give it to MySQL:

       mkdir /mnt/vault/mysql
       chown mysql:mysql /mnt/vault/mysql
       chmod 750 /mnt/vault/mysql

4. Set `datadir = /mnt/vault/mysql` in the `[mysqld]` section of the MySQL
   configuration, then initialise a new data directory or copy an existing
   one in, with mysqld stopped. On systems with AppArmor (Ubuntu), allow the
   new path in mysqld's profile.

5. Order: mount first, then start mysqld; stop mysqld before unmounting.
   With systemd, run the mount as its own service that counts as started
   only once the folder is mounted. The example below takes the password
   from a credential sealed to this machine's TPM (option 4 in
   [Unlocking at boot](#unlocking-at-boot)), never from a plain file on
   disk. `/etc/systemd/system/cryptr-vault.service`:

       [Unit]
       Description=cryptr encrypted folder /mnt/vault

       [Service]
       LoadCredentialEncrypted=cryptr-password:/etc/cryptr/password.cred
       ExecStart=/usr/local/bin/cryptr mount -k /etc/cryptr/my.key --password-file %d/cryptr-password --allow-other /srv/vault /mnt/vault
       ExecStartPost=/bin/sh -c 'until mountpoint -q /mnt/vault; do sleep 0.5; done'

       [Install]
       WantedBy=multi-user.target

   and tie MySQL to it (`systemctl edit mysql`, or `mariadb`):

       [Unit]
       Requires=cryptr-vault.service
       After=cryptr-vault.service

   systemd then starts mysqld only after the mount is up, and on stop or
   shutdown stops mysqld first. Stopping the mount service sends SIGTERM,
   which unmounts.

### Unlocking at boot

A server that mounts the folder by itself at boot needs the password at boot.
Where it comes from decides what the encryption still protects. Never keep it
in a plain file, script or service file on the same disk as the key file
(see the warning at the top). `CRYPTR_PASSWORD` is readable by root through
`/proc`; prefer `--password-file` pointing at a file in memory (under `/run`)
or at a systemd credential.

| Option | How | Protects against | Does not protect against |
|--------|-----|------------------|--------------------------|
| 1. Unlock by hand | After each boot, run `cryptr mount` yourself and type the password (then start the database). | Stolen or copied disks, images and backups; a stolen powered-off server. | Nothing extra is stored, but someone must be there after every reboot. |
| 2. Removable media | Keep the key file (and, if you like, a password file) on a USB stick that is plugged in for start-up and then removed and stored apart from the server. | The same as option 1, while the stick is not left in or next to the server. | Theft of the stick together with the server. |
| 3. Secrets manager | Fetch the password at boot from a secrets manager (HashiCorp Vault, AWS Secrets Manager, GCP Secret Manager, ...) into `/run`, which lives in memory, and pass that file with `--password-file`. | Stolen or copied disks and backups. | An attacker who can also log in to the secrets manager as this server, for example with a full clone of a cloud VM that keeps its identity. |
| 4. systemd-creds with TPM | Seal the password to this machine's TPM chip once; systemd unseals it for the service at start. | Disks removed from this machine, copied images and backups. | Theft of the whole machine: it boots and unlocks by itself. |

To set up option 4 (systemd 250 or newer, a TPM 2.0 chip), run once as root:

    systemd-ask-password "cryptr password:" | systemd-creds encrypt --with-key=tpm2 --name=cryptr-password - /etc/cryptr/password.cred

and use `LoadCredentialEncrypted=` and `--password-file %d/cryptr-password` as
in the systemd example above. The `.cred` file is useless on any other
machine. With options 3 and 4 the key file itself can stay on the server, but
choose a long password: whoever has the key file can try passwords against
it, slowed down only by Argon2id.

### Speed

Measured with `dd` (64 MiB in 1 MiB blocks, then 16 MiB in 4 KiB blocks) on
a 4-core virtual machine whose disk takes about 1 GB/s directly:

| Strength | Write (1 MiB blocks) | Read (after remount) | Write (4 KiB blocks) |
|----------|----------------------|----------------------|----------------------|
| `fast`   | ~160 MB/s            | ~150 MB/s            | ~20 MB/s             |
| `medium` | ~120 MB/s            | ~100 MB/s            | ~13 MB/s             |

Most of the time goes into encrypting blocks (mostly the custom layer). The
blocks of a large read or write are encrypted on all CPU cores at once;
every write re-encrypts each 4 KiB block it touches, so many small writes
cost more. `ultra` is slower still. This is well below the plain disk: plan
for it with busy databases.

### Repairing after a crash

A crash or power loss during an append can leave a file whose end is torn.
Such a file is not lost: at the mountpoint it shows its readable part, all
complete blocks before the tear, plus one more byte that fails to read with
an I/O error, so copying or reading it to the end always ends in an error
rather than looking complete. Changes to it are refused (only emptying it is
allowed), and the mount prints one warning per damaged file opened.

Fix such files with the folder unmounted:

    ./cryptr repair -k my.key --dry-run /srv/vault   # only report
    ./cryptr repair -k my.key /srv/vault

`repair` checks every block of every file. It cuts a torn end back to the
last block that opens, re-seals that block as the new end, fixes end
markers a crash left behind, and empties files whose header was never
completely written (they hold nothing). Before it changes a file it copies
it to `/srv/vault.repair-DATE-TIME` next to the folder (`--backup DIR` to
choose, `--no-backup` to skip). Damage it cannot fix is reported and left
in place: blocks inside a file that do not decrypt, names that do not
decrypt, and directories whose name key (dir IV) is damaged; these need a
restore from a backup. It exits with status 1 while such damage remains, or
when `--dry-run` found something to repair.

### Limits

- While the folder is mounted, its data is readable: anyone who controls the
  server (root, or an attacker who has taken over the database) can read it.
  The encryption protects the folder while it is not mounted: stolen disks,
  copies and backups of the encrypted folder.
- Tampered, truncated or swapped blocks read as an I/O error (EIO). Not
  detected, by someone with write access to the encrypted folder:
  - rolling back a single 4 KiB block to an older copy of that same block;
  - rolling back a whole file to an older copy of it;
  - swapping two files, or moving one to another name or directory, inside
    the encrypted folder: a file's content is not bound to its path.

  In these cases programs read older but genuine data of that file (or the
  content of the other file), not an error.
- Writes are not crash-atomic. After a crash or power loss during a write,
  the block being written may be incomplete; see
  [Repairing after a crash](#repairing-after-a-crash). A block inside a file
  that was torn reads as an I/O error: restore that file from a backup, so
  keep backups. A damaged file can always be deleted (and, when mounted
  without `--allow-other`, also emptied with `truncate -s 0`).
- Symbolic links, hard links, special files and extended attributes are not
  supported (the calls fail with "Operation not supported"). Names are at
  most 175 bytes long.
- There are no sparse files: growing a file, by writing far past its end or
  with `truncate -s`, writes encrypted zeros for the whole gap.
- Visible on disk: the number of files and directories, the tree structure,
  file sizes, approximate name lengths, timestamps, owners and permissions.

## Windows

Backup mode works on Windows as on Linux, with `cryptr.exe`; backups sealed
on one system open on the other.

Live mode needs [WinFsp](https://winfsp.dev) (free; install it once). Mount
an encrypted folder on a free drive letter, or on a folder that does not
exist yet:

    cryptr init  -k my.key D:\vault
    cryptr mount -k my.key D:\vault X:

`mount` runs until you press Ctrl-C in its window (`cryptr umount` only
explains this on Windows); to keep it running, start it as a service, for
example with the Windows Task Scheduler or a service wrapper, with the
password from `--password-file` on a protected location. A folder can be
moved between Linux and Windows. Not yet supported there: `--allow-other`
(WinFsp shows the drive to the user who mounted it).

The Windows live mode uses a path-based file system (through cgofuse)
instead of the Linux one. On Linux, that same code passes the shared mount
tests, SQLite included (see [Tests](#tests)), but it has **not yet been
tested on a real Windows machine**: try it on yours before relying on it.

## Security notes

- The real protection comes from the two standard authenticated ciphers,
  AES-256-GCM and XChaCha20-Poly1305 (from Go's standard libraries and
  `golang.org/x/crypto`), and from the secrecy of the key file and password.
  Live blocks use AES-256 as XAES-256-GCM (c2sp.org/XAES-256-GCM), whose
  192-bit random nonces stay safe however often a busy database file is
  rewritten (plain AES-GCM with random 96-bit nonces would have to stop after
  about 4 billion writes per file).
- The custom layer and the absence of a file signature make an attacker's job
  harder, but they are not secret once the program is distributed: the
  algorithm can be recovered by reverse engineering, and the design assumes
  that. The custom layer provides no authentication of its own; integrity
  comes from the two inner AEAD layers.
- Sealed backup files that were tampered with, truncated, reordered or opened
  with the wrong key are always reported as an error, never decrypted to wrong
  bytes. Older sealed copies of a file are genuine, though: whoever can write
  to your backups can put an older sealed version back. In live mode the
  same holds for blocks, with the rollback and swap exceptions listed under
  live mode [Limits](#limits).
- The custom layer uses table lookups and is not constant-time. Its input is
  already AEAD ciphertext and its key is independent, so a timing leak can
  expose only the custom-layer key.
- Not protected:
  - A mounted folder while the server is compromised: while mounted, the
    system reads the data anyway. This limit applies to every encryption
    product.
  - Data leaked at the application level, for example through SQL injection.
  - Cryptr has no FIPS or other official certification.
