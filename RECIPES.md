# Recipes

Four common uses, each run end to end on Linux with throwaway data before this release. In every recipe:

- `KEYSET` is the path of your keyset file, and `FP` the fingerprint you wrote on paper at `init`.
- `S1` and `S2` are the paths of two shares, each on its own medium. Any k of your n shares work, and these
  examples use k = 2.
- Open and recover write to `/dev/shm` (a RAM folder), so the plaintext never lands on a disk. Move it where it
  belongs, then remove it from `/dev/shm`.

Run `drill` with k shares once before sealing anything (README, First use).

## 1. A backup program's key

Seal the key or password file of your backup program (for example a restic password file) and keep the sealed
file next to the backup, off-site. After a fire or a dead
laptop, any two shares bring the key back without the keyset.

Seal it once:

```sh
dracoda seal --keyset "$KEYSET" --expect-fp "$FP" --in ~/.config/restic/password --out restic-password.sealed
```

Bring it back on a new computer (`recover` needs only the shares):

```sh
umask 077
dracoda recover --share "$S1" --share "$S2" --expect-fp "$FP" --in restic-password.sealed --out /dev/shm/restic-password
```

Then point the backup program at it, for example `restic -r REPO --password-file /dev/shm/restic-password snapshots`.

## 2. A password manager's emergency kit

Most password managers offer an emergency kit or recovery file: whoever holds it can get into the vault. Seal it
instead of printing it, and give the shares to people you trust. No single one of them can open it alone.

Seal the kit:

```sh
dracoda seal --keyset "$KEYSET" --expect-fp "$FP" --in Emergency-Kit.pdf --out emergency-kit.sealed
```

Every quarter, check that the shares still open this very file (only the log line is written):

```sh
dracoda drill --keyset "$KEYSET" --share "$S1" --share "$S2" --expect-fp "$FP" --check-sealed emergency-kit.sealed
```

When it is needed:

```sh
dracoda open --keyset "$KEYSET" --share "$S1" --share "$S2" --expect-fp "$FP" --in emergency-kit.sealed --out /dev/shm/Emergency-Kit.pdf
```

## 3. An SSH key

Seal your private SSH key, so that a lost laptop does not lock you out and no single stolen copy gives the key
away.

Seal it:

```sh
dracoda seal --keyset "$KEYSET" --expect-fp "$FP" --in ~/.ssh/id_ed25519 --out ssh-key.sealed
```

Put it back. The output file is created with mode 600, and open does not replace an existing file without
`--overwrite`:

```sh
umask 077
mkdir -p ~/.ssh
dracoda open --keyset "$KEYSET" --share "$S1" --share "$S2" --expect-fp "$FP" --in ssh-key.sealed --out ~/.ssh/id_ed25519
ssh-keygen -y -f ~/.ssh/id_ed25519
```

The last line prints the public key. It must match the one on your servers (`~/.ssh/id_ed25519.pub`).

## 4. A server that seals on its own

A server can seal its backups every night without holding any secret, because sealing needs only the keyset, which
holds the public key. Someone who takes over the server cannot open the sealed copies it made before, for example
the ones in off-site storage. The data it seals is on the server in the clear anyway, so from then on the intruder
sees what is sealed. Opening stays off the server. Any computer that holds k shares holds the whole key, so never keep
shares on a server or in CI.

Set it up once:

- Copy only the keyset to the server (for example `/etc/dracoda/keyset`, mode 0644) and put the fingerprint from
  your paper into the script, not into a file next to the keyset.
- Labels from `init --label` are stored in the keyset as plain text and name your guards. A keyset meant for a
  server is better made without them.
- Run `dracoda --version` there once. It must say `hardening: core dumps off, same-user attach blocked`. Where a
  sandbox blocks that, seal refuses with exit 3. A `memory lock: OFF` line is a warning only.

The nightly script (bash, so a failed `tar` fails the run):

```sh
#!/bin/bash
set -euo pipefail
umask 077
FP=0123456789abcdef0123456789abcdef   # the fingerprint from your paper
tar -C /srv/data -cf - . | dracoda seal --keyset /etc/dracoda/keyset --expect-fp "$FP" \
  --in - --out "/backup/data-$(date +%F).tar.sealed" --no-log
```

- `--no-log`: a service often has no home folder, and without one seal stops with exit 3 before it reads anything.
  A log line that cannot be written ends with exit 5, even though the file was sealed. To keep the log, set
  `XDG_DATA_HOME` to a folder the service can write.
- Count only exit 0 as success. 2 is a refusal (a wrong fingerprint, an existing output, empty input), 3 a read or
  write failure or a blocked hardening step. Fix the cause instead of retrying in a loop.
- seal never replaces an existing file without `--overwrite`, so a dated name per run keeps every night's file.

Every quarter, on your own computer, check with k shares that the newest file opens. That also catches a server
whose keyset and fingerprint were both swapped by someone else, since a file sealed to their keyset fails here:

```sh
dracoda drill --keyset "$KEYSET" --share "$S1" --share "$S2" --expect-fp "$FP" --check-sealed data-2026-12-10.tar.sealed
```
