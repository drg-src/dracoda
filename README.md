# Dracoda

Dracoda splits the key to your files among people or places you trust. You choose the numbers: any k of the n shares open the files (k from 2 up to n, n up to 255), and fewer than k tell nothing about the key. **No outside cryptographic review yet.** Version 1.0.0, Linux only.

Dracoda makes a random 32-byte key and splits it into n shares, so that any k of them rebuild it. The key is the seed
of a hybrid public key (X-Wing: ML-KEM-768, the post-quantum half, and X25519). Sealing a file needs only the keyset
file, which holds the public key. Opening a file needs k shares. You move the shares yourself, on paper or on
separate media. The tool sends nothing over a network.

## Install

Dracoda is not on crates.io. A release has five files: `dracoda-VERSION-x86_64-linux-static` (one static binary
for x86-64 Linux), `dracoda-VERSION-src.tar` (the source), `dracoda-VERSION.cdx.json` (the 46 crates in
Cargo.lock, as CycloneDX), `SHA256SUMS` and `SHA256SUMS.sig`. Check them first (next section), then install:

```
sudo install -m 0755 dracoda-VERSION-x86_64-linux-static /usr/local/bin/dracoda
dracoda --version
```

On Ubuntu (checked in WSL), `/usr/local/bin` is on PATH through `/etc/environment`, so `dracoda` works in every
shell after that. On other systems, check with `echo $PATH`. Without sudo, install it for your user only:

```
install -D -m 0755 dracoda-VERSION-x86_64-linux-static ~/.local/bin/dracoda
source ~/.profile
dracoda --version
```

`install -D` creates `~/.local/bin` if it is missing. On Ubuntu, `~/.profile` adds that folder to PATH at each
login once it exists, and `source ~/.profile` does the same for the shell you are in.

`--version` runs the build's self-test and tells you whether it passed. To build from the source instead (Rust
1.100.1; cargo fetches the crates pinned in Cargo.lock from crates.io and checks their checksums):

```
tar -xf dracoda-VERSION-src.tar
cd dracoda-VERSION
cargo build --release --locked
```

It was tested on x86-64 Linux (Ubuntu in WSL 2 on one Windows 11 computer) with rustc 1.100.1. Other
distributions, Linux on its own hardware, other architectures, macOS and Windows itself were not tested.

## Check a download

Do this before you install. It shows that the files are the ones signed with the Dracoda release key and that
nothing changed them on the way.

1. Put the five release files in one folder and open a terminal there.
2. Get the list of release keys from the website, not from GitHub:

   ```sh
   curl --proto =https --proto-redir =https -fsSLO https://drg-src.dev/dracoda/allowed_signers
   ```

   Why the website: someone who could replace the files on GitHub could also replace a key list stored next to
   them. The website is a second, separate place. The repository and the source archive hold a copy too; do not use
   those for this check.
3. Check the signature:

   ```sh
   ssh-keygen -Y verify -f allowed_signers -I release@drg-src.dev -n dracoda-release@drg-src.dev -s SHA256SUMS.sig < SHA256SUMS
   ```

   `-I` names who signed, `-n` names what the signature is for. ssh-keygen must print a line that starts with `Good`
   and ends with this key. With OpenSSH 10.2 it looks like this:

   ```
   Good "dracoda-release@drg-src.dev" signature for release@drg-src.dev with ED25519 key SHA256:s+mi1MTTf8D4XoKMCZY/na1PODDhsNttdgRjOxT0AgM
   ```

   The key at the end must be `SHA256:s+mi1MTTf8D4XoKMCZY/na1PODDhsNttdgRjOxT0AgM`, the same as in SECURITY.md. If
   you see anything else, stop and do not install.
4. Check the files:

   ```sh
   sha256sum -c SHA256SUMS
   ```

   You must see `OK` three times: the program, the source and the crate list. If not, stop.

What this shows: the files were signed with the release key. What it does not show: that the code has no bugs,
that a rebuild gives the same bytes, or that the build computer was clean.

If the release key is ever lost or exposed, a new key is announced on drg-src.dev and in SECURITY.md. Trust a new
key only when both places show the same one.

How the release key is kept: it is sealed with Dracoda itself (any 2 of 3 shares) and also has a passphrase. Two
shares stay on the signing computer and one is on paper. So someone who takes that computer still needs the
passphrase. To sign, the key is opened only into /dev/shm (a folder in memory) with swap off, and removed
afterwards. The signing runs in WSL, and Windows may still page that memory to its own disk.

## Quick start

In this example, any two of three shares open your files (`--k 2 --n 3`). Pick your own numbers with `--k` and
`--n`. `dracoda` with no arguments prints the same outline.

1. Install it and check it (the two sections above).
2. Check that it is on PATH: `dracoda --version` must end with `self-test: passed (...)`.
3. Make the keyset and three shares, each share on its own medium. In this example, share 1 goes on a USB stick,
   share 2 on a second drive and share 3 in your home folder. Put your own mount points in place of
   `/media/STICK` and `/mnt/d`. In WSL, a Windows drive is `/mnt/` plus its letter: a stick shown as S: is
   `/mnt/s`, and drive D: is `/mnt/d`. On those drives init warns that the medium does not keep Linux file
   permissions, which is expected there. With share 3 in your home folder, this computer plus one other share
   opens your files. A third medium keeps them apart.

   ```sh
   mkdir -p ~/dracoda
   dracoda init --k 2 --n 3 --keyset ~/dracoda/keyset \
     --share 1=/media/STICK/dracoda-share1 \
     --share 2=/mnt/d/dracoda-share2 \
     --share 3="$HOME/dracoda-share3"
   ```

   init asks for each medium in turn: connect it and press Enter. Write the fingerprint it prints on paper. At
   the end it prints a summary and the next two commands, with your paths and fingerprint filled in.
4. Check that two shares rebuild the key: copy the `dracoda drill ...` line that init printed and run it, with
   the media of shares 1 and 2 connected.
5. Seal a file: copy the `dracoda seal ...` line that init printed, with your file in place of `FILE` and
   `FILE.sealed`. seal then prints the matching `dracoda open ...` line.
6. Open it with any two shares, with their paths in place of `SHARE` and a new file name in place of `OPENED`.
   Then compare the two files: `cmp FILE OPENED && echo same`.

After that, read First use below. It covers where to keep the fingerprint, the drill every quarter and what
dracoda does not protect.

## Commands

```
dracoda init --k K --n N --keyset PATH --share x=PATH ... [--label x=TEXT ...]
dracoda verify-share --keyset PATH --share PATH [--expect-fp FP]
dracoda drill --keyset PATH --share PATH ... [--expect-fp FP] [--check-sealed FILE] [--log-head HEAD]
dracoda seal --keyset PATH --expect-fp FP --in PATH|- --out PATH [--overwrite]
dracoda open --keyset PATH --share PATH ... [--expect-fp FP] --in PATH --out PATH|- [--overwrite]
dracoda recover --share PATH ... [--expect-fp FP] --in PATH --out PATH|- [--overwrite]
dracoda type-share (--keyset PATH | --sealed FILE --k K | --other-share PATH) [--x X] [--show-words] --out PATH [--overwrite]
dracoda sheet --keyset PATH --x X
dracoda show-words --keyset PATH --share PATH [--expect-fp FP]
dracoda rebuild-keyset --k K --n N --epoch E --prev none|ID [--kem NAME] [--policy NAME=VALUE ...] --expect-fp FP --share PATH ... [--check-sealed FILE] --keyset OUT
```

`dracoda` on its own prints the Quick start outline (with exit 2, as a usage error). `dracoda --help` prints the
lines above, grouped by task, and `dracoda COMMAND --help` prints the line for one command (`dracoda rotate --help`
shows both rotate steps). Every command takes `--no-log`. The exit codes are 0 done, 2 refused, 3 read or write
failure, 4 authentication failure, 5 done but the log line could not be written, and 6 done but this build failed
its self-test (check the result on another computer).

The command line and these exit codes are the supported interface of 1.0, for scripts and other programs
([RECIPES.md](RECIPES.md) has a server recipe). The Rust modules are not a library API yet. Their functions can
change, and some of them take randomness from the caller.

On a terminal, every plain line is printed unchanged, except that the logo takes the place of the first line of a bare
`dracoda`. Otherwise dracoda only adds colour and a few drawn parts around it:
- colour on whole lines, and inside a line on paths (bright blue), on values it computed such as fingerprints
  (bold bright cyan) and on counts (bold), plus labels such as WARN
- a clean screen before a bare `dracoda`, `init` and `rotate begin` (only the visible screen: this clear never
  touches the scrollback; show-words asks the terminal to clear it on purpose, see Paper shares), and the logo,
  drawn line by line on a bare `dracoda` (about 0.8 s), with the author, website and contact under the guide
  (`dracoda --version` prints them on every output)
- a thin frame around the fingerprint that init and rotate begin print, thin step headers, and a blank line before
  each step and share
- a progress line from 1 MiB of work on, which stays as one finished line with the size
- a last result line: DONE in cyan only for exit 0 with no warning, amber when a warning was printed, and red for a
  refusal or a failure. The guard warnings (hardening, memory lock, self-test) are repeated above it.

`--no-color` on any command, `NO_COLOR=1`, `TERM=dumb` or a pipe give plain text. `--no-color` is taken out
wherever it stands, so give a file named `--no-color` as `./--no-color`. `show-words` and `type-share` always draw
their own lines plain.

## First use

1. `init` asks for one medium at a time ("Connect its medium and press Enter."). Put each share on its own
   medium, and write the printed fingerprint by hand on paper for every guard. init warns when two share folders
   are on the same file system. It cannot see two partitions or volumes of one disk, or network and cloud folders,
   so the lack of a warning does not prove that the media are separate. (WSL gives each Windows drive its own file
   system id. This was tested with C: and D: and with a FAT32 virtual disk attached as a Windows drive, not with
   real USB sticks.) When init warns, the clean fix is to start again with separate media before anything is
   sealed with that key. You can move a share file, and nothing records its path, but moving it leaves a
   recoverable copy on the first medium, since removal is not erasure. Choose k below n, so that one lost share is
   not the end. k = n asks you to type yes. To stop `init`, end its input with Ctrl-D: it then removes what it
   wrote and names what it could not reach. Ctrl-C stops it at once without cleaning up, so delete the share files
   it reported as written.
2. Run `drill` once with k shares before you seal anything.
3. `seal` needs `--expect-fp`. Keep the expected fingerprint where nobody who can change the keyset can change it
   too, for example in the backup script on a different disk from the keyset.
4. Every quarter, run `drill` with each guard's share, so that you know every holder can still respond. Write the
   log head it prints on paper with the date (see The log).
5. dracoda turns core dumps off for itself and blocks same-user attach (gdb, strace). Where a sandbox prevents
   that, init, seal, rotate and show-words refuse with exit 3. verify-share, drill, open, recover, rebuild-keyset,
   type-share and sheet warn and still run, so a recovery is never blocked. `dracoda --version` shows the status.
   Other programs you use in the ceremony (tar, an editor) still need `ulimit -c 0` in that shell.

   dracoda also locks its memory out of swap when the lock limit (`ulimit -l`) leaves room for the run. If it does
   not, every command warns and runs, and `dracoda --version` tells you which case you are in. The lock does not
   cover hibernation, the host's paging when Linux runs in a virtual machine (WSL included), or copies outside
   dracoda: pipes, the page cache of files it reads or writes, files in tmpfs folders such as /tmp, /dev/shm and
   /run/user, the terminal and its scrollback, the shell, tar or an editor. Use no swap or encrypted swap, and do
   not hibernate during the ceremony (`swapon --show`). If the lock is on and a run still needs more memory than
   the limit allows, dracoda stops at once like a killed program, and the next run names its temp files. To leave
   the lock off, run `ulimit -S -l 0` first.

To seal a folder, pack it on the way in, so that no plaintext tar lands on the disk:
`set -o pipefail; tar -cf - FOLDER | dracoda seal --keyset PATH --expect-fp FP --in - --out backup.sealed`.
To restore it, `open` it to `backup.tar` and run `tar -xf backup.tar` (standard output takes at most 64 KiB, see
below). Deleting a file does not erase it, so open on an encrypted disk or into a RAM folder (`/dev/shm`).

[RECIPES.md](RECIPES.md) has recipes for a backup program's key, a password manager's emergency kit and an SSH key,
each run end to end.

## Standard input and output

`-` means standard input only for `seal --in`, and standard output only for `open --out` and `recover --out`.
Every other path flag refuses it, and `./-` names a file called `-`.

- `seal --in -` reads a pipe, a socket or a regular file. It refuses a terminal, a device, the keyset file, the
  output file and empty input. seal cannot tell whether the program writing to it finished. Its success line names
  the byte count, and `set -o pipefail` makes the shell report a failure of that program.
- `open --out -` (and `recover --out -`) writes only to a pipe or a local (AF_UNIX) socket, never to a terminal, a
  regular file, a device or a network socket. It writes at most 64 KiB, in one write call, after the whole file has
  passed authentication. The program on the other end gets the plaintext and may store or forward it.
- With `open --out -` and `recover --out -`, every note goes to standard error. Standard error must be open and must
  not be the same pipe (`2>&-` and `2>&1` are refused).
- Exit 0 means the bytes reached the pipe, not that the reader kept them. If the reader goes away in the middle of
  the write, the exit code is 3 and the reader may hold part of the plaintext. Ctrl-C during the write ends
  dracoda by the signal, not with exit 3, and the reader may then hold part of it too.

## Recovery without the keyset

`recover` opens a sealed file with k shares when the keyset is lost. It checks every share against the file's
header and refuses, by name, a share that belongs to another keyset. It rebuilds the key and then the fingerprint
from that key, and it refuses with exit 4 when that fingerprint differs from the file's (wrong shares, or a changed
header). Give it the fingerprint from your paper with `--expect-fp`. Without it, a file and shares made up together
would pass, and recover warns you about that.

With exactly k shares, a wrong share cannot be named. A wrong share is named only when there is one clear answer:
naming w wrong shares needs at least k + 2w shares (k + 2 for one wrong share), and recover tries at most 1000 sets
of k. Otherwise it says that it cannot name one. The answer is clear for up to (m - k) / 2 wrong shares among m
given. A name can still be wrong when more shares than that were made wrong together (at least half of the shares
beyond k, plus two). With the keyset, `open` checks each share against its own record instead.

recover writes only the plaintext, never a keyset (`rebuild-keyset` does that). It cannot tell you who sealed the
file, because anyone with the keyset can seal.

## Paper shares

`sheet --keyset PATH --x X` prints the paper for share x. It holds the public part (keyset id, fingerprint, k and n,
epoch, kem, policy, label, the rebuild command and lines for the sealed files' hashes) and 27 empty numbered boxes,
in 3 groups of 9, for the share words you write by hand. sheet never reads a share.

`show-words --keyset PATH --share PATH` shows a share's 27 words so you can copy them into the sheet's boxes, one
group of 9 at a time, and only on this session's own terminal. It refuses a pipe, a file and another terminal
before it reads anything, and it shows nothing for a share that fails the keyset's checks. Type the group's number
and press Enter once you have copied a group. It then asks the terminal to clear the screen and the scrollback and
shows the next group. Ctrl-D stops it and asks the terminal to clear. Ctrl-C, Ctrl-Z, Ctrl-\ or a kill stop it at
once and leave the words on the screen, so close the window then.

show-words has limits. It cannot tell a terminal that records itself (script, tmux or screen logging, a terminal's
own log or saved buffer) or a remote session from a plain local one. Clearing is only a request to the terminal.
show-words was run once with the published test share on Windows Terminal 1.25 with WSL, and after the end no word
was left on the screen or in the scrollback (the words are shown on the alternate screen, which keeps them out of
the scrollback). conhost, Linux terminals, tmux and screen were not tested, so scroll up to check. A screen
recording, a copy to the clipboard or a photo keeps its copy, and a terminal that saves its buffer when it closes
may keep words left on the screen by an immediate stop. The words are the share, so show and copy them only on the
offline computer.

`type-share` turns a paper back into a share file. The words come only from standard input, never from the command
line. Type them when nobody can see your screen, since they show as you type. The keyset id and fingerprint come
from `--keyset`, from a sealed file (`--sealed FILE --k K`, with k from the paper) or from another share file of the
same keyset. They are never typed in. Press Ctrl-D after the 27th word. After each group, type-share says whether
that group's check word matches. It shows the words it read only with `--show-words`, and only to this session's
own terminal, so by default no second copy of the share lands in a file or a log.

A typed word that is not a list word is named by its group and place, and never shown. A wrong list word fails its
group's check word, which names the group, and a slip in word 1 fails all three. Each group's check word lets about
1 slip in 2,048 through. With `--keyset`, the keyset's commitment catches it. Without the keyset, it only shows up
when the share is used. After a refusal while you type, type-share reads the rest of your input until Ctrl-D, so no
word is left for the shell or its history. Typing at a real terminal was not tested (the test runs feed the words
through a pipe or a file). A paper of another keyset or epoch fails all three groups and is named. The share file
type-share writes is a plain share, so delete it after use (removal is not erasure). The share words come from the
BIP-39 English list (MIT). They are not a cryptocurrency wallet seed.

## The log

Every run without `--no-log` adds one line to `~/.local/share/dracoda/log.jsonl` (or under `$XDG_DATA_HOME`). The
line holds the time, the command, the keyset id, the epoch, the share numbers used, the outcome, the exit code,
whether the self-test passed, and the SHA-256 of the line before. It never holds share data, labels, paths or file
names.

`drill` checks that chain and prints the log head. Write the head on paper with the date, and give it back later
with `--log-head` to check that the log still holds it. The chain catches accidental damage and simple edits. A
careful rewrite only shows up against a head you wrote on paper. Lines after your newest paper head, including the
last line, can be changed or removed without a warning (a home folder restored from an older backup looks the
same). A line cut short by a crash is reported as torn, not as an edit. It also breaks the chain, so the lines
before it are covered only by a paper head taken at or before it. Every finding is a warning. The log never blocks
a command.

## Rotate and reshare

```
dracoda rotate begin --keyset PATH --expect-fp FP --share PATH ... --new-share x=PATH ... [--k K] [--n N] [--label x=TEXT ...]
dracoda drill --keyset PATH --share NEW_SHARE ... --expect-fp NEW_FP
dracoda rotate finish --keyset PATH --expect-fp OLD_FP --share PATH ... --new-expect-fp NEW_FP --new-share PATH ... --rewrap FILE ...
```

- Stop every program that seals files before `begin`. `begin` writes the new shares one at a time and reads each
  one back right after writing it. That read comes from the system's cache, so it catches a wrong format or a file
  changed in place, but not a medium that loses what it stored. Disconnect and reconnect each medium before the
  `drill`. Then `begin` archives the old keyset as `PATH.epochE.old` and puts the new keyset at `PATH` at once, so
  a sealer still on the old fingerprint fails from then on. Update every sealer's `--expect-fp` to the new
  fingerprint. At the end, `begin` prints a summary and the `drill` and `finish` lines with your paths and both
  fingerprints filled in (`FILE` stands for a sealed file, with one `--rewrap` for each).
- The new shares are in use as soon as the keyset at `PATH` shows the new fingerprint (check with
  `dracoda drill --keyset PATH --share NEW_SHARE ... --expect-fp NEW_FP`), even if `begin` was cut off before it
  said so. From then on, never delete the new keyset or the new shares. You can undo a swap as long as nothing was
  re-wrapped and nothing was sealed with the new fingerprint: copy `PATH.epochE.old` back over `PATH`, and the new
  shares are unused again. A file sealed with the new fingerprint opens only with the new shares, so keep them as
  long as such a file exists.
- Run `finish` before any later `begin`. Files the last `finish` did not move can no longer be moved after the next
  swap (they stay readable only through the older archive with the older shares). `begin` warns when an earlier
  rotation's archive exists.
- `finish` re-wraps each listed file to the new key. It checks the re-wrapped copy, read back after writing, before
  it replaces the file, and you can run it again at any time (after a crash, or after a failed flush). It flushes
  the keyset's folder before it moves any file, and it ends with exit 0 only when every file is new and every
  folder flush of that run worked. After a failed flush, check the medium (for example in the system log) before
  you trust a later exit 0, because a write error may not be reported a second time. Files you do not list stay
  under the old key and still open with the old shares through `PATH.epochE.old`. Destroy old shares only when no
  such file is needed. Hard links to a re-wrapped file keep the old content.
- The files belong to whoever runs rotate. The keyset, the archive and the re-wrapped files end up with mode 0600
  and that user and group, so a sealer that runs as another user then fails (exit 3). A sealed file owned by
  another user is left alone.
- "Every file is old or new at every moment" assumes an atomic rename. This is not verified for WSL drvfs (/mnt/c)
  or for FAT and exFAT media. Writes that must not replace a file use a hard link where the file system has them.
- `seal` refuses a keyset named `*.epochN.old` (this only catches mistakes and is not a security boundary).

Rotate claims:

- Every listed file opens under exactly one keyset after every step (begin, a partial finish, the rest).
- A begin that stops after the archive leaves the old keyset in charge. A failure after the swap's rename keeps the
  new shares and says so.
- finish replaces a file only after its re-wrapped copy has opened in full, and never one that was replaced in the
  meantime.
- A crash before a rename leaves the file old. Running finish again completes it and leaves the stray temp file
  alone.
- finish reports exit 0 only after its folder flushes worked, and it moves no file before the keyset's folder is
  flushed.
- Rotate draws no new data key. Each file keeps its own.
- Only one rotate (begin or finish) runs per keyset folder at a time. A second one exits with 2 while the first holds
  the folder lock, which the system drops when the first ends or is killed. The lock covers the whole folder, so two
  keysets in one folder cannot rotate at once, and a file system that refuses locks (some network shares) cannot
  rotate (exit 3).

## What it does

- Any k of n shares rebuild a random key.
- Fewer than k shares on their own tell nothing about the key. With the keyset as well, finding the key needs a
  search of 2^256 keys (about 2^128 for a quantum search). Without the key, reading a sealed file needs a break of
  both X25519 and ML-KEM-768 (or of SHA-3), by X-Wing's own argument (a draft, with no published proof). Anyone who
  holds the keyset and the file can attempt that, with or without shares.
- A forged or damaged share is named, as long as the keyset has not been tampered with.
- A changed keyset core is refused before any guard is blamed.
- A changed or truncated sealed file is refused.
- `open --out -` writes only to a pipe or a local socket, at most 64 KiB, and only after the whole file has passed
  authentication. Nothing goes out when a tag fails or the file is cut short.
- Without the keyset, k shares open a file. A share of another keyset is refused by name, wrong shares or a changed
  header are refused, and the fingerprint on your paper catches a file and shares that were made up together. A
  wrong share is named only when there is one clear answer: w wrong shares need at least k + 2w given, and at most
  1000 sets of k are tried. Shares made wrong together (at least half of those beyond k, plus two) can still
  mislead the name.
- The log chains every line to the one before. drill names an edited, removed or inserted line that has a later
  line after it, reports a line torn by a crash as torn, and checks a head from paper. The last lines are not
  covered.
- type-share writes back the same share from its 27 words. A token that is not a list word is named by group and
  place and never shown, and a wrong list word fails its group's check. Another keyset's paper is named. The words
  are shown only on request and only to this session's own terminal. After a refusal, the rest of the input is
  read to its end. With the keyset, words that pass every check but are not the share are refused by the
  commitment.
- show-words shows the 27 words only on this session's own terminal. A pipe, a file, another terminal or no
  controlling terminal is refused before any file is read. It shows them only for a share that passes the keyset's
  checks, after the word encoder has reproduced a published vector, one group at a time behind a typed group
  number. It asks the terminal to clear between groups and at the end, also after an error, the end of input or a
  panic. No word reaches standard error, the log or the buffered output.
- sheet prints the public part only and never takes a share.
- Sealing needs only the keyset. Opening needs k shares.
- The share arithmetic is table-free and branch-free by design. Its timing is not measured.
- dracoda wipes its own buffers as well as it can (best effort).
- After a failed `init`, only the files this run wrote are removed (same device, inode and bytes). Anything else at
  those paths stays, and whatever was not removed is named by x and path.
- k = n (no spare share) needs a typed yes at init and at a rotate begin, before anything is made.
- A share on the same file system as an earlier share of the run gets a warning that names both paths. Shares on
  different file systems, or media swapped at one mount point, do not. Two partitions or volumes of one disk are
  not seen.
- An output is never one of the command's inputs (keyset, shares, sealed input, `--check-sealed`), judged by device
  and inode.
- A file system that keeps no Linux modes is named once per file system per run. One that keeps them gets no
  warning.
- File names with control characters or bidirectional marks are printed escaped, on stdout and stderr.
- The formats are frozen. Every build parses the committed golden files (keysets and shares of two epochs)
  unchanged and opens each sealed file to the same bytes.
- Temp files left by an interrupted run are named, never used or removed, when seal or open writes into their
  folder.
- Before a command acts, the build checks known answers from published sources (SHA-256, HMAC-SHA-256,
  HKDF-SHA-256, GF(2^8), ChaCha20-Poly1305 twice, X-Wing draft -11, Appendix A). If one differs, init, seal, rotate
  and show-words refuse with exit 3. The other commands warn, run, and end with exit 6 where they would have ended
  with 0 or 5, and a refusal keeps its code and says that the answer may be wrong. This is not a FIPS or power-on
  self-test.
- seal reads its output back and checks it before it reports success. It reopens the file (same device and inode),
  compares the header byte for byte and matches it to the keyset, derives the key wrap again and compares the data
  key, and decrypts the whole body and compares its hash with the plaintext's. Any difference is exit 3, and
  nothing is written. Only `drill --check-sealed` with k shares proves that the shares' key opens the file.
- Before any share is written, init and rotate begin check that a test encapsulation to the new public key (with
  fresh randomness) decapsulates to the same secret. If it does not, the exit code is 4 and nothing is written.
- The dracoda binary turns off core dumps and same-user attach before it reads anything (this is not a defence
  against malware or root). If that fails, init, seal, rotate and show-words refuse with exit 3, and the other
  commands warn and run.
- The dracoda binary locks all of its memory, now and later, out of swap when the lock limit leaves room for the
  run, and it reads back that the lock holds. Otherwise every command warns and runs with its exit code unchanged.

## Performance (measured 2026-12-10, WSL disk, Ryzen 7 5800X; median of 3 runs, range in brackets)

| Size | seal | open | Peak memory |
|---|---|---|---|
| 1 GiB | 3.5 s (3.4-3.7) | 2.2 s (2.1-2.2) | 4.0 MiB |
| 4 GiB | 13.9 s (12.5-22.8) | 9.4 s (7.2-10.5) | 4.0 MiB |

The seal times include reading the output back and decrypting it once more before seal reports success. The memory
lock was on. With it off, the times stayed within the run-to-run spread (1 GiB, measured 2026-12-09). The runs were
piped, so the output was plain and had no progress bar.

Memory stays flat at any size, because files stream in 64 KiB chunks. The times depend on the disk and on the flush
that makes the output survive a power cut, not on the cryptography. The page cache was not dropped between runs. A
sealed file is 1,280 bytes plus 16 bytes per 64 KiB larger than its input. Sticks are slower than this disk, so
time yours.

## What it does not do (read before use)

- No outside cryptographic review yet. The X-Wing combiner is an IETF draft (draft-connolly-cfrg-xwing-kem-11), not
  a standard. The long-term secrecy of sealed files depends on X-Wing.
- No protection against malware on the computer while you use it, against k guards acting together, against
  coercion, or against copies the operating system makes (swap when the memory lock is off, hibernation, pipes,
  terminal scrollback).
- If you keep the shares together, splitting them was pointless.
- Anyone with the keyset can seal a file, so a sealed file proves nothing about who sealed it.
- seal reads its output back and checks it before it commits it, but the commit puts the file in place by its
  temporary name. Someone who can write to the output folder could swap the file in that moment, just as they could
  replace it at any time afterwards. Keep the output folder writable only by you.
- An older genuine sealed file can replace a newer one without being noticed (the header holds no file name). The
  cipher is not key-committing, and Dracoda never claims that a file commits to one plaintext.
- Rotation does not revoke old shares for copies made before it. A re-wrap keeps each file's data key and body, so
  k old shares still open any earlier copy of a file (backups, snapshots, synced or versioned storage), and the
  current file too once its old 1,280-byte header is put back in front of it. After a share has leaked, seal the
  files again from the plaintext and delete every older copy. Rotation alone protects only against holders of old
  shares who never get an earlier copy. After a rotation, update every sealer's keyset and expected fingerprint. A
  sealer still on the old keyset seals to the old shares.
- Wiping has gaps. Moves and reallocation can leave copies, and library internals are wiped only where their
  zeroize features reach.
- Temp files are deleted, not erased. After a crash, a kill or a power loss, files named `.dracoda-tmp-*` may remain
  next to an output, and one left by an interrupted `open` or `recover` can hold plaintext. `seal`, `open`,
  `recover` and `rotate finish` name them when they write into that folder again. Delete them when no other dracoda
  run is going. Removal is not erasure there either (this includes init's clean-up after a failure).
- File permissions are Linux modes (0600, and 0700 for the log folder). A file system that keeps no Linux modes (a
  Windows drive seen from WSL, a FAT or exFAT stick) shows the files as readable by others, and dracoda says so
  once per file system. Who can read them is then up to the medium and the system it is plugged into, not to
  dracoda. The lack of a warning does not prove that modes are kept: a FAT stick mounted owner-only shows 0600.
  Windows ACLs are not checked (there is no Windows build yet).
- File names are printed with control characters and bidirectional marks written as `\u{..}`, so a crafted name
  cannot forge an output line or rewrite the terminal.
- Paths with `..` are refused, so give the folder directly.
- Tested on a FAT32 virtual disk attached as a Windows drive and seen from WSL (init across it and D:, seal and open
  64 MiB, an orderly detach and attach, open again), and on Linux file systems. The case-insensitive cases were also
  tested on a Windows drive seen from WSL. Not tested: real USB sticks, a medium pulled out in the middle of a
  write, FAT mounted by Linux itself, rename and folder-flush behaviour on FAT or WSL's Windows drives (drvfs) under
  a power cut, and Windows itself.
- New shares and keysets, and sealed or opened files without `--overwrite`, get their name through a hard link. A
  link fails on an existing name, so nothing that appears at the path in the meantime is replaced. File systems
  without hard links (FAT) fall back to a check followed by a rename, which leaves a short window, and no test races
  that window.

## Formats

The three formats (share text `dracoda1`, keyset `dracoda-keyset 1` and sealed file `DRACODAS 1`) are described in
[FORMAT.md](FORMAT.md). There are fixed known-answer vectors in `tests/vectors/appendix-a.txt` and a frozen set of
sample files in `tests/golden/` (keysets, shares and sealed files of two epochs). Another program can use them to
check that it reads and writes the formats the same way. Their shares are public, so never seal anything to those
keysets. The build compiles the known answers in `tests/vectors/` into its self-test. The test suite and the
release checks are kept in the build tree, not in this source release. `tests/golden/` and `tests/vectors/` are
their data.

## Licence

MIT OR Apache-2.0, at your choice (LICENSE-MIT, LICENSE-APACHE). Third-party crates keep their own licences, and
their texts are in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
