# Dracoda formats, version 1

The byte layouts of the three file formats: the share, the keyset file and the sealed file. A change to any of
them needs a new format version; earlier formats are refused by name and never imported. The published test data
in `tests/golden/` and `tests/vectors/` follows these rules byte for byte.

## Notation

- `||` is concatenation. Labels are ASCII bytes. `x`, `g` and `i` are one byte where they enter a hash.
- `hex` is lowercase hexadecimal, two characters per byte; uppercase is refused. Decimal numbers have no sign
  and no leading zero.
- SHA-256 (FIPS 180-4), HMAC-SHA256 (RFC 2104), HKDF-SHA256 (RFC 5869, always without a salt, which RFC 5869
  defines as 32 zero bytes), ChaCha20-Poly1305 (RFC 8439), X-Wing (draft-connolly-cfrg-xwing-kem-11: ML-KEM-768
  and X25519), Shamir secret sharing over GF(2^8) with the polynomial 0x11B (the AES field).
- `[a..b]` is the byte range from a up to, not including, b.

## Keys

- The KEK is 32 random bytes. It is split into n shares, any k of which rebuild it (2 <= k <= n <= 255): each
  of its 32 bytes is the value at 0 of its own random polynomial of degree k - 1, and share x (1..n) holds the 32
  values at x.
- `seed = HKDF(ikm = KEK, info = "dracoda1/xwing-seed" || keyset_id, L = 32)`; `(dk, pk) = XWing.KeyGen(seed)`.
- `K_tag = HKDF(ikm = KEK, info = "dracoda1/tag" || keyset_id, L = 32)`.
- Sealing draws 64 random bytes `eseed` and computes `(ss, ct) = XWing.EncapsulateDerand(pk, eseed)`.
- `K_wrap = HKDF(ikm = ss, info = "dracoda1/wrap" || header bytes from magic through file_id, L = 32)`.

## 1. Share

### Share line

One line of ASCII, fields separated by `-`:

```
dracoda1-<keyset_id 32 hex>-<fp 32 hex>-<k>-<x>-<g1>-<g2>-<g3>-<g4>-<g5>-<g6>-<g7>-<g8>-<check 8 hex>
```

- `k` and `x` are decimal, 1 to 3 digits; 2 <= k <= 255 and 1 <= x <= 255.
- The 32 share bytes are written in 8 groups of 4. Group `gi` (i = 1..8) is 10 hex characters: the 4 bytes as
  8 hex, then the 2-hex group check `SHA-256("dracoda1/group" || head || i || data_i)[0]`. `head` is the ASCII
  text from `dracoda1` up to and including the `-` after x; `data_i` is the 4 bytes, not their hex.
- `check` is `SHA-256("dracoda1/line" || every byte of the line before its last "-")[0..4]`, 8 hex. The checks
  catch typing slips, not forgeries; forgeries are caught by the keyset's commitments.
- The longest line is 179 characters. Leading and trailing space, tab, CR and LF are removed first; then a reader
  refuses a line longer than 200 bytes; any other whitespace, a non-ASCII byte, uppercase hex, a leading zero, a
  missing or extra field, or another prefix is refused.

### Share file

At most 4 KiB, ASCII, LF line endings (a CR is refused; the final LF may be left out). Exactly one line starts
with `dracoda1-`: that line is the share. Every
other line is exactly `#` or starts with `# `. Values are read only from the share line.

### Share words (paper form)

- B = x || share bytes: 33 bytes, 264 bits, most significant bit first.
- 24 data words: word i (0..23) is bits 11i to 11i + 10 of B, an index into the BIP-39 English word list
  (2,048 words, `tests/vectors/bip39-english.txt`). Only the list is shared with BIP-39: these words are not a
  wallet seed.
- Three groups g = 1, 2, 3: data words 8(g - 1) to 8(g - 1) + 7, then one check word, the first 11 bits of
  `SHA-256("dracoda1/words" || keyset_id || x || g || B[11(g - 1)..11g])`. 27 words per share, in order.
- A reader accepts a whole list word, or 4 or more of its first letters (the list is unique in its first 4
  letters), with ASCII case folding; any other character is refused. Vectors: `tests/vectors/words-dracoda1.txt`.

## 2. Keyset file

ASCII, LF line endings, at most 64 KiB, exactly these lines in this order. A reader rebuilds the file from the
values it read and refuses anything that is not byte-identical.

```
dracoda-keyset 1
keyset_id <32 hex>
epoch <decimal, 1 to 2^31 - 1>
prev <32 hex, or none>
k <decimal>
n <decimal>
kem <name>
policy <name> <value>          (0 to 16 lines)
pk <hex>
commit <x> <64 hex>            (one line for each x = 1..n, in order)
fp <32 hex>
label <x>[ <text>]             (one line for each x = 1..n, in order)
tag <64 hex>
```

- `keyset_id` is 16 random bytes. `epoch` starts at 1; `prev` is `none` for a first keyset, else the keyset_id
  it replaced.
- **kem:** one name from the table below. `pk` is the public key in hex, its length set by the kem.

  | kem name | kem_id | public key | ciphertext |
  |---|---|---|---|
  | `xwing-d11` | 1 | 1,216 bytes (2,432 hex) | 1,120 bytes |

- **policy:** `name` is `[a-z][a-z0-9-]{0,31}`, `value` is `[a-z0-9-]{1,32}`; names are unique and sorted
  bytewise. Version 1 defines no entries. A reader keeps an entry it does not know in the core (so the
  fingerprint stays reproducible) and warns; sealing, rotating and writing a new paper copy of a share refuse a
  keyset that holds one.
- `commit_x = SHA-256("dracoda1/share" || keyset_id || x || share bytes of x)`.
- `core` is the bytes from the first line through the last commit line, each LF included.
- `rest = SHA-256("dracoda1/core" || core)`; it is not a line of the file.
- `fp = SHA-256("dracoda1/fp" || keyset_id || pk || rest)[0..16]`. A reader recomputes rest and fp and refuses
  a file whose fp line differs.
- **label:** with no text the line is exactly `label <x>`; with text it is `label <x> <text>`, the text 1 to 64
  bytes of printable ASCII (0x20 to 0x7E) that neither starts nor ends with a space.
- `tag = HMAC(K_tag, core || the fp line || every label line)`, each line with its LF. Only a holder of k
  shares can check it.

## 3. Sealed file

Binary: a fixed header, then the body.

### Header (kem_id 1: 1,280 bytes)

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | magic `DRACODAS` |
| 8 | 1 | version = 1 |
| 9 | 1 | kem_id = 1 |
| 10 | 1 | aead_id = 1 (ChaCha20-Poly1305) |
| 11 | 1 | chunk_log2 = 16 (chunks of 65,536 bytes) |
| 12 | 16 | keyset_id |
| 28 | 16 | fp |
| 44 | 32 | rest |
| 76 | 4 | epoch, big-endian |
| 80 | 32 | file_id (random for each file) |
| 112 | 1,120 | X-Wing ciphertext ct |
| 1,232 | 48 | wrapped data key: 32 bytes of ciphertext, then the 16-byte tag |

- Any other value in bytes 8 to 11 is refused. keyset_id, fp, rest and epoch are copied from the keyset; a
  reader that holds the keyset compares them with it before any share is read.
- **Wrap:** the data key (DEK, 32 random bytes for each file) is sealed with ChaCha20-Poly1305 under `K_wrap`,
  nonce 12 zero bytes, associated data = the header from magic through ct. The zero nonce is safe because every
  wrap comes from a fresh encapsulation, so a `K_wrap` is never used twice.

### Body

- The plaintext in chunks. Chunk i (from 0) is ChaCha20-Poly1305 under the DEK with nonce = i as 11 bytes
  big-endian || a last flag (0x01 for the last chunk, else 0x00), and associated data
  `SHA-256("dracoda1/chunk" || magic || aead_id || chunk_log2 || file_id)`.
- Every chunk but the last holds exactly 65,536 plaintext bytes; the last holds 1 to 65,536 bytes. Only the
  empty file has an empty chunk: chunk 0, flagged last. At most 2^32 chunks.
- A reader takes the flag from the position (a chunk is last when nothing follows it) and decrypts each chunk
  once. Any other layout is refused: a piece shorter than the 16-byte tag, an empty last chunk other than chunk
  0, any tag failure, a body cut short or extended.

## A reader also refuses

- At sealing: a public key whose ML-KEM part fails the encapsulation key check of FIPS 203 section 7.2, or whose
  X25519 part is a low-order point.
- At opening: a ciphertext whose X25519 part gives an all-zero shared secret. Plain X-Wing decapsulation would hash
  it into a key; Dracoda refuses it, so such a file never opens.

## Appendix A: known answers

`tests/vectors/appendix-a.txt` fixes the inputs (a KEK, a keyset id, k, n, epoch, prev, kem, one label,
two rows of polynomial coefficients, the encapsulation randomness, a data key, a file id and the plaintext rule) and the outputs they give: the X-Wing seed
and public key, the keyset file byte for byte with its rest, fingerprint and tag, the five shares, and the size and
SHA-256 of sealed files of several lengths. A second implementation must reproduce these bytes.

## Earlier formats

Lines starting `hive1-` or `hive2-`, files starting `hive-keyset ` and files starting `HIVESEAL` come from
earlier, unreleased formats. They are refused by name and never imported.
