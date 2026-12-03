# Fidelock wallet file format, version 1

This document fully specifies the `.fidelock` wallet file and the `.fidekey` key file, so
that the coins in a Fidelock wallet can always be recovered, with or without Fidelock.

## Overview

A wallet holds two independent 32-byte random seeds:

| Section | Opened with | Holds |
|---|---|---|
| `live` | wallet password | the live seed, and the vault's watch-only account key |
| `vault` | password **and** key file | the vault seed |

Both seeds use standard BIP32 derivation with the BIP84 (native SegWit, P2WPKH) account
path `m/84'/c'/0'`, where `c` is `0` for mainnet and `1` for testnet and signet. Receive
addresses are on chain `0` and change addresses on chain `1`. Any BIP84-capable wallet can
spend the coins given the account private key derived from a seed as described below.

The file never changes after it is created.

## Wallet file

UTF-8 JSON:

```json
{
  "format": "fidelock-wallet",
  "version": 1,
  "network": "mainnet",
  "id": "9f0c2a7d41e3b685",
  "created": 1764417600,
  "label": "",
  "live": {
    "kdf": { "name": "pbkdf2-sha512", "iterations": 600000, "salt": "<base64, 16 bytes>" },
    "cipher": "xchacha20-poly1305",
    "nonce": "<base64, 24 bytes>",
    "data": "<base64, ciphertext followed by the 16-byte tag>"
  },
  "vault": {
    "kdf": { "name": "pbkdf2-sha512", "iterations": 600000, "salt": "<base64, 16 bytes>" },
    "keyfile": "<8 hex characters>",
    "cipher": "xchacha20-poly1305",
    "nonce": "<base64, 24 bytes>",
    "data": "<base64>"
  }
}
```

* `network`: `mainnet`, `testnet` (testnet4) or `signet`.
* `id`: 8 random bytes as 16 lowercase hex characters.
* `created`: Unix time in seconds.

### Encryption

Each section is sealed with **XChaCha20-Poly1305** (draft-irtf-cfrg-xchacha) using a
random 24-byte nonce. The additional authenticated data is the ASCII string

```
fidelock:1:<network>:<id>:<section>
```

where `<section>` is `live` or `vault`. Changing the network or id makes decryption fail.

### Live key

```
live_key = PBKDF2-HMAC-SHA512(password_utf8_NFC, salt, iterations, 32 bytes)
```

The password is normalised to Unicode NFC before it is encoded as UTF-8.

The decrypted live section is JSON:

```json
{ "seed": "<64 hex>", "vault": { "publicKey": "<66 hex, compressed>", "chainCode": "<64 hex>" } }
```

`vault` is the vault's account-level (`m/84'/c'/0'`) public key and chain code, used for
watch-only balances and deposit addresses.

### Vault key

Since Fidelock 1.0.3 the vault password is the wallet password. Older wallets may use a
separate vault password; the format is the same.

```
pass_key   = PBKDF2-HMAC-SHA512(vault_password_utf8_NFC, vault_salt, iterations, 32 bytes)
material   = key file material (below)
vault_key  = HMAC-SHA256(key = pass_key, message = "fidelock-vault-v1:" || material)
```

`keyfile` in the file is the first 8 hex characters of
`SHA-256("fidelock-keyfile-id:" || material)`. It lets Fidelock say "wrong key file"
instead of "wrong password" and reveals nothing useful without the key file.

The decrypted vault section is JSON: `{ "seed": "<64 hex>" }`. Fidelock checks that the
seed's account public key equals the one stored in the live section.

### Seeds to keys

```
master  = BIP32 master key from the 32-byte seed (HMAC-SHA512 with key "Bitcoin seed")
account = master / 84' / c' / 0'
address i on chain k = P2WPKH( account / k / i )
```

### Settings

Fidelock keeps its settings (theme, blockchain servers, lock timeout) in a separate file
next to the wallet file, never inside it. Settings hold no secrets.

## Key file

A Fidelock key file is UTF-8 text whose first line is exactly `FIDELOCK KEYFILE v1` and
whose second line is 32 random bytes in base64. Further lines are comments.

```
material = SHA-256("fidelock-keyfile-v1:" || the 32 decoded bytes)
```

Because only the decoded line counts, changing line endings or comments does not break it.

Any other file (at least 32 bytes and at most 1 MiB) can be a key file, for example an SSH
private key:

```
material = SHA-256("fidelock-keyfile-v1:" || every byte of the file)
```

Such a file must never change, not by a single byte.

## Payment files (offline signing)

Payment files are standard PSBTs (BIP174, version 0), binary or base64. Fidelock writes:

* **Global:** `PSBT_GLOBAL_UNSIGNED_TX`.
* **Each input:** `PSBT_IN_WITNESS_UTXO` (the coin's amount and P2WPKH script) and
  `PSBT_IN_BIP32_DERIVATION` (public key, key origin).
* **Each output that comes back to this wallet:** `PSBT_OUT_BIP32_DERIVATION`.
* **After signing:** `PSBT_IN_FINAL_SCRIPTWITNESS` (`[signature, public key]`).

Key origins use the fingerprint of the **account** key (`m/84'/c'/0'` of the live or vault
seed), not the master key, followed by the two unhardened steps `chain/index`. The online
computer only holds the vault's account public key, so it cannot know the master
fingerprint. The offline signer derives both account keys, matches the fingerprint, checks
that every input's key and script and every claimed change output really belong to the
wallet, and refuses the file otherwise. Unknown fields are kept unchanged.

## Payment notes

Notes live with the app's settings (`prefs.json`, or the browser's storage), never in
the wallet file, which does not change. They are a JSON object `{txid: note}`, sealed
per wallet:

```
key   = HMAC-SHA256(key = live seed, "fidelock-notes-v1")
box   = XChaCha20-Poly1305(key, 24-byte random nonce, JSON, AAD "fidelock:notes:1:" + wallet id)
prefs.notes[wallet id] = { "v": 1, "nonce": base64, "data": base64 }
```

Notes are one line of at most 200 characters.

## Recovering without Fidelock

With the wallet file, the passwords and the key file, anyone can follow this document with
standard tools: derive the keys, decrypt the sections, and import the account key
(`m/84'/c'/0'`) into any BIP84 wallet. The test suite (`tests/`) contains worked examples.
