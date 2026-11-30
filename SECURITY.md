# Security

## What protects your coins

| Threat | Protection |
|---|---|
| Someone copies your wallet file | Both sections are encrypted (XChaCha20-Poly1305, keys from PBKDF2-HMAC-SHA512 with 600,000 iterations). Without the passwords the file is useless. |
| Someone learns your password | They can spend the **live** wallet only. The vault also needs the key file. |
| Someone steals your unlocked laptop | Fidelock locks itself after a few minutes of inactivity (you choose). The vault stays locked: its key is only decrypted for the moment you approve a vault payment, then wiped. |
| A damaged or edited wallet file | Every section is authenticated. Any change is detected and refused, never silently accepted. |
| A broken or dishonest blockchain server | It cannot move coins. Fee estimates are clamped, unusual fees are flagged, and you confirm every payment. A transaction is only reported as sent if a server returns its exact id. |
| Malicious software in the supply chain | There is none to compromise: zero third-party dependencies. |
| Other websites (desktop app) | The local app listens on 127.0.0.1 only, needs a random 256-bit token, checks the Host header (DNS rebinding), and runs in its own browser profile without extensions. |
| Other pages on the same website (web app) | Strict Content-Security-Policy, no inline scripts, no external code. Host on a dedicated subdomain (see docs/HOSTING.md). |

## Your part

* There is **no recovery phrase**. Keep at least two copies of the wallet file and two
  copies of the key file, stored apart. Write your password down and keep it safe.
* Use a long password (four or more random words work well).
* Keep the key file off the computer you use every day, and never use a public key
  (such as a `.pub` file) as the key file: Fidelock refuses them for new wallets.
* Give your Lightning connection a budget (see docs/LIGHTNING.md).
* Test with a small amount first.

## Cryptography

All primitives are implemented in this repository in both JavaScript and Python, tested
against official vectors (BIP32, BIP84, BIP143, BIP340, RFC 6979, draft-irtf-cfrg-xchacha,
NIP-44, BOLT 11) and cross-checked against OpenSSL. Signatures use RFC 6979 deterministic
nonces with low-S, and every signature is verified again before a transaction is broadcast.
Fidelock is not audited by a third party.

## Reporting a problem

Please open a private security advisory on GitHub
(Security → Report a vulnerability) rather than a public issue.
