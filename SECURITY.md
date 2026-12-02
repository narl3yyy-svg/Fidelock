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
| A copied address swapped by malware | The review screen shows the address in groups with its start and end highlighted, and for 0.001 BTC or more asks you to type its last 4 characters from where you got it. |
| Malware on your computer | **Not fully protected.** The vault is not offline storage: its key is decrypted on this computer while you approve a vault payment, so malware present at that moment could misuse it. Keep the key file off the computer and move coins out of the vault rarely. |
| A changed copy of the hosted web app | A website can change the code it sends you at any visit. The desktop app only changes when you update it, so use it for savings. |
| Other pages on the same website (web app) | Strict Content-Security-Policy, no inline scripts, no external code. Host on a dedicated subdomain (see docs/HOSTING.md). |

## Your part

* There is **no recovery phrase**. Keep at least two copies of the wallet file and two
  copies of the key file, stored apart. Write your password down and keep it safe.
* Use a long password (four or more random words work well).
* Keep the key file off the computer you use every day, and never use a public key
  (such as a `.pub` file) as the key file: Fidelock refuses them for new wallets.
* Check your backup copies every few months (Settings → Backup → Check your backup copies,
  or `fidelock verify`). Fidelock reminds you after 6 months.
* Test with a small amount first.

## Cryptography

All primitives are implemented in this repository in both JavaScript and Python, tested
against official vectors (BIP32, BIP84, BIP143, RFC 6979, draft-irtf-cfrg-xchacha) and
cross-checked against OpenSSL. Signatures use RFC 6979 deterministic
nonces with low-S, and every signature is verified again before a transaction is broadcast.
Fidelock is not audited by a third party.

## Reporting a problem

Please open a private security advisory on GitHub
(Security → Report a vulnerability) rather than a public issue.
