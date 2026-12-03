<div align="center">

<img src="web/icon.svg" alt="Fidelock" width="112" height="112">

# Fidelock

**A self-custody Bitcoin wallet with a live wallet and a cold vault.**

Spend easily. Store safely. Depend on nothing but your own files.

Linux · macOS (Apple silicon) · Windows · Android

[Install](#install) · [Changelog](CHANGELOG.md) · [How it works](#how-it-works) · [Backups](#backups) · [Command line](#command-line) · [Security](SECURITY.md) · [File format](docs/FORMAT.md)

</div>

---

Fidelock keeps two kinds of bitcoin in one wallet:

* a **live wallet** for everyday coins you can send or receive at any moment, and
* a **cold vault** for savings, which can only be moved with **your password and a key file together**.

There is no account, no cloud, no tracking and no recovery service. Your wallet is a single
encrypted file that you copy to places you trust. The code has **zero third-party
dependencies**: no npm, no pip, no CDN. Every cryptographic building block is written in
this repository and checked against the official test vectors, so Fidelock keeps working
for as long as browsers and Python do.

## Highlights

| | |
|---|---|
| 🟠 **Live wallet** | Native SegWit (`bc1q…`) addresses, a fresh address for every payment, fee presets with a custom option, send-max, and **Speed up** or **Cancel** for a payment that is taking too long. |
| 🔵 **Cold vault** | A separate key that is double-locked: your password **and** a key file (a Fidelock key file, or a secret file that never changes such as an SSH *private* key; public keys are refused). Anyone can deposit; nothing leaves without both. It lives in the same wallet file on your computer, so it is a locked vault, not offline storage ([what that means](#what-the-vault-protects-against)). |
| 🗂 **One file, forever** | The wallet file never changes after it is created, so a copy you make today still works in ten years. |
| 🖥 **Everywhere** | A native desktop app and command line for Linux, a Mac app, and the same app in any modern browser for Windows and Android (installable to the home screen and works offline). |
| 🪶 **Lightweight** | About 170 KB for the whole app. No background service, no blockchain download. It starts in a second. |
| 📝 **Notes and export** | Add a private note to any payment ("rent", "bought from Sam"). Notes are encrypted on your device and never sent anywhere. Export your whole history as a spreadsheet file (CSV) for taxes. |
| ₿ **BTC everywhere** | Every amount is shown and entered in BTC, to 8 decimal places. |
| 🔒 **Private by design** | Nothing is sent anywhere except blockchain lookups (and the BTC price, for dollar values) to the server you choose (you can run your own). |

## Install

Fidelock comes in two forms. Both use the same wallet file, so you can move between them.

| | Linux | macOS (M1 and newer) | Windows · Android |
|---|---|---|---|
| **Desktop app** + command line | `./install.sh` | `./installmac.sh` | n/a |
| **Web app** (nothing installed) | `./run.sh` | `./runmac.sh` | open the hosted web app |

First get the code:

```bash
git clone https://github.com/narl3yyy-svg/Fidelock.git
cd Fidelock
```

### Desktop app: Linux

```bash
./install.sh
```

Installs Fidelock for your user only. It runs Fidelock's self-test on your machine first,
then adds **Fidelock** to your app menu and the `fidelock` command.

Fidelock opens in its **own native window**, built on Qt WebEngine from your Linux
distribution. If that is not installed yet, the installer offers to install the one small
package it needs (`python3-pyqt6.qtwebengine` on Ubuntu and Debian,
`python3-pyqt6-webengine` on Fedora, `python-pyqt6-webengine` on Arch) and asks for your
password. Say no and Fidelock opens in a private browser window instead. The wallet itself
needs nothing but `python3`.

The window only ever shows Fidelock: links open in your normal browser, it keeps no
history or cache, and saving a backup brings up a Save dialog so you can put the file
straight onto a USB stick.

### Desktop app: macOS (M1 and newer)

```bash
./installmac.sh
```

Uses the Python that comes with Apple's Command Line Tools (macOS offers to install them if
needed). Adds **Fidelock.app** to `~/Applications`, so it appears in Launchpad and
Spotlight.

To remove the desktop app: `./uninstall.sh`. It removes the program and keeps your wallet.

### Web app: run it with nothing installed

```bash
./run.sh        # Linux
./runmac.sh     # macOS
```

Starts the web app on this computer and opens it in your browser at
`http://127.0.0.1:47210`. Nothing is installed. Your wallet is kept **in that browser, at that
exact address**, so use the same browser each time. Press `Ctrl+C` in the terminal to stop
it; the wallet stays saved.

### Web app: Windows, Android, and any browser

Open the web app from wherever it is hosted (see [Hosting the web app](docs/HOSTING.md)), then:

* **Android (Chrome):** menu ⋮ → *Add to Home screen*. It opens like an app and works offline.
* **Windows (Edge or Chrome):** the install icon in the address bar → *Install*.

The web app keeps your wallet **only in that browser on that device**. Nothing is uploaded.
Save your wallet file and key file to other places as soon as you create the wallet.

## How it works

```
                        password                         password + key file
                           │                                      │
   ┌───────────────────────▼─────────────┐    ┌──────────────────▼────────────────┐
   │ LIVE WALLET                         │    │ COLD VAULT                        │
   │ receive · send · spend any time     │───▶│ receive any time                  │
   │                                     │◀───│ moving out needs BOTH secrets     │
   └─────────────────────────────────────┘    └───────────────────────────────────┘
```

* The live wallet and the vault are **two independent keys** stored in one wallet file. Each
  is encrypted on its own with XChaCha20-Poly1305.
* The vault's *public* key sits inside the live section, so Fidelock can show the vault's
  balance and give you deposit addresses without the key file.
* You choose **one strong password**. It opens the live wallet. To move coins out of the
  vault, Fidelock needs that password **and** the key file at the same moment: the key
  that decrypts the vault is derived from both. Without the key file, even the correct
  password cannot open it, and the reverse is also true.
* The key file must be secret. Fidelock refuses public keys (such as `.pub` files), because
  public keys are meant to be shared.
* Keep the key file on a USB stick in a drawer. Then a thief who gets your laptop **and**
  your password still cannot touch your savings.

### What the vault protects against

The vault is **not** offline ("air-gapped") storage. Its encrypted key lives in your wallet
file, and when you move coins out, it is decrypted on the computer you are using.

| | Vault keeps your savings safe? |
|---|---|
| Someone copies your wallet file | ✅ Yes: it needs your password **and** the key file |
| Someone learns your password | ✅ Yes: it still needs the key file |
| Your laptop is stolen, key file is elsewhere | ✅ Yes |
| Malware controls your computer while you move coins out of the vault on it | ❌ No |
| Malware controls your everyday computer, and you sign on an [offline computer](#offline-signing) | ✅ Yes: the key file never touches the infected computer, and any change to the payment shows on the offline screen |

So keep the key file off the computer, and move coins out of the vault rarely. For larger
savings, use offline signing.

### Offline signing

You can sign cold vault payments on a computer that is **never connected to the internet**
(an old laptop with networking turned off is enough). Your key file then never touches an
online computer.

1. **Everyday computer:** Send or Move from the cold vault, and on the review screen choose
   *Sign on an offline computer instead*. Fidelock saves an unsigned payment file
   (`fidelock-unsigned-….psbt`). It cannot move coins on its own. Copy it to a USB stick.
2. **Offline computer** (Fidelock installed, with a copy of your wallet file): Settings →
   Offline signing → *Sign a payment file*. Fidelock shows where every coin goes, checks
   that change really comes back to your vault, and signs with your password and key file.
   It saves `fidelock-signed-….psbt`.
3. **Everyday computer:** Settings → Offline signing → *Send a signed payment file*.
   Fidelock checks every signature and sends it.

Command line: `fidelock move to-live 0.01 --offline unsigned.psbt` (or `send … --from vault
--offline …`), then `fidelock sign unsigned.psbt --keyfile …` on the offline computer, then
`fidelock broadcast signed.psbt`. Payment files are standard PSBTs (BIP174).

## Backups

There is **no recovery phrase**. Your files and your password are the only way back in.
That makes backups the most important thing you do:

1. **Wallet file** (`fidelock-wallet-….fidelock`): copy it to **at least two places**, for
   example two USB sticks kept in different rooms, an external drive, or another computer.
   It is encrypted, so a copy on a USB stick is safe if the stick is lost.
2. **Key file** (`fidelock-vault.fidekey`): copy it to **at least two places**, *kept apart
   from the wallet file*.
3. **Password:** write it down and store it somewhere safe and separate.

The wallet file never changes, so your copies never go out of date. To check that a copy
still works:

* **App:** Settings → Backup → *Check your backup copies*. It checks copies of the wallet
  file and, with your password, copies of the key file. If you have not checked for 6
  months, the home screen reminds you.
* **Command line:** `fidelock verify /media/usb/fidelock-wallet.fidelock --keyfile /media/usb2/fidelock-vault.fidekey`

The command line can also make the copies for you and check each one byte for byte:

```bash
fidelock backup /media/usb1 /media/usb2
```

## Command line

```bash
fidelock create                        # new wallet (asks for a password, writes a key file)
fidelock backup /media/usb1 /media/usb2
fidelock balance
fidelock receive                       # live wallet address
fidelock receive --vault               # cold vault address
fidelock send bc1q… 0.0005             # amounts are in BTC, or max
fidelock send bc1q… max --fee fast     # speed: fast, normal (default) or slow
fidelock move to-vault 0.01            # live → vault
fidelock move to-live 0.002 --keyfile /media/usb/fidelock-vault.fidekey
fidelock history
fidelock history --csv history.csv     # every payment, for a spreadsheet
fidelock note 6bc46285 rent for December   # private note (encrypted, only on this computer)
fidelock speedup 6bc46285              # pay a higher fee on a pending payment (id from history)
fidelock cancel 6bc46285               # cancel a pending payment and get the coins back
fidelock move to-live 0.01 --offline /media/usb/unsigned.psbt   # sign on an offline computer…
fidelock sign /media/usb/unsigned.psbt --keyfile /media/usb2/fidelock-vault.fidekey  # …there…
fidelock broadcast /media/usb/signed.psbt                         # …and send it back here
fidelock server https://my-node.local:3002/api   # use your own Esplora / mempool server
fidelock gui                           # open the desktop app (--browser for a browser window)
```

The desktop app and the command line share the same wallet file, so you can use both.
Every payment shows a summary and asks you to confirm.

## Privacy and servers

Fidelock looks up balances through an [Esplora](https://github.com/Blockstream/esplora) API.
By default it uses `mempool.space`, falling back to `blockstream.info`. Those servers can see
which addresses you look up. For full privacy, run your own `mempool` or `electrs` server and
set it under Settings → *Blockchain server* or with `fidelock server <url>`.

## Testing

```bash
tests/run_all.sh
```

Runs the JavaScript and Python test suites (official BIP32, BIP84, BIP143, BIP174, RFC 6979
and XChaCha20-Poly1305 vectors, plus cross-checks against
OpenSSL), the whole wallet against a simulated blockchain, and both directions of
wallet-file and payment-file compatibility between the web app and the command line. Needs `node` and
`python3`. Only the tests use Node; the app itself never does.

## Project layout

```
web/              the app (HTML, CSS, JavaScript modules), shared by the web and desktop apps
  js/core/        wallet core: crypto, keys, transactions, wallet file, QR
fidelock/         Python: command line, desktop app, native window, wallet core
tests/            test suites and official test vectors
docs/FORMAT.md    complete wallet-file specification
docs/HOSTING.md   hosting the web app (for example on narl3y.bid)
install.sh        desktop app for Linux        run.sh      web app for Linux
installmac.sh     desktop app for macOS        runmac.sh   web app for macOS
uninstall.sh      removes the desktop app (keeps your wallet)
CHANGELOG.md      what changed in each version
```

## License

GPL-3.0. See [LICENSE](LICENSE).

> Fidelock is provided as is, without warranty. Test with a small amount first, keep
> backups, and never share your wallet file, key file and passwords together.
