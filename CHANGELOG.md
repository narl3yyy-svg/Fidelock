# Changelog

## 1.3.0

* **Private payment notes.** Add a note when you send ("rent", "bought from Sam"), or later:
  tap any payment in Activity, type a note and save. Notes show in Activity, follow a
  payment when you speed it up or cancel it, and are kept when you sign offline. They are
  encrypted with your wallet's key, stored only on this device, and never sent anywhere.
* **Payment details for every payment.** Tapping a confirmed payment now opens its details
  (amount, fee, date, transaction ID, note) instead of going straight to the explorer.
* **Export your history (CSV).** Settings → History → *Export history (CSV)*: date, type,
  account, amount, fee, change in the wallet, transaction ID and note, for taxes or a
  spreadsheet. Notes that look like spreadsheet formulas are exported as plain text.
* **Complete history.** Servers send each address's newest 25 transactions; Fidelock now
  fetches older ones too (up to 1,000 per address), so history and export are complete.
* **Command line:** `fidelock note <id> <text>`, `fidelock history --csv FILE`, and notes in
  `fidelock history`. The app and the command line share the same notes and write
  identical CSV files.

## 1.2.1

Speed, memory and stability. No change to wallet files or payments.

* **Balance shows twice as fast after unlocking** (about 3.5 instead of 6.5 seconds with a
  typical wallet): a quick first pass shows your balance, then the full check of every
  address finishes in the background while the refresh icon spins.
* **Less memory:** about 80 MB less for the desktop app (roughly 350 → 270 MB in total).
  Key derivation was creating large amounts of short-lived data; elliptic-curve
  multiplication now uses a precomputed table (2–5 times faster), SHA-512 no longer uses
  big numbers (4 times faster key derivation), and stored transactions keep only the
  fields Fidelock uses. Signing is about twice as fast.
* Fixed: a quick refresh (every 90 seconds, and after sending) could leave out coins on an
  address that came after a run of unused addresses until the next full refresh.
* Fixed: locking during a refresh and unlocking right away could leave the balance
  loading for up to 90 seconds.
* Fixed: closing the QR scanner while the camera was still starting left the camera on.
* Desktop app: a connection that stalls is closed after 15 seconds instead of holding a
  thread. Command line: oversized server answers are refused instead of read into memory.
* A 40-cycle soak test (refreshes, every sheet, lock/unlock) showed no memory growth.

## 1.2.0

* **Offline (air-gapped) signing for the cold vault.** On the review screen of a vault
  payment, choose *Sign on an offline computer instead*: Fidelock saves an unsigned payment
  file. On a computer that is never online, Settings → Offline signing → *Sign a payment
  file* shows where every coin goes, checks that change really comes back to your vault,
  and signs with your password and key file. Back on your everyday computer, *Send a signed
  payment file* checks every signature and sends it. Your key file never touches an online
  computer. Works for sends, moves to the live wallet, speed-ups and cancels.
* Payment files are standard PSBTs (BIP174), checked against the official BIP174 test
  vectors, and the web app and the command line read and write exactly the same bytes.
* **Command line:** `--offline FILE` on `send`, `move`, `speedup` and `cancel`, and the new
  `fidelock sign` (needs no network) and `fidelock broadcast`.

## 1.1.0

* **Check your backup copies.** Settings → Backup → *Check your backup copies* checks a copy
  of your wallet file and, with your password, a copy of your key file, and remembers when
  you last did. If you have not checked for 6 months, the home screen reminds you. On the
  command line, `fidelock verify` records the check too, and `fidelock balance` reminds you.
* **Protection against swapped addresses.** Some malware replaces a copied Bitcoin address
  with its own. The review screen now shows the address in groups with its start and end
  highlighted, and for payments of 0.001 BTC or more asks you to type the address's last 4
  characters from where you got it. A mismatch stops the payment. The command line asks
  the same (skipped with `--yes`).
* **Plain words about the cold vault.** The app, README and SECURITY.md now say clearly what
  the vault protects against (a stolen wallet file, password or laptop) and what it does
  not (malware on your computer while you move coins out): it is a locked vault on your
  computer, not offline storage.

## 1.0.9

* **Speed up or cancel a pending payment.** Tap a pending payment in Activity. **Speed up**
  sends the same payment again with a higher fee so it confirms sooner; **Cancel** sends
  the coins back to your wallet instead (it works only if the payment has not confirmed
  yet). The extra fee comes from your change, or from another coin if needed, and the
  review screen shows the old fee, the new fee and the extra cost before you confirm.
  Moves between your accounts can be sped up too; vault payments need your password and
  key file as usual.
* **Command line:** `fidelock speedup <id>` and `fidelock cancel <id>`, using the id from
  `fidelock history` (the first 8 characters are enough).
* Activity shows a cancelled payment as "Payment cancelled" while its coins come back.
* Fixed: a payment replaced from another device could keep showing in Activity next to
  its replacement. Addresses with pending payments are now always checked again.

## 1.0.8

* **Fees match mempool.space.** Fast, Normal and Slow now use mempool.space's own
  recommendation, the same High, Medium and Low priority numbers its website shows,
  including rates below 1 sat/vB (the network's minimum is now 0.1). Normal is about
  30 minutes and Slow about 1 hour. Other servers fall back to their fee estimates.
* **Clearer custom fee rate.** Under Speed → Advanced, the box shows the rates the network
  needs right now instead of a made-up example. As you type a rate (decimals such as 0.5
  work), Fidelock shows its approximate cost in dollars and how long it should take, and
  warns if it is below 0.1 or more than Fast needs. If you open Send before the rates
  have loaded, they fill in by themselves.
* **Command line:** `--fee` takes decimal rates such as `0.5`, checks the range, and warns
  when a rate is far more than fast needs.

## 1.0.7

* **Dollar values on the home screen.** Your total balance and each account (live wallet
  and cold vault) now show their value in US dollars, with the current price and where it
  came from. The price refreshes with your balance.
* **More dependable price.** If your blockchain server does not offer a price,
  Fidelock asks Coinbase, then Kraken. The price is for display only: payments are always
  made in BTC. Turn dollars off under Settings → Display.
* **Simpler fees.** Choose Fast (about 10 minutes), Normal (about 1 hour) or Slow (about
  1 day), each with its approximate cost. The fee rate in sat/vB moved to an Advanced
  option. The exact fee is shown before you send.
* **Command line:** `fidelock balance` and the payment summary show dollar values too.
* Activity rows are no longer underlined like links.
* Fixed: using your own blockchain server on this computer (`http://127.0.0.1:…`) was
  blocked by the app's security policy.

## 1.0.6

* **Easier amounts.** The amount box in Send and Move always accepts typing. **Max** now fills
  in the actual maximum you can send after the network fee (and updates it when you change
  the fee or account); typing a different amount simply replaces it.
* **Dollar values.** While you type an amount, Fidelock shows what it is worth in US
  dollars, and the review screen shows the amount, fee and total in dollars too. The price
  comes from the blockchain server you already use (mempool.space publishes it); with a
  server that does not, no dollar values are shown. Amounts are still entered in BTC.

## 1.0.5

* **Payment links.** The web app can be opened with a payment request after the `#` in its
  address, for example `…/#bitcoin:bc1q…?amount=0.001`. After you unlock, Send opens with
  the address (and amount) filled in, marked as coming from a link, and nothing is sent
  until you review and confirm it. The part after `#` stays in your browser and never
  reaches a server.
* **Opens bitcoin: links.** When the web app is installed (Chrome or Edge), it can be chosen
  to open `bitcoin:` payment links from other sites.

## 1.0.4

* **Lightning removed.** Fidelock is now on-chain Bitcoin only: a live wallet and a cold
  vault. This keeps the app smaller and simpler, and means it needs no Lightning node or
  connection to any outside service except the blockchain server you choose.
* Removed the code that only Lightning used (Nostr messaging and its encryption), so
  less code ships and less needs to be trusted.
* The `fidelock lightning` commands are gone; `fidelock send` takes a Bitcoin address.

## 1.0.3

* **One password.** New wallets use one strong password for everything: it opens the live
  wallet, and together with the key file it opens the cold vault. (Wallets made earlier
  with a separate vault password keep working with it.)
* **Public keys are refused as key files.** A public key (such as a `.pub` SSH key) is
  meant to be shared, so it cannot protect a vault. New wallets need a Fidelock key file
  or a secret file such as a private key.
* **Bitcoin only:** the Testnet4 and Signet practice networks are no longer offered when
  creating a wallet.
* **Amounts in BTC only**, everywhere (app and command line). The sats option is gone.
* **Opening a wallet shows only `.fidelock` files** in the file picker.
* **Lightning setup guide:** step-by-step instructions in Settings → Lightning, and
  [docs/LIGHTNING.md](docs/LIGHTNING.md) for a secure setup with your own node and a budget.

## 1.0.2

* Fixed: the native window could show only a black screen with some graphics drivers
  (for example NVIDIA on Wayland). It now renders without the GPU, which works everywhere.
  Set `FIDELOCK_GPU=1` to use the GPU anyway.
* The scrollbar follows the light or dark theme.

## 1.0.1

* **Native desktop window on Linux.** `./install.sh` now gives Fidelock its own app
  window (Qt WebEngine from your distribution) instead of a browser tab. The installer
  offers to install the one package it needs. The window only shows Fidelock, keeps no
  history or cache, opens links in your normal browser, and saves backups through a Save
  dialog. Without it, Fidelock falls back to a private browser window.
* **Web app with nothing installed:** `./run.sh` (Linux) and `./runmac.sh` (macOS) serve
  the web app on this computer at `http://127.0.0.1:47210` and open it in your browser. The
  installers are now only for the desktop app.
* The app now says which one you are using: *Web app · saved only in this browser*, or
  *Desktop app · saved in your Fidelock folder*.
* `fidelock gui --browser` opens a browser window instead of the native window.
* More Chromium-based browsers are recognised for the browser window (Helium, Thorium,
  Ungoogled Chromium, Opera).

## 1.0.0

* First release: live wallet, cold vault (vault password + key file), Lightning through
  Nostr Wallet Connect, web app, desktop app and command line for Linux and macOS.
