# Setting up Lightning safely

Fidelock does not run a Lightning node itself: a node has to stay online around the clock,
and a lightweight wallet cannot. Instead, Fidelock connects to a Lightning node **you own**
through **Nostr Wallet Connect** (NWC). Fidelock then shows your Lightning balance, pays
invoices and Lightning addresses, and creates invoices, while your node does the routing.

## The safe setup in one picture

```
  Cold vault        long-term savings         (password + key file)
  Live wallet       on-chain spending money   (password)
  Lightning         small, everyday amounts   (your own node, limited by a budget)
```

Keep only what you would carry in a physical wallet on Lightning. Savings belong in the
cold vault.

## Recommended: Alby Hub (self-custodial, open source)

[Alby Hub](https://github.com/getAlby/hub) runs your own Lightning node on your own
computer. You hold the keys, and it can give each app its own connection with its own
spending budget.

1. **Install Alby Hub** on a computer that stays on as much as possible. Alby Hub has a
   desktop app for Linux, macOS and Windows, and runs on home servers (Umbrel, Start9,
   myNode) and with Docker. See the
   [Alby Hub guide](https://guides.getalby.com/user-guide/alby-account-and-browser-extension/alby-hub/getting-started).
   Payments only work while it is running.
2. **Back up Alby Hub itself.** During setup it shows its own recovery phrase and asks for
   an unlock password. Write the phrase on paper and keep it safe. This is separate from
   your Fidelock files.
3. **Open a channel.** Alby Hub guides you through getting your first channel, which gives
   you room to send and receive. This costs a small fee.
4. **Create a connection just for Fidelock.** In Alby Hub, go to **App Connections** and add
   a new connection named *Fidelock*:
   * give it a **budget** (for example a monthly limit equal to what you are happy to
     spend from Lightning in a month),
   * allow only what Fidelock needs: *send payments*, *create invoices*, *read balance*,
     *read transaction history*,
   * leave out anything else (such as signing messages).
5. **Copy the connection link.** It starts with `nostr+walletconnect://`.
6. **Paste it into Fidelock:** Settings → Lightning → paste → **Connect**. Fidelock checks
   the connection by reading your balance.

## Keeping it secure

* **The connection link is a secret.** It can spend up to the budget you set. Paste it
  only into Fidelock, never into a chat, email or website. Fidelock stores it encrypted
  with your wallet password, and it is never written into your wallet file or backups.
* **If you think it leaked**, delete the *Fidelock* connection in Alby Hub at once (that
  stops it working everywhere), then create a new one and connect again.
* **Budgets are your safety net.** Even if someone got the link, they could never spend
  more than the budget.
* **Keep the Lightning balance small** and move larger amounts to your cold vault.
* **Your node has to be online** to pay or receive. If it is off, Fidelock shows
  *Not reachable*. Your on-chain wallet and vault keep working regardless.

## Other wallets that work

Any Lightning wallet or node that offers Nostr Wallet Connect works the same way: create a
connection with a budget, copy the `nostr+walletconnect://` link, paste it into Fidelock.
Examples: Zeus (mobile, with its own node), LNbits, and Core Lightning or LND through
Alby Hub. Prefer ones where **you** hold the keys.

## Using it from the command line

```bash
fidelock lightning connect          # paste the link when asked (hidden)
fidelock lightning balance
fidelock lightning invoice 0.0001 "coffee"
fidelock send lnbc1...              # pay an invoice
fidelock send name@example.com 0.00002
fidelock lightning disconnect
```
