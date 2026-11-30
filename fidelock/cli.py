"""Fidelock command line."""

import argparse
import getpass
import os
import sys
import time

from . import __version__
from .encoding import get_network, is_valid_address
from .esplora import Esplora
from .engine import Engine
from .lightning import NwcClient, decode_invoice, looks_like_invoice, looks_like_lightning_address, invoice_from_lightning_address, parse_nwc_uri
from .store import wallet_path, read_text, atomic_write, set_aside, load_prefs, save_prefs, copy_verified, data_dir
from .walletfile import (create_wallet, parse_wallet_file, serialize_wallet_file, unlock_live, make_keyfile,
                         keyfile_material, new_keyfile_material, seal_prefs, open_prefs, WrongSecretError, MIN_PASSWORD)

USE_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def c(text, code):
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text


def bold(t): return c(t, "1")
def dim(t): return c(t, "2")
def green(t): return c(t, "32")
def red(t): return c(t, "31")
def orange(t): return c(t, "33")
def blue(t): return c(t, "34")


class Fail(Exception):
    pass


def sats(n, sign=False):
    """Formats a whole number of sats as BTC (Fidelock shows all amounts in BTC)."""
    v = abs(n)
    s = f"{v // 100_000_000}.{v % 100_000_000:08d} BTC"
    return ("-" if n < 0 else "+" if sign and n > 0 else "") + s


def parse_amount(text):
    """Amounts are in BTC: 0.0005, 0.0005btc, or max. Returns sats, or None for max."""
    t = text.strip().lower().replace(",", "").replace("_", "").replace(" ", "")
    if t == "max":
        return None
    if t.endswith("btc"):
        t = t[:-3]
    whole, dot, frac = t.partition(".")
    if not t or t == "." or not (whole or frac) or not (whole.isdigit() or whole == "") or not (frac.isdigit() or frac == "") or len(frac) > 8:
        raise Fail("Write amounts in BTC with up to 8 decimal places, for example 0.0005, or write max.")
    v = int(whole or "0") * 100_000_000 + int(frac.ljust(8, "0") or "0")
    if v <= 0:
        raise Fail("The amount must be above zero.")
    if v > 21_000_000 * 100_000_000:
        raise Fail("That is more bitcoin than exists.")
    return v


def ask_password(prompt, confirm=False, check_length=False):
    while True:
        pw = getpass.getpass(prompt)
        if check_length and len(pw) < MIN_PASSWORD:
            print(red(f"Use at least {MIN_PASSWORD} characters."))
            continue
        if confirm and getpass.getpass("Repeat: ") != pw:
            print(red("The passwords do not match. Try again."))
            continue
        return pw


def confirm(question):
    if not sys.stdin.isatty():
        raise Fail("Confirmation needed. Run this in a terminal, or add --yes.")
    return input(f"{question} Type yes to continue: ").strip().lower() == "yes"


# ---------- context ----------
class Ctx:
    def __init__(self, args):
        self.args = args
        self.path = os.path.abspath(args.wallet) if args.wallet else wallet_path()
        self._file = None
        self.live = None
        self.prefs = load_prefs()

    @property
    def file(self):
        if self._file is None:
            text = read_text(self.path)
            if text is None:
                raise Fail(f"No wallet found at {self.path}. Run 'fidelock create' or 'fidelock import FILE'.")
            self._file = parse_wallet_file(text)
        return self._file

    def unlock(self):
        if self.live is None:
            for attempt in range(3):
                try:
                    self.live = unlock_live(self.file, getpass.getpass("Wallet password: "))
                    break
                except WrongSecretError as e:
                    print(red(str(e)))
            else:
                raise Fail("Too many wrong passwords.")
        return self.live

    def servers(self):
        custom = self.prefs["settings"].get("servers")
        return custom or get_network(self.file["network"])["servers"]

    def engine(self, sync=True):
        live = self.unlock()
        eng = Engine(live.net, live.live_seed, live.vault_pub, Esplora(self.servers()))
        if sync:
            print(dim("Checking the blockchain…"), file=sys.stderr)
            eng.sync()
        return eng

    def secret(self):
        live = self.unlock()
        box = self.prefs.get("secret")
        if not box:
            return {}
        try:
            return open_prefs(live.live_key, self.file, box)
        except Exception:
            return {}

    def save_secret(self, obj):
        self.prefs["secret"] = seal_prefs(self.unlock().live_key, self.file, obj)
        save_prefs(self.prefs)

    def nwc(self):
        uri = self.secret().get("nwc")
        if not uri:
            raise Fail("No Lightning wallet connected. Run: fidelock lightning connect")
        return NwcClient(uri)

    def fee_rate(self, eng):
        f = self.args.fee
        if f and f.isdigit():
            return int(f)
        rates = eng.esplora.fee_rates()
        return rates.get(f or "normal") or rates["normal"]


def read_keyfile(path):
    if not path:
        path = input("Path to your key file: ").strip()
    path = os.path.expanduser(path)
    try:
        with open(path, "rb") as fh:
            return keyfile_material(fh.read())
    except OSError as e:
        raise Fail(f"Cannot read the key file: {e.strerror}")


# ---------- commands ----------
def cmd_create(ctx, a):
    if os.path.exists(ctx.path):
        raise Fail(f"A wallet already exists at {ctx.path}. Use --wallet to create another one elsewhere.")
    net = get_network("mainnet")
    print(bold("Create a Fidelock wallet"))
    print("There is no recovery phrase. Your wallet file, key file and password are the only way in.")
    print("The password opens the live wallet; the password plus the key file opens the cold vault.\n")
    if a.keyfile:
        path = os.path.expanduser(a.keyfile)
        try:
            with open(path, "rb") as fh:
                material = new_keyfile_material(fh.read(), os.path.basename(path))
        except OSError as e:
            raise Fail(f"Cannot read the key file: {e.strerror}")
    pw = ask_password("Wallet password: ", confirm=True, check_length=True)
    if a.keyfile:
        print(f"Using {a.keyfile} as the vault key file. It must never change.")
    else:
        kpath = os.path.abspath(os.path.expanduser(a.new_keyfile or "fidelock-vault.fidekey"))
        if os.path.exists(kpath):
            raise Fail(f"{kpath} already exists. Choose another path with --new-keyfile.")
        text, material = make_keyfile()
        fd = os.open(kpath, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
        print(green(f"Key file written to {kpath}"))
    print(dim("Creating wallet…"))
    f = create_wallet(net["name"], pw, pw, material)
    atomic_write(ctx.path, serialize_wallet_file(f))
    print(green(f"Wallet saved to {ctx.path}"))
    print("\n" + bold("Back it up now:"))
    print("  fidelock backup /media/usb1 /media/usb2     copies the wallet file and checks each copy")
    print("  Copy the key file to two places too, apart from the wallet file (for example two USB sticks).")


def cmd_import(ctx, a):
    text = read_text(os.path.expanduser(a.file))
    if text is None:
        raise Fail(f"Cannot read {a.file}")
    f = parse_wallet_file(text)
    unlock_live(f, getpass.getpass("Wallet password: "))
    if os.path.exists(ctx.path):
        if read_text(ctx.path) == text:
            print("This wallet is already in use here.")
            return
        if not a.yes and not confirm(f"Replace the wallet at {ctx.path}? The old file is kept as a backup."):
            return
        set_aside(ctx.path, "replaced")
    atomic_write(ctx.path, serialize_wallet_file(f))
    print(green(f"Wallet imported to {ctx.path}"))


def cmd_info(ctx, a):
    f = ctx.file
    net = get_network(f["network"])
    print(f"{bold('Wallet')}    {ctx.path}")
    print(f"Network   {net['label']}")
    print(f"ID        {f['id']}")
    print(f"Created   {time.strftime('%Y-%m-%d', time.localtime(f['created']))}")
    print(f"Key file  id {f['vault']['keyfile']}")
    print(f"Servers   {', '.join(ctx.servers())}")
    print(f"Data      {data_dir()}")


def cmd_balance(ctx, a):
    eng = ctx.engine()
    lines = [("Live wallet", eng.live, orange), ("Cold vault", eng.vault, blue)]
    total = eng.live.total + eng.vault.total
    for name, acct, col in lines:
        extra = f"  {dim(sats(acct.pending, True) + ' pending')}" if acct.pending else ""
        print(f"{col(name.ljust(12))} {sats(acct.total):>22}{extra}")
    ln = None
    if ctx.secret().get("nwc"):
        try:
            ln = ctx.nwc().get_balance()
            print(f"{c('Lightning'.ljust(12), '35')} {sats(ln):>22}")
        except Exception as e:
            print(f"{c('Lightning'.ljust(12), '35')} {red('not reachable: ' + str(e))}")
    print(bold(f"{'Total'.ljust(12)} {sats(total + (ln or 0)):>22}"))


def cmd_receive(ctx, a):
    eng = ctx.engine()
    acct = eng.vault if a.vault else eng.live
    print(("Cold vault" if a.vault else "Live wallet") + " address:")
    print(bold(acct.receive_address()))
    if a.vault:
        print(dim("Anyone can send here. Moving coins out needs your wallet password and key file."))


def _review_and_send(ctx, eng, plan, keyfile_path=None):
    to = {"live": "your live wallet", "vault": "your cold vault"}.get(plan["to"], plan["recipient"]["address"])
    rate = -(-plan["fee"] // plan["vsize"])
    print()
    print(f"  From    {'Cold vault' if plan['from'] == 'vault' else 'Live wallet'}")
    print(f"  To      {to}")
    print(f"  Amount  {sats(plan['amount'])}")
    print(f"  Fee     {sats(plan['fee'])} ({rate} sat/vB)")
    print(f"  Total   {bold(sats(plan['amount'] + plan['fee']))}")
    if plan["fee"] > plan["amount"] * 0.1:
        print(orange(f"  The fee is {round(plan['fee'] / plan['amount'] * 100)}% of the amount."))
    if rate > 150:
        print(orange(f"  {rate} sat/vB is unusually high. Use --fee to pick a lower rate."))
    print()
    if not ctx.args.yes and not confirm("Send this transaction?"):
        print("Cancelled. Nothing was sent.")
        return
    if plan["from"] == "vault":
        material = read_keyfile(keyfile_path)
        signed = eng.sign_vault(plan, ctx.file, ctx.live, getpass.getpass("Wallet password (or the separate vault password of a pre-1.0.3 wallet): "), material)
    else:
        signed = eng.sign_live(plan)
    eng.broadcast(signed)
    net = get_network(ctx.file["network"])
    print(green("Sent. ") + f"Transaction {signed['txid']}")
    print(dim(f"{net['explorer']}/tx/{signed['txid']}"))


def cmd_send(ctx, a):
    dest = a.destination.strip()
    if looks_like_invoice(dest) or looks_like_lightning_address(dest) or a.lightning:
        return lightning_pay(ctx, dest, a.amount)
    amount = parse_amount(a.amount) if a.amount else None
    if a.amount is None:
        raise Fail("Give an amount in BTC, for example 0.0005, or max.")
    eng = ctx.engine()
    if not is_valid_address(dest, eng.net):
        raise Fail(f"This is not a valid {get_network(ctx.file['network'])['label']} address.")
    plan = eng.plan(a.source, dest, amount or 0, ctx.fee_rate(eng), send_max=amount is None)
    _review_and_send(ctx, eng, plan, a.keyfile)


def cmd_move(ctx, a):
    amount = parse_amount(a.amount)
    eng = ctx.engine()
    frm, to = ("live", "vault") if a.direction == "to-vault" else ("vault", "live")
    plan = eng.plan(frm, to, amount or 0, ctx.fee_rate(eng), send_max=amount is None)
    _review_and_send(ctx, eng, plan, a.keyfile)


def cmd_history(ctx, a):
    eng = ctx.engine()
    if not eng.history:
        print("No activity yet.")
    labels = {"to-vault": "Moved to vault", "to-live": "Moved to live", "received": "Received", "sent": "Sent"}
    for t in eng.history[: a.limit]:
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(t["time"])) if t["confirmed"] else orange("pending         ")
        amt = abs(t["vault"]) if t["kind"] == "to-vault" else abs(t["live"]) if t["kind"] == "to-live" else t["live"] + t["vault"]
        shown = sats(amt) if t["kind"].startswith("to-") else sats(amt, True)
        print(f"{when}  {labels[t['kind']]:<15} {(green(shown) if amt > 0 and not t['kind'].startswith('to-') else shown):>22}  {dim(t['txid'][:16] + '…')}")


def cmd_backup(ctx, a):
    src = ctx.path
    ctx.file  # validates
    for d in a.destinations:
        d = os.path.expanduser(d)
        if not os.path.exists(d) and not os.path.isdir(os.path.dirname(os.path.abspath(d)) or "."):
            raise Fail(f"{d} does not exist.")
        out = copy_verified(src, d if os.path.isdir(d) else d)
        print(green("✓ ") + out)
    print(dim("Copy your key file to two places as well, kept apart from the wallet file."))


def cmd_verify(ctx, a):
    text = read_text(os.path.expanduser(a.file))
    if text is None:
        raise Fail(f"Cannot read {a.file}")
    f = parse_wallet_file(text)
    print(f"Wallet file OK: id {f['id']}, {get_network(f['network'])['label']}")
    live = unlock_live(f, getpass.getpass("Wallet password (to check it opens): "))
    print(green("✓ Wallet password opens the live wallet"))
    if a.keyfile:
        from .walletfile import unlock_vault
        unlock_vault(f, live, getpass.getpass("Password for the vault (your wallet password, or a pre-1.0.3 vault password): "), read_keyfile(a.keyfile))
        print(green("✓ Password and key file open the cold vault"))
    if os.path.exists(ctx.path) and read_text(ctx.path) == text:
        print(green("✓ Identical to the wallet in use"))


def cmd_keyfile(ctx, a):
    path = os.path.abspath(os.path.expanduser(a.path))
    text, material = make_keyfile()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(text)
    print(green(f"Key file written to {path}"))


def cmd_server(ctx, a):
    s = ctx.prefs["settings"]
    if a.default:
        s.pop("servers", None)
    elif a.urls:
        for u in a.urls:
            if not (u.startswith("https://") or u.startswith("http://127.0.0.1") or u.startswith("http://localhost")):
                raise Fail("Use https:// addresses (http:// only for this computer).")
        s["servers"] = a.urls
    save_prefs(ctx.prefs)
    print("Blockchain servers: " + ", ".join(ctx.servers()))


# ---------- lightning ----------
def lightning_pay(ctx, dest, amount_text):
    client = ctx.nwc()
    dest = dest.strip()
    if dest.lower().startswith("lightning:"):
        dest = dest[10:]
    amount = None
    if looks_like_lightning_address(dest):
        amount = parse_amount(amount_text or "")
        if amount is None:
            raise Fail("Give an amount in BTC for a Lightning address, for example 0.00002.")
        invoice = invoice_from_lightning_address(dest, amount)
    else:
        invoice = dest
    inv = decode_invoice(invoice)
    if (inv["network"] == "mainnet") != (ctx.file["network"] == "mainnet"):
        raise Fail("This invoice is for a different Bitcoin network.")
    if inv["expired"]:
        raise Fail("This invoice has expired. Ask for a new one.")
    pay_amount = None
    if inv["amount_sats"] is None:
        if not amount_text:
            raise Fail("This invoice has no amount. Add one in BTC, for example: fidelock send <invoice> 0.00001")
        pay_amount = parse_amount(amount_text)
        shown = pay_amount
    else:
        shown = inv["amount_sats"]
    print(f"\n  Lightning payment {bold(sats(shown))}")
    if inv["description"]:
        print(f"  Note    {inv['description']}")
    print(f"  To      {dest if looks_like_lightning_address(dest) else (inv['payee'] or 'invoice')[:20] + '…'}\n")
    if not ctx.args.yes and not confirm("Pay this invoice?"):
        print("Cancelled. Nothing was paid.")
        return
    r = client.pay_invoice(invoice, pay_amount)
    print(green("Paid.") + (f" Fee {sats(-(-int(r.get('fees_paid', 0)) // 1000))}" if r.get("fees_paid") else ""))


def cmd_lightning(ctx, a):
    if a.action == "connect":
        uri = a.value or getpass.getpass("Paste the nostr+walletconnect:// link (hidden): ")
        parse_nwc_uri(uri)
        bal = NwcClient(uri).get_balance()
        s = ctx.secret()
        s["nwc"] = uri.strip()
        ctx.save_secret(s)
        print(green(f"Lightning connected. Balance {sats(bal)}"))
    elif a.action == "disconnect":
        s = ctx.secret()
        s.pop("nwc", None)
        ctx.save_secret(s)
        print("Lightning disconnected.")
    elif a.action == "balance":
        print(sats(ctx.nwc().get_balance()))
    elif a.action == "invoice":
        if not a.value:
            raise Fail("Give an amount in BTC: fidelock lightning invoice 0.0001 'coffee'")
        amount = parse_amount(a.value)
        r = ctx.nwc().make_invoice(amount, a.extra or "")
        print(bold(r["invoice"]))
    elif a.action == "pay":
        if not a.value:
            raise Fail("Give an invoice or Lightning address.")
        lightning_pay(ctx, a.value, a.extra)
    elif a.action == "history":
        for t in ctx.nwc().list_transactions(20):
            amt = int(t.get("amount", 0)) // 1000
            when = time.strftime("%Y-%m-%d %H:%M", time.localtime(t.get("settled_at") or t.get("created_at") or 0))
            sign = 1 if t.get("type") == "incoming" else -1
            print(f"{when}  {sats(sign * amt, True):>18}  {t.get('description', '')[:50]}")


def cmd_gui(ctx, a):
    from .desktop import run
    run(show=not a.no_window, port=a.port, browser=a.browser)


def build_parser():
    p = argparse.ArgumentParser(prog="fidelock", description="Fidelock: self-custody Bitcoin with a cold vault and Lightning.")
    p.add_argument("--version", action="version", version=f"fidelock {__version__}")
    p.add_argument("--wallet", help="use a wallet file at this path instead of the default")
    p.add_argument("-y", "--yes", action="store_true", help="do not ask for confirmation")
    sub = p.add_subparsers(dest="cmd", metavar="command")

    s = sub.add_parser("create", help="create a new wallet")
    g = s.add_mutually_exclusive_group()
    g.add_argument("--new-keyfile", metavar="PATH", help="where to write a new vault key file (default ./fidelock-vault.fidekey)")
    g.add_argument("--keyfile", metavar="PATH", help="use an existing file (for example an SSH private key) as the key file")
    s.set_defaults(fn=cmd_create)
    s = sub.add_parser("import", help="use a wallet file you saved before")
    s.add_argument("file"); s.set_defaults(fn=cmd_import)
    sub.add_parser("info", help="show wallet details").set_defaults(fn=cmd_info)
    sub.add_parser("balance", help="show balances").set_defaults(fn=cmd_balance)
    s = sub.add_parser("receive", help="show an address to receive bitcoin")
    s.add_argument("--vault", action="store_true", help="receive straight into the cold vault"); s.set_defaults(fn=cmd_receive)
    s = sub.add_parser("send", help="send bitcoin or pay a Lightning invoice")
    s.add_argument("destination", help="Bitcoin address, Lightning invoice or Lightning address")
    s.add_argument("amount", nargs="?", help="amount in BTC, for example 0.0005, or max")
    s.add_argument("--from", dest="source", default="live", choices=["live", "vault"])
    s.add_argument("--fee", help="fast, normal, slow, or a number in sat/vB")
    s.add_argument("--keyfile", help="vault key file (when sending from the vault)")
    s.add_argument("--lightning", action="store_true", help=argparse.SUPPRESS)
    s.set_defaults(fn=cmd_send)
    s = sub.add_parser("move", help="move between the live wallet and the cold vault")
    s.add_argument("direction", choices=["to-vault", "to-live"])
    s.add_argument("amount", help="amount in BTC, for example 0.0005, or max")
    s.add_argument("--fee", help="fast, normal, slow, or a number in sat/vB")
    s.add_argument("--keyfile", help="vault key file (for to-live)")
    s.set_defaults(fn=cmd_move)
    s = sub.add_parser("history", help="recent activity")
    s.add_argument("-n", "--limit", type=int, default=25); s.set_defaults(fn=cmd_history)
    s = sub.add_parser("backup", help="copy the wallet file to one or more places and check each copy")
    s.add_argument("destinations", nargs="+"); s.set_defaults(fn=cmd_backup)
    s = sub.add_parser("verify", help="check that a backup copy opens")
    s.add_argument("file"); s.add_argument("--keyfile", help="also check the vault with this key file"); s.set_defaults(fn=cmd_verify)
    s = sub.add_parser("keyfile", help="write a new key file (for a new wallet)")
    s.add_argument("path"); s.set_defaults(fn=cmd_keyfile)
    s = sub.add_parser("server", help="show or set the blockchain servers")
    s.add_argument("urls", nargs="*"); s.add_argument("--default", action="store_true"); s.set_defaults(fn=cmd_server)
    s = sub.add_parser("lightning", help="Lightning: connect, balance, invoice, pay, history, disconnect")
    s.add_argument("action", choices=["connect", "disconnect", "balance", "invoice", "pay", "history"])
    s.add_argument("value", nargs="?"); s.add_argument("extra", nargs="?"); s.set_defaults(fn=cmd_lightning)
    s = sub.add_parser("gui", help="open the desktop app")
    s.add_argument("--no-window", action="store_true", help="only print the address to open")
    s.add_argument("--port", type=int, default=0)
    s.add_argument("--browser", action="store_true", help="use a browser window instead of the native window")
    s.set_defaults(fn=cmd_gui)
    return p


def main(argv=None):
    p = build_parser()
    args = p.parse_args(argv)
    if not getattr(args, "fn", None):
        p.print_help()
        return 0
    try:
        args.fn(Ctx(args), args)
        return 0
    except (Fail, WrongSecretError, ValueError, IOError, OSError) as e:
        print(red("Error: ") + str(e), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
