"""Fidelock command line."""

import argparse
import getpass
import os
import sys
import time

from . import __version__
from .encoding import get_network, is_valid_address
from .esplora import Esplora
from .price import fetch_usd_price, format_usd
from .engine import Engine
from .psbt import decode_psbt, encode_psbt
from .notes import open_notes, seal_notes, clean_note, history_csv
from .store import wallet_path, read_text, atomic_write, set_aside, load_prefs, save_prefs, copy_verified, data_dir
from .walletfile import (create_wallet, parse_wallet_file, serialize_wallet_file, unlock_live, make_keyfile,
                         keyfile_material, new_keyfile_material, WrongSecretError, MIN_PASSWORD)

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

    def fee_rate(self, eng):
        f = self.args.fee
        if f and f not in ("fast", "normal", "slow"):
            try:
                rate = float(f)
            except ValueError:
                raise Fail("--fee must be fast, normal, slow or a fee rate such as 0.5.")
            if not (0.1 <= rate <= 1000) or round(rate, 1) != rate:
                raise Fail("Use a fee rate from 0.1 to 1000 with at most one decimal (0.1 is the lowest the network accepts), or fast, normal or slow.")
            try:
                fast = eng.esplora.fee_rates()["fast"]
                if rate > fast * 2 and rate > fast + 2:
                    print(orange(f"  {rate:g} is more than fast needs right now ({fast:g}): you would pay extra without it arriving sooner."), file=sys.stderr)
            except Exception:
                pass
            return rate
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
    price = fetch_usd_price() if ctx.prefs["settings"].get("showUsd", True) else None
    usd = (lambda n: f"  {dim('≈ ' + format_usd(n, price[0]))}") if price else (lambda n: "")
    lines = [("Live wallet", eng.live, orange), ("Cold vault", eng.vault, blue)]
    total = eng.live.total + eng.vault.total
    for name, acct, col in lines:
        extra = f"  {dim(sats(acct.pending, True) + ' pending')}" if acct.pending else ""
        print(f"{col(name.ljust(12))} {sats(acct.total):>22}{usd(acct.total)}{extra}")
    print(bold(f"{'Total'.ljust(12)} {sats(total):>22}") + usd(total))
    if price:
        print(dim(f"1 BTC ≈ {format_usd(100_000_000, price[0])} ({price[1]})"))
    if time.time() * 1000 - ctx.prefs.get("checks", {}).get("wallet", 0) > 180 * 86400 * 1000:
        print(dim("Check that your backup copies still open: fidelock verify <copy> --keyfile <key file copy>"))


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
    price = fetch_usd_price() if ctx.prefs["settings"].get("showUsd", True) else None
    usd = (lambda n: f" (≈ {format_usd(n, price[0])})") if price else (lambda n: "")
    print()
    if plan.get("replaces"):
        orig = plan["original"]
        orig_to = {"live": "your live wallet", "vault": "your cold vault"}.get(orig["to"], orig["to"])
        if plan["cancel"]:
            print(f"  Cancelling    {sats(orig['amount'])} to {orig_to}")
            print(f"  Back to       {to}")
            print(f"  You get back  {sats(plan['amount'])}{usd(plan['amount'])}")
        else:
            print(f"  Speeding up   {sats(orig['amount'])} to {orig_to}")
        print(f"  Old fee       {sats(plan['old_fee'])}{usd(plan['old_fee'])}")
        print(f"  New fee       {bold(sats(plan['fee']))}{usd(plan['fee'])}")
        if plan["cancel"]:
            print(orange("  If the original payment confirms before the cancel does, the payment goes through."))
    else:
        print(f"  From    {'Cold vault' if plan['from'] == 'vault' else 'Live wallet'}")
        if plan["to"] in ("live", "vault"):
            print(f"  To      {to}")
        else:
            head = to[:-4]
            groups = [head[i:i + 4] for i in range(0, len(head), 4)] + [to[-4:]]  # the last 4 characters are their own group
            print("  To      " + " ".join(bold(g) if i < 2 or i >= len(groups) - 2 else g for i, g in enumerate(groups)))
        print(f"  Amount  {sats(plan['amount'])}{usd(plan['amount'])}")
        print(f"  Fee     {sats(plan['fee'])}{usd(plan['fee'])}")
        print(f"  Total   {bold(sats(plan['amount'] + plan['fee']))}{usd(plan['amount'] + plan['fee'])}")
        if plan["fee"] > plan["amount"] * 0.1:
            print(orange(f"  The fee is {round(plan['fee'] / plan['amount'] * 100)}% of the amount."))
    if rate > 150:
        print(orange("  This network fee is unusually high right now. Use --fee normal or --fee slow unless you need it fast."))
    print()
    offline = getattr(ctx.args, "offline", None)
    if offline:
        if plan["from"] != "vault":
            raise Fail("--offline is for payments from the cold vault.")
        path = os.path.expanduser(offline)
        p = eng.export_psbt(plan)
        try:
            with open(path, "wb") as fh:
                fh.write(encode_psbt(p))
        except OSError as e:
            raise Fail(f"Cannot write {offline}: {e.strerror}")
        print(green("Payment file saved: ") + path)
        print("It is not signed, so on its own it cannot move any coins. Next:")
        print("  1. Copy it to a USB stick.")
        print("  2. On your offline computer: fidelock sign <file> --keyfile <key file>")
        print("     (or the app: Settings → Offline signing → Sign a payment file)")
        print("  3. Back here: fidelock broadcast <signed file>")
        return
    question = "Cancel this payment?" if plan.get("cancel") else "Speed up this payment?" if plan.get("replaces") else "Send this transaction?"
    if not ctx.args.yes and not confirm(question):
        print("Cancelled. Nothing was sent.")
        return
    # Malware can swap a copied address: for larger payments, ask for its last 4 characters.
    if not ctx.args.yes and not plan.get("replaces") and plan["to"] not in ("live", "vault") and plan["amount"] >= 100_000:
        typed = input("  Type the last 4 characters of the address you were given (read them from where you got it): ").strip()
        if typed.lower() != plan["recipient"]["address"][-4:].lower():
            raise Fail("Those characters do not match the end of this address. If the address you were given is different, "
                       "your copied address may have been swapped. Nothing was sent.")
    if plan["from"] == "vault":
        material = read_keyfile(keyfile_path)
        signed = eng.sign_vault(plan, ctx.file, ctx.live, getpass.getpass("Wallet password (or the separate vault password of a pre-1.0.3 wallet): "), material)
    else:
        signed = eng.sign_live(plan)
    eng.broadcast(signed)
    net = get_network(ctx.file["network"])
    print(green("Cancel sent. " if plan.get("cancel") else "Sped up. " if plan.get("replaces") else "Sent. ") + f"Transaction {signed['txid']}")
    print(dim(f"{net['explorer']}/tx/{signed['txid']}"))


def cmd_send(ctx, a):
    dest = a.destination.strip()
    amount = parse_amount(a.amount) if a.amount else None
    if a.amount is None:
        raise Fail("Give an amount in BTC, for example 0.0005, or max.")
    eng = ctx.engine()
    if not is_valid_address(dest, eng.net):
        raise Fail(f"This is not a valid {get_network(ctx.file['network'])['label']} address.")
    plan = eng.plan(a.source, dest, amount or 0, ctx.fee_rate(eng), send_max=amount is None)
    _review_and_send(ctx, eng, plan, a.keyfile)


def cmd_speedup(ctx, a, cancel=False):
    eng = ctx.engine()
    if not a.fee:
        a.fee = "normal" if cancel else "fast"
    plan = eng.plan_replacement(a.txid, ctx.fee_rate(eng), cancel=cancel)
    _review_and_send(ctx, eng, plan, a.keyfile)


def cmd_cancel(ctx, a):
    cmd_speedup(ctx, a, cancel=True)


def _read_payment_file(path):
    try:
        with open(os.path.expanduser(path), "rb") as fh:
            return decode_psbt(fh.read())
    except OSError as e:
        raise Fail(f"Cannot read {path}: {e.strerror}")


def _print_payment(info, usd=lambda n: ""):
    name = {"live": "live wallet", "vault": "cold vault"}
    print()
    print(f"  From    {'Cold vault' if info['from'] == 'vault' else 'Live wallet'}")
    for o in info["outputs"]:
        if o["mine"]:
            label = f"back to your {name[o['mine']]} (change)" if o["mine"] == info["from"] else f"your {name[o['mine']]}"
            print(f"  To      {label}: {sats(o['value'])}{usd(o['value'])}")
        else:
            a = o["address"] or "a non-standard output"
            head = a[:-4]
            groups = [head[i:i + 4] for i in range(0, len(head), 4)] + [a[-4:]]
            shown = " ".join(bold(g) if i < 2 or i >= len(groups) - 2 else g for i, g in enumerate(groups)) if o["address"] else a
            print(f"  To      {shown}: {bold(sats(o['value']))}{usd(o['value'])}")
    print(f"  Fee     {sats(info['fee'])}{usd(info['fee'])} ({round(info['fee'] / info['vsize'], 1):g} sat/vB)")
    print(f"  Total leaving the {name[info['from']]}: {bold(sats(info['amount'] + info['fee']))}{usd(info['amount'] + info['fee'])}")
    if info["fee"] / info["vsize"] > 150:
        print(orange("  This network fee is unusually high."))
    print()


def cmd_sign(ctx, a):
    """Signs a payment file. Meant for the offline computer: it needs no network."""
    eng = ctx.engine(sync=False)
    p = _read_payment_file(a.file)
    info = eng.inspect_psbt(p)
    if info["signed"]:
        raise Fail("This payment file is already signed. Send it from your online computer: fidelock broadcast <file>")
    _print_payment(info)
    ext = [o for o in info["outputs"] if not o["mine"] and o["address"]]
    if ext:
        print(orange("  Compare each address with the one you were given. A changed payment file would show a different address."))
    if not ctx.args.yes and not confirm("Sign this payment?"):
        print("Nothing was signed.")
        return
    if not ctx.args.yes and ext and info["amount"] >= 100_000:
        typed = input("  Type the last 4 characters of the address you were given: ").strip()
        if typed.lower() != ext[0]["address"][-4:].lower():
            raise Fail("Those characters do not match the end of this address. If the address you were given is different, "
                       "the payment file was changed. Nothing was signed.")
    password, material = "", None
    if info["from"] == "vault":
        material = read_keyfile(a.keyfile)
        password = getpass.getpass("Wallet password (or the separate vault password of a pre-1.0.3 wallet): ")
    signed, txid = eng.sign_psbt(p, ctx.file, ctx.live, password, material)
    src = os.path.expanduser(a.file)
    out = os.path.expanduser(a.output) if a.output else (
        src.replace("unsigned", "signed") if "unsigned" in os.path.basename(src) else os.path.splitext(src)[0] + "-signed.psbt")
    if os.path.abspath(out) == os.path.abspath(src):
        out = os.path.splitext(src)[0] + "-signed.psbt"
    try:
        with open(out, "wb") as fh:
            fh.write(encode_psbt(signed))
    except OSError as e:
        raise Fail(f"Cannot write {out}: {e.strerror}")
    print(green("Signed: ") + out)
    print(dim(f"Transaction {txid}. Take the file to your online computer and run: fidelock broadcast {os.path.basename(out)}"))


def cmd_broadcast(ctx, a):
    """Checks a signed payment file and sends it."""
    eng = ctx.engine(sync=False)
    info = eng.check_signed_psbt(_read_payment_file(a.file))
    price = fetch_usd_price() if ctx.prefs["settings"].get("showUsd", True) else None
    _print_payment(info, (lambda n: f" (≈ {format_usd(n, price[0])})") if price else (lambda n: ""))
    print(green("  ✓ Signatures checked") + f": signed by your {'cold vault' if info['from'] == 'vault' else 'live wallet'}.")
    if not ctx.args.yes and not confirm("Send this transaction?"):
        print("Nothing was sent.")
        return
    eng.broadcast({"hex": info["hex"], "txid": info["txid"]})
    net = get_network(ctx.file["network"])
    print(green("Sent. ") + f"Transaction {info['txid']}")
    print(dim(f"{net['explorer']}/tx/{info['txid']}"))


def cmd_move(ctx, a):
    amount = parse_amount(a.amount)
    eng = ctx.engine()
    frm, to = ("live", "vault") if a.direction == "to-vault" else ("vault", "live")
    plan = eng.plan(frm, to, amount or 0, ctx.fee_rate(eng), send_max=amount is None)
    _review_and_send(ctx, eng, plan, a.keyfile)


def _notes(ctx):
    return open_notes((ctx.prefs.get("notes") or {}).get(ctx.file["id"]), ctx.live.live_seed, ctx.file["id"])


def cmd_note(ctx, a):
    """Adds, changes or (with an empty text) removes the private note of a payment."""
    eng = ctx.engine()
    item = eng.find(a.txid)
    notes = _notes(ctx)
    text = clean_note(" ".join(a.text))
    if text:
        notes[item["txid"]] = text
    else:
        notes.pop(item["txid"], None)
    ctx.prefs.setdefault("notes", {})[ctx.file["id"]] = seal_notes(notes, ctx.live.live_seed, ctx.file["id"])
    save_prefs(ctx.prefs)
    print(green("Note saved: ") + text if text else "Note removed.")


def cmd_history(ctx, a):
    eng = ctx.engine()
    notes = _notes(ctx)
    if a.csv:
        path = os.path.expanduser(a.csv)
        try:
            with open(path, "w", encoding="utf-8", newline="") as fh:
                fh.write(history_csv(eng.history, notes))
        except OSError as e:
            raise Fail(f"Cannot write {a.csv}: {e.strerror}")
        print(green(f"Exported {len(eng.history)} payments: ") + path + dim(" (not encrypted)"))
        return
    if not eng.history:
        print("No activity yet.")
    labels = {"to-vault": "Moved to vault", "to-live": "Moved to live", "received": "Received", "sent": "Sent", "self": "Cancelled"}
    for t in eng.history[: a.limit]:
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(t["time"])) if t["confirmed"] else orange("pending         ")
        amt = abs(t["vault"]) if t["kind"] == "to-vault" else abs(t["live"]) if t["kind"] == "to-live" else t["live"] + t["vault"]
        shown = sats(amt) if t["kind"].startswith("to-") else sats(amt, True)
        memo = notes.get(t["txid"])
        print(f"{when}  {labels[t['kind']]:<15} {(green(shown) if amt > 0 and not t['kind'].startswith('to-') else shown):>22}  {dim(t['txid'][:16] + '…')}"
              + (f"  {memo}" if memo else ""))
    if any(not t["confirmed"] and eng.replaceable(t)[0] for t in eng.history[: a.limit]):
        print(dim("\nA pending payment taking too long? fidelock speedup <id> pays a higher fee; fidelock cancel <id> gets the coins back."))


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
    in_use = read_text(ctx.path) if os.path.exists(ctx.path) else None
    same = in_use is not None and parse_wallet_file(in_use) == f
    checks = ctx.prefs.setdefault("checks", {})
    if a.keyfile:
        from .walletfile import unlock_vault
        unlock_vault(f, live, getpass.getpass("Password for the vault (your wallet password, or a pre-1.0.3 vault password): "), read_keyfile(a.keyfile))
        print(green("✓ Password and key file open the cold vault"))
        if same:
            checks["keyfile"] = int(time.time() * 1000)
    if same:
        print(green("✓ Identical to the wallet in use"))
        checks["wallet"] = int(time.time() * 1000)
        save_prefs(ctx.prefs)
    elif in_use is not None:
        print(orange("This copy is not identical to the wallet in use: it is another wallet, or it has been changed."))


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


def cmd_gui(ctx, a):
    from .desktop import run
    run(show=not a.no_window, port=a.port, browser=a.browser)


def build_parser():
    p = argparse.ArgumentParser(prog="fidelock", description="Fidelock: self-custody Bitcoin with a live wallet and a cold vault.")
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
    s = sub.add_parser("send", help="send bitcoin")
    s.add_argument("destination", help="Bitcoin address")
    s.add_argument("amount", nargs="?", help="amount in BTC, for example 0.0005, or max")
    s.add_argument("--from", dest="source", default="live", choices=["live", "vault"])
    s.add_argument("--fee", help="fast (about 10 min), normal (about 30 min, default) or slow (about 1 hour), the same as mempool.space's high, medium and low priority; advanced: a fee rate in sat/vB such as 0.5")
    s.add_argument("--keyfile", help="vault key file (when sending from the vault)")
    s.add_argument("--offline", metavar="FILE", help="from the vault: save an unsigned payment file to sign on an offline computer, instead of signing here")
    s.set_defaults(fn=cmd_send)
    s = sub.add_parser("move", help="move between the live wallet and the cold vault")
    s.add_argument("direction", choices=["to-vault", "to-live"])
    s.add_argument("amount", help="amount in BTC, for example 0.0005, or max")
    s.add_argument("--fee", help="fast (about 10 min), normal (about 30 min, default) or slow (about 1 hour), the same as mempool.space's high, medium and low priority; advanced: a fee rate in sat/vB such as 0.5")
    s.add_argument("--keyfile", help="vault key file (for to-live)")
    s.add_argument("--offline", metavar="FILE", help="from the vault: save an unsigned payment file to sign on an offline computer, instead of signing here")
    s.set_defaults(fn=cmd_move)
    for name, fn, hlp, default in (("speedup", cmd_speedup, "pay a higher fee so a pending payment confirms sooner", "fast"),
                                   ("cancel", cmd_cancel, "cancel a pending payment and get the coins back", "normal")):
        s = sub.add_parser(name, help=hlp)
        s.add_argument("txid", help="the payment's id from fidelock history (the first 8 or more characters are enough)")
        s.add_argument("--fee", help=f"new speed: fast, normal or slow, or a fee rate in sat/vB (default {default}); it always pays more than the old fee")
        s.add_argument("--keyfile", help="vault key file (for a payment from the vault)")
        s.add_argument("--offline", metavar="FILE", help="for a vault payment: save an unsigned payment file to sign on an offline computer")
        s.set_defaults(fn=fn)
    s = sub.add_parser("sign", help="sign a payment file (on your offline computer; needs no network)")
    s.add_argument("file", help="the unsigned .psbt payment file")
    s.add_argument("-o", "--output", help="where to save the signed file (default: next to it, named …signed…)")
    s.add_argument("--keyfile", help="vault key file")
    s.set_defaults(fn=cmd_sign)
    s = sub.add_parser("broadcast", help="check a signed payment file and send it")
    s.add_argument("file", help="the signed .psbt payment file")
    s.set_defaults(fn=cmd_broadcast)
    s = sub.add_parser("history", help="recent activity (with your notes)")
    s.add_argument("-n", "--limit", type=int, default=25)
    s.add_argument("--csv", metavar="FILE", help="export every payment to a spreadsheet file (CSV) instead")
    s.set_defaults(fn=cmd_history)
    s = sub.add_parser("note", help="add or change the private note of a payment (no text removes it)")
    s.add_argument("txid", help="the payment's id from fidelock history (the first 8 or more characters are enough)")
    s.add_argument("text", nargs="*", help="the note")
    s.set_defaults(fn=cmd_note)
    s = sub.add_parser("backup", help="copy the wallet file to one or more places and check each copy")
    s.add_argument("destinations", nargs="+"); s.set_defaults(fn=cmd_backup)
    s = sub.add_parser("verify", help="check that a backup copy opens")
    s.add_argument("file"); s.add_argument("--keyfile", help="also check the vault with this key file"); s.set_defaults(fn=cmd_verify)
    s = sub.add_parser("keyfile", help="write a new key file (for a new wallet)")
    s.add_argument("path"); s.set_defaults(fn=cmd_keyfile)
    s = sub.add_parser("server", help="show or set the blockchain servers")
    s.add_argument("urls", nargs="*"); s.add_argument("--default", action="store_true"); s.set_defaults(fn=cmd_server)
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
