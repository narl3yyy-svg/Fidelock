"""Wallet engine: finds used addresses, adds up balances, builds and signs payments."""

import time

from .bip32 import from_seed, from_public, derive_path, derive_child, neuter, fingerprint
from .encoding import p2wpkh_address, p2wpkh_script, address_to_script, script_to_address
from .tx import build_transaction, build_replacement, sign_transaction, estimate_vsize, verify_input_signature
from .psbt import is_signed, extract_transaction, psbt_txid
from .walletfile import account_path, unlock_vault

GAP = {0: 20, 1: 10}
MAX_TX_PAGES = 40  # 25 transactions each


def _slim_tx(t):
    """Only the transaction fields Fidelock uses (servers also send scripts as text,
    signatures, sizes and more), so the cached history stays small."""
    st = t.get("status") or {}
    return {"txid": t["txid"], "fee": t.get("fee", 0), "weight": t.get("weight"),
            "status": {"confirmed": bool(st.get("confirmed")), "block_time": st.get("block_time")},
            "vin": [{"txid": v.get("txid"), "vout": v.get("vout"), "sequence": v.get("sequence"),
                     "prevout": {"scriptpubkey_address": v["prevout"].get("scriptpubkey_address"), "value": v["prevout"].get("value")}
                     if v.get("prevout") else None} for v in t.get("vin", [])],
            "vout": [{"scriptpubkey": o.get("scriptpubkey"), "scriptpubkey_address": o.get("scriptpubkey_address"), "value": o.get("value")}
                     for o in t.get("vout", [])]}
QUICK = {0: 3, 1: 2}


class Account:
    def __init__(self, name, node, net, cache=None):
        self.name, self.node, self.net = name, node, net
        pub = neuter(node)
        self.chains = {0: derive_child(pub, 0), 1: derive_child(pub, 1)}
        self.cache = cache if cache is not None else {}
        self.used = {0: -1, 1: -1}
        self.confirmed = self.pending = 0
        self.utxos = []
        self.addresses = {}

    def key(self, chain, index):
        k = self.cache.get((chain, index))
        if k is None:
            child = derive_child(self.chains[chain], index)
            k = {"chain": chain, "index": index, "pubkey": child.public_key,
                 "address": p2wpkh_address(child.public_key, self.net), "script": p2wpkh_script(child.public_key)}
            self.cache[(chain, index)] = k
        return k

    def next_index(self, chain):
        return self.used[chain] + 1

    def receive_address(self):
        return self.key(0, self.next_index(0))["address"]

    def change_key(self):
        return self.key(1, self.next_index(1))

    @property
    def total(self):
        return self.confirmed + self.pending


class Engine:
    def __init__(self, net, live_seed, vault_pub, esplora):
        self.net, self.esplora = net, esplora
        self.live = Account("live", derive_path(from_seed(live_seed), account_path(net)), net)
        self.vault = Account("vault", from_public(vault_pub["public_key"], vault_pub["chain_code"]), net)
        self.history = []
        self.last_sync = 0
        self.addr_cache = {}

    def account(self, name):
        if name == "live":
            return self.live
        if name == "vault":
            return self.vault
        raise ValueError("unknown account")

    def _scan_chain(self, acct, chain, seen, lookahead, known_used=-1):
        """known_used: the highest index found in use before. A quick scan always goes at
        least that far, so coins after a run of unused addresses are never dropped."""
        index, gap, found = 0, 0, []
        while gap < lookahead or index <= known_used:
            n = min(5, lookahead - gap) if gap < lookahead else min(5, known_used - index + 1)
            batch = [acct.key(chain, index + i) for i in range(n)]
            infos = self.esplora.map(lambda k: self.esplora.address(k["address"]), batch)
            for k, info in zip(batch, infos):
                cs, ms = info["chain_stats"], info["mempool_stats"]
                acct.addresses[k["address"]] = k
                if cs["tx_count"] + ms["tx_count"] > 0:
                    acct.used[chain] = k["index"]
                    gap = 0
                    sig = (cs["tx_count"], cs["funded_txo_sum"], cs["spent_txo_sum"], ms["tx_count"], ms["funded_txo_sum"], ms["spent_txo_sum"])
                    bal = cs["funded_txo_sum"] - cs["spent_txo_sum"] + ms["funded_txo_sum"] - ms["spent_txo_sum"]
                    found.append((k, sig, bal, cs["tx_count"] + ms["tx_count"]))
                else:
                    gap += 1
            index += len(batch)

        def load(item):
            k, sig, bal, total = item
            entry = self.addr_cache.get(k["address"])
            # Pending payments are always downloaded again: a payment replaced by a speed-up
            # or cancel leaves the address totals unchanged, so its signature alone cannot tell.
            if entry is None or entry["sig"] != sig or entry["pending"]:
                txs = [_slim_tx(t) for t in self._all_txs(k["address"], self.esplora.txs(k["address"]), total)]
                entry = {"sig": sig, "utxos": self.esplora.utxos(k["address"]) if bal > 0 else [], "txs": txs,
                         "pending": any(not (t.get("status") or {}).get("confirmed") for t in txs)}
                self.addr_cache[k["address"]] = entry
            return k, entry
        for k, entry in self.esplora.map(load, found):
            for u in entry["utxos"]:
                acct.utxos.append({"txid": u["txid"], "vout": u["vout"], "value": u["value"], "confirmed": bool(u.get("status", {}).get("confirmed")),
                                   "pubkey": k["pubkey"], "path": (chain, k["index"]), "address": k["address"]})
            for t in entry["txs"]:
                seen[t["txid"]] = t

    def _all_txs(self, address, txs, total):
        """Servers send an address's newest 25 confirmed transactions; older ones come in
        pages. Fetches them all (up to MAX_TX_PAGES pages) so the history is complete."""
        txs = list(txs)
        have = {t["txid"] for t in txs}
        for _ in range(MAX_TX_PAGES):
            if len(txs) >= total or not hasattr(self.esplora, "txs_chain"):
                break
            last = next((t for t in reversed(txs) if (t.get("status") or {}).get("confirmed")), None)
            if last is None:
                break
            fresh = [t for t in self.esplora.txs_chain(address, last["txid"]) if t["txid"] not in have]
            if not fresh:
                break
            have.update(t["txid"] for t in fresh)
            txs += fresh
        return txs

    def sync(self, full=True):
        seen = {}
        live = Account("live", self.live.node, self.net, self.live.cache)
        vault = Account("vault", self.vault.node, self.net, self.vault.cache)
        quick = not full and self.last_sync > 0
        for chain in (0, 1):
            look = QUICK[chain] if quick else GAP[chain]
            self._scan_chain(live, chain, seen, look, self.live.used[chain])
            self._scan_chain(vault, chain, seen, look, self.vault.used[chain])
        for a in (live, vault):
            for u in a.utxos:
                if u["confirmed"]:
                    a.confirmed += u["value"]
                else:
                    a.pending += u["value"]
        self.live, self.vault = live, vault
        self.history = self._history(seen)
        self.last_sync = time.time()

    def _history(self, seen):
        def owner(addr):
            return "live" if addr in self.live.addresses else "vault" if addr in self.vault.addresses else None
        items = []
        for t in seen.values():
            delta = {"live": 0, "vault": 0}
            external = 0
            for vin in t.get("vin", []):
                pv = vin.get("prevout") or {}
                o = owner(pv.get("scriptpubkey_address"))
                if o:
                    delta[o] -= pv["value"]
            for vout in t.get("vout", []):
                o = owner(vout.get("scriptpubkey_address"))
                if o:
                    delta[o] += vout["value"]
                else:
                    external += vout["value"]
            if delta["live"] < 0 < delta["vault"]:
                kind = "to-vault"
            elif delta["vault"] < 0 < delta["live"]:
                kind = "to-live"
            elif delta["live"] + delta["vault"] > 0:
                kind = "received"
            elif external == 0:
                kind = "self"  # everything came back: a cancelled payment
            else:
                kind = "sent"
            st = t.get("status", {})
            items.append({"txid": t["txid"], "kind": kind, "live": delta["live"], "vault": delta["vault"], "external": external, "fee": t.get("fee", 0),
                          "confirmed": bool(st.get("confirmed")), "time": st.get("block_time") or int(time.time()), "raw": t})
        items.sort(key=lambda i: (i["confirmed"], -i["time"]))
        return items

    @staticmethod
    def spendable(acct):
        return [u for u in acct.utxos if u["confirmed"] or u["path"][0] == 1]

    def plan(self, frm, to, amount, fee_rate, send_max=False):
        acct = self.account(frm)
        if to in ("live", "vault"):
            if to == frm:
                raise ValueError("Choose a different destination.")
            dest = self.account(to)
            k = dest.key(0, dest.next_index(0))
            recipient = {"script": k["script"], "type": "p2wpkh", "address": k["address"]}
        else:
            script, kind = address_to_script(to, self.net)
            recipient = {"script": script, "type": kind, "address": to.strip()}
        utxos = self.spendable(acct)
        if not utxos:
            raise ValueError("Your coins are still waiting for their first confirmation." if acct.utxos else "There are no coins to spend.")
        try:
            height = self.esplora.tip_height()
        except (OSError, ValueError):
            height = 0
        change = acct.change_key()
        built = build_transaction(utxos, {**recipient, "value": amount}, fee_rate, change["script"], send_max, height)
        built.update({"from": frm, "to": to, "recipient": recipient,
                      "change_address": change["address"] if len(built["tx"]["outputs"]) > 1 else None})
        return built

    def _owner(self, addr):
        return "live" if addr in self.live.addresses else "vault" if addr in self.vault.addresses else None

    def replaceable(self, item):
        """(True, account) if an unconfirmed payment can be sped up or cancelled, else (False, why)."""
        if not item or not item.get("raw"):
            return False, "Payment not found. Refresh and try again."
        if item["confirmed"]:
            return False, "This payment has already confirmed, so it can no longer be changed."
        raw = item["raw"]
        owners = {self._owner((v.get("prevout") or {}).get("scriptpubkey_address")) for v in raw["vin"]}
        if None in owners:
            return False, ("Only the sender can speed up a payment you received. It confirms once a miner includes it." if len(owners) == 1
                           else "This payment also spends coins from another wallet, so Fidelock cannot change it.")
        if len(owners) != 1:
            return False, "This payment spends coins from both accounts, so Fidelock cannot change it."
        if not all(v.get("sequence", 0xFFFFFFFF) < 0xFFFFFFFE for v in raw["vin"]):
            return False, "This payment did not allow replacement."
        for t in self.history:
            if not t["confirmed"] and t.get("raw") and t["txid"] != item["txid"] and any(v.get("txid") == item["txid"] for v in t["raw"]["vin"]):
                return False, "A newer payment uses the change from this one, so this one cannot be changed. Speeding up the newer payment also speeds up this one."
        return True, owners.pop()

    def find(self, txid):
        """The history item for a full or shortened (at least 8 characters) transaction id."""
        txid = txid.strip().lower()
        hits = [t for t in self.history if t["txid"] == txid or (len(txid) >= 8 and t["txid"].startswith(txid))]
        if len(hits) != 1:
            raise ValueError("No payment matches that id." if not hits else "Several payments match: give more of the id.")
        return hits[0]

    def plan_replacement(self, txid, fee_rate, cancel=False):
        """Speeds up (cancel=False) or cancels an unconfirmed payment of ours."""
        item = self.find(txid)
        ok, why = self.replaceable(item)
        if not ok:
            raise ValueError(why)
        frm = why
        acct = self.account(frm)
        raw = item["raw"]
        inputs = []
        for v in raw["vin"]:
            k = acct.addresses[v["prevout"]["scriptpubkey_address"]]
            inputs.append({"txid": v["txid"], "vout": v["vout"], "value": v["prevout"]["value"], "pubkey": k["pubkey"], "path": [k["chain"], k["index"]]})
        outputs = []
        for o in raw["vout"]:
            own = self._owner(o.get("scriptpubkey_address"))
            outputs.append({"script": bytes.fromhex(o["scriptpubkey"]), "value": o["value"], "address": o.get("scriptpubkey_address"),
                            "mine": "same" if own == frm else "other" if own else None})
        external = [o for o in outputs if not o["mine"]]
        moved = [o for o in outputs if o["mine"] == "other"]
        if external:
            original = {"to": external[0]["address"], "amount": sum(o["value"] for o in external)}
        elif moved:
            original = {"to": "vault" if frm == "live" else "live", "amount": sum(o["value"] for o in moved)}
        else:  # a cancel: coins coming back
            original = {"to": frm, "amount": sum(o["value"] for o in outputs)}
        if cancel and not external:
            raise ValueError("Only a payment to someone else can be cancelled. Speed it up instead.")
        try:
            height = self.esplora.tip_height()
        except (OSError, ValueError):
            height = 0
        old_vsize = -(-raw["weight"] // 4) if raw.get("weight") else estimate_vsize(len(inputs), [o["script"] for o in outputs])
        extra = [] if cancel else [u for u in self.spendable(acct) if u["txid"] != item["txid"]]
        built = build_replacement(inputs, outputs, raw["fee"], old_vsize, fee_rate, acct.change_key()["script"], extra, cancel, height)
        built.update({"from": frm, "replaces": item["txid"], "cancel": cancel, "old_fee": raw["fee"], "original": original,
                      "to": frm if cancel else original["to"], "amount": built["tx"]["outputs"][0]["value"] if cancel else original["amount"],
                      "recipient": {"address": None if cancel else original["to"]}})
        return built

    def sign_live(self, plan):
        if plan["from"] != "live":
            raise ValueError("wrong account")
        node = self.live.node
        if node.private_key is None:
            raise ValueError("The wallet is locked.")
        return sign_transaction(plan["tx"], lambda i: derive_child(derive_child(node, i["path"][0]), i["path"][1]).private_key)

    def sign_vault(self, plan, wallet_file, live, vault_password, keyfile):
        if plan["from"] != "vault":
            raise ValueError("wrong account")
        seed = unlock_vault(wallet_file, live, vault_password, keyfile)
        node = derive_path(from_seed(seed), account_path(self.net))
        return sign_transaction(plan["tx"], lambda i: derive_child(derive_child(node, i["path"][0]), i["path"][1]).private_key)

    def broadcast(self, signed):
        return self.esplora.broadcast(signed["hex"], signed["txid"])

    # ---------- offline signing (payment files, BIP174) ----------
    def account_fingerprints(self):
        return {"live": fingerprint(self.live.node), "vault": fingerprint(self.vault.node)}

    def _own_key_by_script(self, script):
        for acct in (self.live, self.vault):
            for k in acct.cache.values():
                if k["script"] == script:
                    return {"account": acct.name, **k}
        return None

    def export_psbt(self, plan):
        """An unsigned payment file for a plan, to be signed on an offline computer."""
        fp = self.account_fingerprints()
        outputs = []
        for o in plan["tx"]["outputs"]:
            k = self._own_key_by_script(o["script"])
            outputs.append({"derivations": [{"pubkey": k["pubkey"], "fingerprint": fp[k["account"]], "path": [k["chain"], k["index"]]}] if k else [],
                            "unknown": []})
        return {
            "tx": {"version": plan["tx"]["version"], "locktime": plan["tx"]["locktime"],
                   "inputs": [{"txid": i["txid"], "vout": i["vout"], "sequence": i["sequence"]} for i in plan["tx"]["inputs"]],
                   "outputs": [{"script": o["script"], "value": o["value"]} for o in plan["tx"]["outputs"]]},
            "inputs": [{"utxo": {"value": i["value"], "script": p2wpkh_script(i["pubkey"])},
                        "derivations": [{"pubkey": i["pubkey"], "fingerprint": fp[plan["from"]], "path": list(i["path"])}],
                        "final_witness": None, "unknown": []} for i in plan["tx"]["inputs"]],
            "outputs": outputs, "global_unknown": [],
        }

    def inspect_psbt(self, p):
        """Checks a payment file against this wallet and describes it. Raises if any coin
        is not this wallet's, or an output falsely claims to come back to it."""
        fp = self.account_fingerprints()

        def account_of(d):
            return "vault" if d["fingerprint"] == fp["vault"] else "live" if d["fingerprint"] == fp["live"] else None

        def key_at(account, path):
            if len(path) == 2 and path[0] in (0, 1) and path[1] < 0x80000000:
                return self.account(account).key(path[0], path[1])
            return None
        frm, in_total, input_keys = None, 0, []
        for inp in p["inputs"]:
            d = next((x for x in inp["derivations"] if account_of(x)), None)
            account = account_of(d) if d else None
            k = key_at(account, d["path"]) if account else None
            if not k or not inp.get("utxo") or k["pubkey"] != d["pubkey"] or k["script"] != inp["utxo"]["script"]:
                raise ValueError("This payment file spends coins that are not in this wallet. It may be for another wallet, or it has been changed.")
            if frm and frm != account:
                raise ValueError("This payment file spends coins from both accounts, which Fidelock never does.")
            frm = account
            in_total += inp["utxo"]["value"]
            input_keys.append({"pubkey": k["pubkey"], "path": [k["chain"], k["index"]]})
        outputs = []
        for o, meta in zip(p["tx"]["outputs"], p["outputs"]):
            d = next((x for x in meta["derivations"] if account_of(x)), None)
            mine = None
            if d:
                k = key_at(account_of(d), d["path"])
                if not k or k["script"] != o["script"]:
                    raise ValueError("This payment file says an output comes back to this wallet, but it does not. Do not sign it.")
                mine = account_of(d)
            outputs.append({"value": o["value"], "script": o["script"], "address": script_to_address(o["script"], self.net), "mine": mine})
        fee = in_total - sum(o["value"] for o in outputs)
        if fee < 0:
            raise ValueError("This payment file pays out more than it spends. It is damaged.")
        external = [o for o in outputs if not o["mine"]]
        moved = [o for o in outputs if o["mine"] and o["mine"] != frm]
        return {"from": frm, "outputs": outputs, "fee": fee, "in_total": in_total, "input_keys": input_keys,
                "txid": psbt_txid(p), "signed": is_signed(p),
                "vsize": estimate_vsize(len(p["tx"]["inputs"]), [o["script"] for o in p["tx"]["outputs"]]),
                "to": external[0]["address"] if external else moved[0]["mine"] if moved else frm,
                "amount": sum(o["value"] for o in (external or moved))}

    def sign_psbt(self, p, wallet_file, live, password, keyfile):
        """Signs a payment file (on the offline computer). Returns (signed psbt, txid)."""
        info = self.inspect_psbt(p)
        if info["signed"]:
            raise ValueError("This payment file is already signed. Send it from your online computer.")
        tx = {**p["tx"], "inputs": [{**i, "value": p["inputs"][n]["utxo"]["value"], **info["input_keys"][n]} for n, i in enumerate(p["tx"]["inputs"])],
              "outputs": [dict(o) for o in p["tx"]["outputs"]]}
        plan = {"from": info["from"], "tx": tx}
        signed = self.sign_vault(plan, wallet_file, live, password, keyfile) if info["from"] == "vault" else self.sign_live(plan)
        out = {**p, "inputs": [{**inp, "final_witness": tx["inputs"][n]["witness"]} for n, inp in enumerate(p["inputs"])]}
        return out, signed["txid"]

    def check_signed_psbt(self, p):
        """Checks a signed payment file (on the online computer) and returns the
        description plus the transaction to send."""
        info = self.inspect_psbt(p)
        ex = extract_transaction(p)
        for n, inp in enumerate(ex["tx"]["inputs"]):
            w = inp["witness"]
            if len(w) != 2 or p2wpkh_script(w[1]) != p["inputs"][n]["utxo"]["script"] or not verify_input_signature(ex["tx"], n):
                raise ValueError("A signature in this payment file is not valid. Sign it again on your offline computer.")
        return {**info, "hex": ex["hex"], "txid": ex["txid"], "vsize": ex["vsize"]}

