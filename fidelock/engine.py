"""Wallet engine: finds used addresses, adds up balances, builds and signs payments."""

import time

from .bip32 import from_seed, from_public, derive_path, derive_child, neuter
from .encoding import p2wpkh_address, p2wpkh_script, address_to_script
from .tx import build_transaction, sign_transaction
from .walletfile import account_path, unlock_vault

GAP = {0: 20, 1: 10}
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

    def _scan_chain(self, acct, chain, seen, lookahead):
        index, gap, found = 0, 0, []
        while gap < lookahead:
            batch = [acct.key(chain, index + i) for i in range(min(5, lookahead - gap))]
            infos = self.esplora.map(lambda k: self.esplora.address(k["address"]), batch)
            for k, info in zip(batch, infos):
                cs, ms = info["chain_stats"], info["mempool_stats"]
                acct.addresses[k["address"]] = k
                if cs["tx_count"] + ms["tx_count"] > 0:
                    acct.used[chain] = k["index"]
                    gap = 0
                    sig = (cs["tx_count"], cs["funded_txo_sum"], cs["spent_txo_sum"], ms["tx_count"], ms["funded_txo_sum"], ms["spent_txo_sum"])
                    bal = cs["funded_txo_sum"] - cs["spent_txo_sum"] + ms["funded_txo_sum"] - ms["spent_txo_sum"]
                    found.append((k, sig, bal))
                else:
                    gap += 1
            index += len(batch)

        def load(item):
            k, sig, bal = item
            entry = self.addr_cache.get(k["address"])
            if entry is None or entry["sig"] != sig:
                entry = {"sig": sig, "utxos": self.esplora.utxos(k["address"]) if bal > 0 else [], "txs": self.esplora.txs(k["address"])}
                self.addr_cache[k["address"]] = entry
            return k, entry
        for k, entry in self.esplora.map(load, found):
            for u in entry["utxos"]:
                acct.utxos.append({"txid": u["txid"], "vout": u["vout"], "value": u["value"], "confirmed": bool(u.get("status", {}).get("confirmed")),
                                   "pubkey": k["pubkey"], "path": (chain, k["index"]), "address": k["address"]})
            for t in entry["txs"]:
                seen[t["txid"]] = t

    def sync(self, full=True):
        seen = {}
        live = Account("live", self.live.node, self.net, self.live.cache)
        vault = Account("vault", self.vault.node, self.net, self.vault.cache)
        quick = not full and self.last_sync > 0
        for chain in (0, 1):
            look = QUICK[chain] if quick else GAP[chain]
            self._scan_chain(live, chain, seen, look)
            self._scan_chain(vault, chain, seen, look)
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
            for vin in t.get("vin", []):
                pv = vin.get("prevout") or {}
                o = owner(pv.get("scriptpubkey_address"))
                if o:
                    delta[o] -= pv["value"]
            for vout in t.get("vout", []):
                o = owner(vout.get("scriptpubkey_address"))
                if o:
                    delta[o] += vout["value"]
            if delta["live"] < 0 < delta["vault"]:
                kind = "to-vault"
            elif delta["vault"] < 0 < delta["live"]:
                kind = "to-live"
            elif delta["live"] + delta["vault"] > 0:
                kind = "received"
            else:
                kind = "sent"
            st = t.get("status", {})
            items.append({"txid": t["txid"], "kind": kind, "live": delta["live"], "vault": delta["vault"], "fee": t.get("fee", 0),
                          "confirmed": bool(st.get("confirmed")), "time": st.get("block_time") or int(time.time())})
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
