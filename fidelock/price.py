"""BTC/USD price for display only (amounts are always in BTC). Standard library only."""

import json
import math
import urllib.request

SOURCES = [
    ("mempool.space", "https://mempool.space/api/v1/prices", lambda j: float(j["USD"])),
    ("Coinbase", "https://api.coinbase.com/v2/prices/BTC-USD/spot", lambda j: float(j["data"]["amount"])),
    ("Kraken", "https://api.kraken.com/0/public/Ticker?pair=XBTUSD", lambda j: float(j["result"]["XXBTZUSD"]["c"][0])),
]


def fetch_usd_price():
    """Returns (usd_per_btc, source) from the first source with a sane answer, or None."""
    for source, url, read in SOURCES:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Fidelock"})
            with urllib.request.urlopen(req, timeout=8) as r:
                usd = read(json.loads(r.read(65536)))
            if math.isfinite(usd) and 100 <= usd <= 100_000_000:
                return usd, source
        except Exception:
            continue
    return None


def format_usd(sats, usd_per_btc):
    usd = sats / 1e8 * usd_per_btc
    if usd != 0 and abs(usd) < 0.01:
        return ("-" if usd < 0 else "") + "<$0.01"
    return ("-" if usd < 0 else "") + f"${abs(usd):,.2f}"
