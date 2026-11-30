// BTC/USD price for display only. Amounts are always entered and sent in BTC, so a
// wrong or missing price can never change what is sent. No dependencies.
//
// Fidelock first asks your own blockchain server (mempool.space publishes the price);
// these public sources are the backups.

const SOURCES = [
  ['mempool.space', 'https://mempool.space/api/v1/prices', (j) => Number(j.USD)],
  ['Coinbase', 'https://api.coinbase.com/v2/prices/BTC-USD/spot', (j) => Number(j.data.amount)],
  ['Kraken', 'https://api.kraken.com/0/public/Ticker?pair=XBTUSD', (j) => Number(j.result.XXBTZUSD.c[0])],
];

export const saneUsd = (usd) => Number.isFinite(usd) && usd >= 100 && usd <= 100000000;

// Returns { usd, source } from the first public source with a sane answer.
export async function fetchUsdPrice() {
  let lastErr;
  for (const [source, url, read] of SOURCES) {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), 8000);
    try {
      const res = await fetch(url, { signal: ctl.signal, credentials: 'omit', referrerPolicy: 'no-referrer', cache: 'no-store' });
      if (!res.ok) throw new Error(`${source} answered ${res.status}`);
      const usd = read(await res.json());
      if (!saneUsd(usd)) throw new Error(`${source} sent an unusable price`);
      return { usd, source };
    } catch (e) { lastErr = e; } finally { clearTimeout(timer); }
  }
  throw new Error('Could not get the BTC price. (' + (lastErr && lastErr.message) + ')');
}

// "$1,234.56" for an amount in sats at a given BTC price.
export function formatUsd(sats, usdPerBtc) {
  const usd = (sats / 1e8) * usdPerBtc;
  if (usd !== 0 && Math.abs(usd) < 0.01) return (usd < 0 ? '-' : '') + '<$0.01';
  return usd.toLocaleString('en-US', { style: 'currency', currency: 'USD' });
}
