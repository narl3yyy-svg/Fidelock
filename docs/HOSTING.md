# Hosting the web app

The web app is a folder of static files (`web/`). Any web server can host it. It needs no
server-side code and no database. Wallets are stored **in each visitor's own browser**
(IndexedDB) and in the files they download. Nothing reaches the server.

## Use its own subdomain

Host Fidelock on a **dedicated subdomain**, for example `https://wallet.narl3y.bid`, not in a
folder of an existing site such as `https://narl3y.bid/fidelock`.

Browsers isolate stored data by origin (scheme + host + port). On its own subdomain, no
other page or script of your main site can ever read the wallet stored in a visitor's
browser.

HTTPS is required (WebCrypto, the clipboard, the camera and offline mode only work on
secure origins).

## Headers

`web/_headers` sets the security headers for Cloudflare Pages and Workers static assets
(and Netlify). On other servers, send the same headers:

```
Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; connect-src 'self' https: wss: http://127.0.0.1:* http://localhost:*; manifest-src 'self'; worker-src 'self'; media-src 'self' blob:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'
X-Frame-Options: DENY
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Permissions-Policy: camera=(self), microphone=(), geolocation=(), payment=()
Cross-Origin-Opener-Policy: same-origin
Strict-Transport-Security: max-age=63072000; includeSubDomains
```

## Cloudflare (Pages or Workers static assets)

Deploy the contents of `web/` as the site root, for example with Wrangler:

```bash
npx wrangler pages deploy web --project-name fidelock
```

Then add the custom domain `wallet.narl3y.bid` to the project in the Cloudflare dashboard.

## Updates and trust

Whoever controls the hosting can change the code that visitors run. For the strongest
guarantee, users can run the app from files they control: the desktop app on Linux and
macOS, or a copy of `web/` served from their own computer. The service worker keeps the
installed version until a new one is published, and Fidelock never loads code from
anywhere else.
