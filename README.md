# dm-study — Dragon Masters Interactive Encrypted Reader

**龙石书屋 · 私密学习站**

> A private, static, client-side encrypted reading site for the full 32-book Dragon Masters family library. No server, no account, no tracking — open the page, enter the family password, and read.

## What it is

- **32 books** — text, high-resolution covers, and voice, all stored encrypted
- **Lock screen first** — nothing readable is rendered before unlock
- **Family-only** — built for home use, not a public library
- **Static site** — vanilla HTML / CSS / JS, no framework, no build step, hosted on GitHub Pages

## How it works

30-second version for reviewers:

1. `index.html` shows the lock screen and loads `boot.js`.
2. The family password is turned into a key in the browser with **PBKDF2-SHA256** (salt + iteration count from `enc/manifest.json`), via WebCrypto. The password is never sent anywhere.
3. That key decrypts `enc/app_bundle.enc` (a gzipped JSON bundle: shell HTML + scripts) and `enc/heroes.enc` (the cover-image pack).
4. Chapter, image, and audio assets are decrypted lazily, on demand — per-book packs under `enc/` (`hd_b*.enc`, `enc/ch/*`) — with fetch retry, an in-memory cache, and a small custom binary archive format (`count`, `name length`, `name`, `data length`, `data`).

## Security model

- **AES-256-GCM**, 12-byte IV prepended to each ciphertext
- **PBKDF2-SHA256** key derivation, salt and iterations in the public manifest
- Decryption happens only in the browser, with `crypto.subtle`
- “Remember this device” stores the *derived key* in `localStorage`, not the password
- `robots.txt` + `noindex, nofollow` — the site is not meant to be indexed
- If the password is lost, the content cannot be recovered — there is no reset

## Project layout

```text
index.html       # lock screen + app root
boot.js          # unlock, key derivation, decrypt + launch
styles.css       # mobile-first reader styles
.nojekyll        # GitHub Pages: serve as-is
robots.txt       # noindex / nofollow
enc/
  manifest.json  # salt, iterations, asset map (public, no secrets)
  app_bundle.enc # gzipped JSON: shell HTML + scripts
  heroes.enc     # cover-image pack
  hd_b*.enc      # per-book HD packs
  ch/            # per-chapter encrypted assets
```

## Run it

GitHub Pages (recommended — WebCrypto needs a secure context):

1. Enable Pages for the `main` branch.
2. Open the site over HTTPS.
3. Enter the family password.

Locally, serve the folder over HTTP on localhost, for example:

```bash
python3 -m http.server 8000
# open http://localhost:8000
```

No install step, no environment variables, no backend to run.

## Notes / limitations

- **No public demo without the password** — the encrypted blobs are opaque by design, so reviewers should judge the code and the flow in `boot.js`, not the hidden content.
- Content is a private family copy; do not share the password or the decrypted files.
- Current version: v32, 32 books active.
