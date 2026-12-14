# Security Policy

This is a static, client-side reader. There is no server and no account system:
the password never leaves the browser, keys are derived locally with
PBKDF2-SHA256, and content is decrypted in memory with AES-256-GCM.

## Reporting a vulnerability
Please open a GitHub issue describing the problem (without posting any password
or decrypted content), or contact the maintainer through the GitHub profile.
Security reports about the key-derivation parameters, lazy-decryption flow, or
content leaking into browser storage / network requests are especially welcome.

## Scope
- In scope: `index.html`, `boot.js`, `styles.css` (the reader code).
- Out of scope: the encrypted content bundles under `enc/`.
