# Career Application Hub — encrypted static vault

The public repository contains a generic unlock screen, application loader and authenticated encrypted payload. Personal information and files must never be committed in plaintext. The unlock key is distributed separately to the owner; it is not included here. HTTPS and a current browser with Web Crypto and DecompressionStream are required.

The snapshot uses AES-256-GCM with a random nonce and salt, PBKDF2-HMAC-SHA-256 (600,000 iterations), and a strong randomly generated unlock key. Browser edits are encrypted with fresh nonces before local storage. Locking removes decrypted UI. GitHub Pages is public: security depends on protecting the key, trusted hosted code and the user's browser. No account authentication, server database or automatic cross-device sync is included. Export private backups separately.

Deploy from the main branch, root directory, via GitHub Pages settings. Only the files in this repository are intended for public hosting.
