# Vendored front-end libraries

Served from this folder so the application works offline and no third-party host can run code in a session.

| File | Source | Version |
|---|---|---|
| bootstrap.min.css, bootstrap.bundle.min.js | jsDelivr, npm package `bootstrap` | 5.3.3 |
| chart.umd.min.js | jsDelivr, npm package `chart.js` | 4.4.1 |
| fonts/*.woff2 | jsDelivr, npm package `@fontsource/ibm-plex-sans` and `@fontsource/ibm-plex-mono` | 5.1.0 |

`SHA256SUMS` records the hashes of the files as downloaded. To check: `cd app/static/vendor && sha256sum -c SHA256SUMS`.
