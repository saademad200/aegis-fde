# Vendored static assets

| File | Version | Source | Integrity |
|---|---|---|---|
| `htmx.min.js` | htmx.org 2.0.11 | `npm pack htmx.org@2.0.11` (tarball verified against registry `sha512-Thx/WtpeOQqSrqBCw/A1cwGJGg4UrVa3+sW0GmrM3p4gJgO89ecH4qtbnyzDDWFvBTqjnIMCgELTNt636dtamA==`) | `sha256-1v3HXyBOa976mbab8ebUrGm4o2T3eSn0XBNHa0AA9xc=` (used as the `<script integrity>` attribute) |

License: see `htmx.LICENSE` (Zero-Clause BSD). Served same-origin so the console CSP can stay `script-src 'self'`.
To upgrade: re-run `npm pack`, update this table, and update `HTMX_SRI` in `console.py`.
