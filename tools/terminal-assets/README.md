# Terminal browser assets

The control plane embeds committed, same-origin xterm.js assets. Its normal Go
build does not need Node, npm, a CDN, or external browser requests.

To regenerate or verify the exact pinned assets:

```sh
npm ci --ignore-scripts --no-audit --no-fund --prefix tools/terminal-assets
npm run build --prefix tools/terminal-assets
npm run check --prefix tools/terminal-assets
```

The lockfile records npm tarball integrity. `vendor.mjs` checks package versions,
copies only the selected runtime/CSS/license files, removes unserved source-map
references, and produces the SHA-256 manifest in `internal/httpapi/vendor`.
Both packages use the MIT license; copies are retained beside the assets.

Upstream: [xterm.js](https://github.com/xtermjs/xterm.js),
[security guidance](https://xtermjs.org/docs/guides/security/).
