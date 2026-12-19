# Deployment

Packet Studio 1.0.0 can be hosted as a static site. A private Cloudflare Worker bundle is prepared in this repository and is **not deployed**.

Do not change DNS, billing, paid API subscriptions, repository visibility, or access permissions as part of this release.

## Static site

```bash
npm install
npm test
npm run build
```

`dist/` is the production site. It talks to public advisory APIs from the browser. CISA KEV is not downloaded from the static page (browsers are blocked by cross-origin policy). When NVD includes `cisaExploitAdd`, that fact is still shown. Otherwise KEV stays “not checked.”

No API keys belong in the frontend.

## Private Worker bundle

After `npm run build`:

```bash
node scripts/package-private.mjs
```

That writes `artifacts/worker/index.js`. It serves the static files and proxies only the allowlisted advisory routes under `/intel`, including `/intel/kev`.

`wrangler.toml` is a local sketch:

- `name = "packet-studio-intel"`
- `main = "workers/intel.js"`
- Do not run `wrangler deploy` until hosting is approved.
- If an NVD API key is used later, set it with `wrangler secret put NVD_API_KEY`. Never commit the key.

The existing private demo is left as it was. This repository does not change its URL or access.

## What is blocked without approval

- Publishing the Worker
- DNS or custom-domain changes
- Paid model or NVD key purchases
- Making a private repository public, or the reverse
