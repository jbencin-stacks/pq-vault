# pqSTX explained

A static site that explains the pqSTX vault with interactive diagrams,
published at <https://pqstx-explainer.jeff-4ed.workers.dev/>. It has two
independent sections:

| Section | Pages | Covers |
|---|---|---|
| How LMS works | `src/pages/lms` | Hash chains, one-time signatures, the Merkle tree |
| How the vault works | `src/pages/vault` | The two signatures, leaves and key rotation, signed messages, key derivation, reference |

## Commands

Requires Node.js 22.23.4 or later.

```sh
npm install
npm run dev      # serve the site locally, with live reload
npm run build    # write the static site to dist/
npm run preview  # serve dist/
npm run check    # type-check the pages and diagrams
npm test         # check the LMS code against the contract's test vector
```

`dist/` is plain HTML, CSS and JavaScript, and any static host can serve it.
If the site is served from a subpath, set `SITE_BASE` when building:

```sh
SITE_BASE=/pq-vault/ npm run build
```

## Deploying

The site is set up for Cloudflare Workers, which builds it from the repository
and serves `dist/` as static assets. `wrangler.jsonc` configures that. In the
Worker's build settings:

| Setting | Value |
|---|---|
| Root directory | `explainer` |
| Build command | `npm run build` |
| Deploy command | `npx wrangler deploy` |

The Worker's name in the dashboard must be the `name` in `wrangler.jsonc`.

## Layout

| Path | Holds |
|---|---|
| `src/data/nav.ts` | The sections and chapters, in reading order. Add a page here and in `src/pages` |
| `src/layouts` | The page frame, and the chapter layout with its sidebar and next/previous links |
| `src/components/widgets` | The interactive diagrams, as Svelte components |
| `src/components` | Diagrams that do not need JavaScript |
| `src/lib/lms.ts` | LMS and LM-OTS signing and verification, which the diagrams draw from |
| `src/lib/forge.ts` | How much work a forgery takes after a one-time key signs more than once |
| `src/lib/vault.ts` | The rules of `use-leaf` in `pqstx.clar`, for the vault diagram |
| `src/styles/global.css` | Colors, type and the shared look of the diagrams |

## How it is built

- [Astro](https://astro.build) renders every page to HTML at build time.
  Pages ship no JavaScript except for their diagrams.
- The diagrams are [Svelte](https://svelte.dev) components. Astro renders
  them at build time too, so a page is complete before its scripts load.
- The diagrams show real values. `src/lib/lms.ts` is a browser port of the
  signer in `clarity/tests/helpers`, for one-time keys of width 4 only.
  `npm test` checks that it gives the public key of the test vector in
  `clarity/contracts/pqstx.clar`.
- Four colors mean the same thing in every diagram: secret, in the
  signature, computable by anyone, and public key. They are defined once, in
  `src/styles/global.css`.

The signer here exists to draw diagrams. It is not hardened for use with real
funds.

## Keeping it in step with the contracts

The site restates facts from `clarity/README.md` and the comments in
`clarity/contracts`. When those change, check these:

| Fact | Where it is on the site |
|---|---|
| Calls, results and error codes | `src/pages/vault/index.astro`, `src/pages/vault/reference.astro` |
| Leaf rules | `src/lib/vault.ts`, `src/pages/vault/leaves.astro` |
| Heights, widths, chain counts and sizes | `src/pages/lms/index.astro`, `src/pages/lms/one-time-signatures.astro`, `src/pages/lms/merkle-tree.astro`, `src/components/widgets/OtsGrid.svelte`, `src/components/widgets/SignatureMap.svelte`, `src/components/PublicKeyMap.astro`, `src/pages/vault/leaves.astro`, `src/pages/vault/reference.astro`, `src/pages/index.astro`, `src/data/nav.ts` |
| Fields of the signed messages | `src/components/widgets/MessageExplorer.svelte`, `src/pages/vault/messages.astro` |
| Key derivation and its test vector | `src/components/DerivationFlow.astro`, `src/pages/vault/key-derivation.astro`, `src/lib/lms.test.ts` |
| Costs | `src/components/CostBars.astro`, `src/pages/vault/reference.astro`, `src/pages/vault/leaves.astro` |
| Contracts and testnet address | `src/pages/vault/reference.astro`, `src/data/deployment.ts` |
