// @ts-check
import svelte from "@astrojs/svelte";
import { defineConfig } from "astro/config";

// Set SITE_BASE when the site is served from a subpath, such as
// `/pq-vault/` on GitHub Pages.
export default defineConfig({
  base: process.env.SITE_BASE ?? "/",
  trailingSlash: "always",
  // Astro 7.5 drops the space between a line of text and a link that starts
  // the next line when it compresses HTML
  compressHTML: false,
  integrations: [svelte()],
});
