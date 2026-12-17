<script lang="ts">
  // What the bytes of an LMS signature are, for each height of tree and each
  // width of digit that the vault takes.
  import { HASH_LEN, HEIGHTS } from "../../lib/lms.ts";

  // A one-time key whose digits are `bits` wide has `chains` chains of `steps` steps
  const WIDTHS = [
    { bits: 4, chains: 51, steps: 15 },
    { bits: 8, chains: 26, steps: 255 },
  ];

  let height = $state(5);
  // Not a deep proxy, so that it can be compared with the entries of `WIDTHS`
  let width = $state.raw(WIDTHS[0]);

  const signatures = $derived(2 ** height);
  // For each leaf: the chain starts, every step of every chain, the one-time
  // public key and the leaf's hash. Then every node above the leaves.
  const keyHashes = $derived(2 ** height * (width.chains * (width.steps + 1) + 2) + 2 ** height - 1);

  const parts = $derived([
    { name: "Leaf number", bytes: 4, cells: 0, kind: "meta" },
    { name: "One-time type", bytes: 4, cells: 0, kind: "meta" },
    { name: "Randomizer", bytes: HASH_LEN, cells: 1, kind: "random" },
    { name: `${width.chains} chain values`, bytes: width.chains * HASH_LEN, cells: width.chains, kind: "chains" },
    { name: "Tree type", bytes: 4, cells: 0, kind: "meta" },
    { name: `${height} sibling hashes`, bytes: height * HASH_LEN, cells: height, kind: "path" },
  ]);
  const bytes = $derived(parts.reduce((sum, part) => sum + part.bytes, 0));

  const round = (n: number) => Number(n.toPrecision(2)).toLocaleString("en-US");
  const count = (n: number) =>
    n >= 1e9
      ? `${round(n / 1e9)} billion`
      : n >= 1e6
        ? `${round(n / 1e6)} million`
        : n >= 1e4
          ? `${round(n / 1e3)} thousand`
          : n.toLocaleString("en-US");
</script>

<figure class="widget">
  <div class="widget-title">
    <strong>The bytes of a signature</strong>
    <span>Each square is 24 bytes</span>
  </div>
  <div class="controls">
    <div class="field">
      <span id="sigmap-height">Height of the tree</span>
      <div class="segmented" role="group" aria-labelledby="sigmap-height">
        {#each HEIGHTS as h}
          <button id="sigmap-height-{h}" aria-pressed={h === height} onclick={() => (height = h)}>{h}</button>
        {/each}
      </div>
    </div>
    <div class="field">
      <span id="sigmap-width">Bits in a digit</span>
      <div class="segmented" role="group" aria-labelledby="sigmap-width">
        {#each WIDTHS as option}
          <button id="sigmap-width-{option.bits}" aria-pressed={option === width} onclick={() => (width = option)}>
            {option.bits}
          </button>
        {/each}
      </div>
    </div>
  </div>
  <div class="parts">
    {#each parts as part}
      <div class="part {part.kind}">
        <div class="cells">
          {#if part.cells === 0}
            <i class="small"></i>
          {/if}
          {#each { length: part.cells } as _}
            <i></i>
          {/each}
        </div>
        <span>{part.name}<br />{part.bytes.toLocaleString("en-US")} bytes</span>
      </div>
    {/each}
  </div>
  <div class="readouts">
    <div class="readout role-sig">
      <span>Signature</span>
      <b class="big">{bytes.toLocaleString("en-US")} bytes</b>
    </div>
    <div class="readout">
      <span>Signatures the key can make</span>
      <b class="big">{signatures.toLocaleString("en-US")}</b>
    </div>
    <div class="readout">
      <span>Hashes to make the key</span>
      <b class="big">{count(keyHashes)}</b>
    </div>
  </div>
  <figcaption>
    A taller tree adds only one hash to the signature for each level, but making the key means building every leaf, so
    that work doubles with each level. Digits of 8 bits take 25 chain values out of the signature, and make every leaf
    cost about eight times as many hashes.
  </figcaption>
</figure>

<style>
  .parts {
    display: flex;
    flex-wrap: wrap;
    gap: 1rem 0.9rem;
    align-items: flex-start;
  }

  .part {
    display: flex;
    flex-direction: column;
    gap: 0.35rem;
    max-width: 100%;
  }

  .part > span {
    font-size: 0.78rem;
    line-height: 1.3;
    color: var(--muted);
  }

  .cells {
    display: flex;
    flex-wrap: wrap;
    gap: 3px;
    min-height: 1.05rem;
  }

  i {
    width: 1.05rem;
    height: 1.05rem;
    border-radius: 3px;
    background: var(--sig);
  }

  i.small {
    width: 0.3rem;
    background: var(--ink);
  }

  .random i {
    background: var(--calc);
  }

  .path i {
    background: var(--sig-soft);
    border: 2px solid var(--sig);
  }

  .chains {
    flex: 1 1 20rem;
  }
</style>
