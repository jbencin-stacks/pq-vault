<script lang="ts">
  // Two inputs side by side: change one character and about half of the 192
  // output bits flip.
  import { hash, toHex, utf8 } from "../../lib/lms.ts";

  let a = $state("Send 10 STX to Alice");
  let b = $state("Send 10 STX to Alicf");

  const bits = (bytes: Uint8Array) => Array.from(bytes).flatMap((byte) => Array.from({ length: 8 }, (_, k) => (byte >> (7 - k)) & 1));

  const hashA = $derived(hash(utf8(a)));
  const hashB = $derived(hash(utf8(b)));
  const bitsA = $derived(bits(hashA));
  const bitsB = $derived(bits(hashB));
  const changed = $derived(bitsA.filter((bit, i) => bit !== bitsB[i]).length);

  // 48 bits to a row
  const COLS = 48;
  const CELL = 18;
</script>

<figure class="widget">
  <div class="widget-title">
    <strong>Change the input, scramble the output</strong>
    <span>SHA-256, first 192 bits</span>
  </div>
  <div class="controls">
    <label class="field grow" for="avalanche-a">
      Input A
      <input id="avalanche-a" type="text" bind:value={a} autocomplete="off" spellcheck="false" />
    </label>
    <label class="field grow" for="avalanche-b">
      Input B
      <input id="avalanche-b" type="text" bind:value={b} autocomplete="off" spellcheck="false" />
    </label>
  </div>
  <div class="readouts">
    <div class="readout">
      <span>Hash of A</span>
      <output for="avalanche-a">{toHex(hashA)}</output>
    </div>
    <div class="readout">
      <span>Hash of B</span>
      <output for="avalanche-b">{toHex(hashB)}</output>
    </div>
  </div>
  <div class="diagram">
    <svg viewBox="0 0 {COLS * CELL} {4 * CELL}" role="img" aria-label="The 192 bits of hash B. {changed} of them differ from hash A.">
      {#each bitsB as bit, i}
        <rect
          x={(i % COLS) * CELL + 1.5}
          y={Math.floor(i / COLS) * CELL + 1.5}
          width={CELL - 3}
          height={CELL - 3}
          rx="3"
          class:on={bit === 1}
          class:flipped={bit !== bitsA[i]}
        />
      {/each}
    </svg>
  </div>
  <figcaption>
    The 192 bits of hash B. Filled squares are ones. <b class="flip">{changed} of 192</b> bits differ from hash A{a === b
      ? ", because the inputs are the same."
      : ". Any change to the input flips about half of them, with no pattern to which."}
  </figcaption>
</figure>

<style>
  svg {
    min-width: 30rem;
  }

  rect {
    fill: var(--sunken);
    stroke: var(--rule);
    stroke-width: 1;
  }

  rect.on {
    fill: var(--calc);
    stroke: var(--calc);
  }

  rect.flipped {
    stroke: var(--accent);
    stroke-width: 2.5;
  }

  rect.on.flipped {
    fill: var(--accent);
  }

  .flip {
    color: var(--accent);
  }
</style>
