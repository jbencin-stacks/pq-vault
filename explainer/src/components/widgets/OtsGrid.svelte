<script lang="ts">
  // A one-time key in three steps: make the key, sign, verify. Each of the
  // 51 columns is one hash chain.
  import { demoTree } from "../../lib/demo.ts";
  import { CHAINS, digits, equal, MAX_DIGIT, MESSAGE_CHAINS, messageHash, otsCandidate, toHex, utf8 } from "../../lib/lms.ts";

  const STEPS = ["1. Make the key", "2. Sign", "3. Verify"];
  const [MAKE, SIGN, VERIFY] = [0, 1, 2];

  let step = $state(MAKE);
  let message = $state("Send 10 STX to Alice");
  let selected = $state(7);

  const key = demoTree().leaf(0);
  const publicKey = key.publicKey();

  const q = $derived(messageHash(key.iq, key.randomizer(), utf8(message)));
  const row = $derived(digits(q));
  const signerSteps = $derived(row.reduce((sum, digit) => sum + digit, 0));
  const chainValues = $derived(key.positions(selected));
  /** The key a verifier arrives at from the signature alone */
  const computed = $derived(otsCandidate(key.iq, utf8(message), key.sign(utf8(message))));

  const CELL = 16;
  const ROW = 13;
  const TOP = 84;
  const MIDDLE = 440;
  const x = (i: number) => 30 + i * CELL + (i >= MESSAGE_CHAINS ? 14 : 0);
  const y = (j: number) => TOP + (MAX_DIGIT - j) * ROW;

  /** What cell `j` of a chain that signs `digit` is, at the current step. */
  function cell(digit: number, j: number) {
    if (step === MAKE) return "secret";
    if (j === digit) return "sig";
    if (j < digit) return step === SIGN ? "secret" : "unknown";
    return step === SIGN ? "unused" : "calc";
  }
</script>

<figure class="widget">
  <div class="widget-title">
    <strong>One key: made, used to sign, and checked</strong>
    <span>The demo's first one-time key</span>
  </div>
  <div class="controls">
    <div class="field">
      <span id="ots-step">Step</span>
      <div class="segmented" role="group" aria-labelledby="ots-step">
        {#each STEPS as name, n}
          <button id="ots-step-{n}" aria-pressed={n === step} onclick={() => (step = n)}>{name}</button>
        {/each}
      </div>
    </div>
    {#if step !== MAKE}
      <label class="field grow" for="ots-message">
        Message
        <input id="ots-message" type="text" bind:value={message} autocomplete="off" spellcheck="false" />
      </label>
      <label class="field" for="ots-chain">
        Chain to inspect: {selected}
        <input id="ots-chain" type="range" min="0" max={CHAINS - 1} bind:value={selected} />
      </label>
    {/if}
  </div>
  <div class="diagram">
    <svg viewBox="0 0 880 334" role="img" aria-label="51 columns of 16 cells. Each column is a hash chain. Step {STEPS[step]}">
      <defs>
        <marker id="ots-arrow" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="8" markerHeight="8" orient="auto">
          <path d="M0 0 8 4 0 8z" fill="context-stroke" />
        </marker>
      </defs>

      <!-- The public key, and the one hash that makes it from the 51 ends -->
      <g class="key" class:dim={step === SIGN}>
        <rect x={MIDDLE - 200} y="4" width="400" height="42" rx="8" />
        <text class="key-label" x={MIDDLE} y="21" text-anchor="middle">
          {step === VERIFY ? "The verifier's result: equal to the public key" : "One-time public key: 24 bytes, published"}
        </text>
        <text class="mono key-value" x={MIDDLE} y="38" text-anchor="middle">{toHex(step === VERIFY ? computed : publicKey)}</text>
      </g>
      {#if step !== SIGN}
        <path class="funnel" d="M{x(0)} {TOP - 4} v-8 H{x(50) + CELL - 3} v8" />
        <line class="funnel" x1={MIDDLE} y1={TOP - 12} x2={MIDDLE} y2="50" marker-end="url(#ots-arrow)" />
        <text class="funnel-label" x={MIDDLE + 10} y={TOP - 18}>one hash of all 51 chain ends</text>
      {/if}

      <text class="axis" x="22" y={y(MAX_DIGIT) + 10} text-anchor="end">15</text>
      <text class="axis" x="22" y={y(0) + 10} text-anchor="end">0</text>
      {#each row as digit, i}
        <g class="column" class:selected={step !== MAKE && i === selected}>
          {#each { length: MAX_DIGIT + 1 } as _, j}
            <rect class="cell {cell(digit, j)}" x={x(i)} y={y(j)} width={CELL - 3} height={ROW - 3} rx="2" />
          {/each}
          {#if step !== MAKE}
            <text class="mono digit" x={x(i) + CELL / 2 - 1} y={y(0) + 28} text-anchor="middle">{digit.toString(16)}</text>
            <!-- svelte-ignore a11y_no_static_element_interactions, a11y_click_events_have_key_events -->
            <rect class="hit" x={x(i) - 1.5} y={TOP - 3} width={CELL} height="244" onmouseenter={() => (selected = i)} onclick={() => (selected = i)} />
          {/if}
        </g>
      {/each}
      {#if step === MAKE}
        <text class="axis" x={MIDDLE} y={y(0) + 30} text-anchor="middle">
          51 chains. Row 0 holds their secret starts, and row 15 their ends.
        </text>
      {:else}
        <text class="group" x={(x(0) + x(47) + CELL) / 2} y={y(0) + 46} text-anchor="middle">48 digits of the message hash</text>
        <text class="group" x={x(49) + CELL / 2} y={y(0) + 46} text-anchor="middle">checksum</text>
      {/if}
    </svg>
  </div>
  <p class="key-chips">
    {#if step === MAKE}
      <span class="chip role-secret">Known only to the signer</span>
      <span class="chip role-public">Published</span>
    {:else if step === SIGN}
      <span class="chip role-secret">Still secret</span>
      <span class="chip role-sig">In the signature</span>
      <span class="chip">Not used for signing</span>
    {:else}
      <span class="chip">Unknown to the verifier</span>
      <span class="chip role-sig">In the signature</span>
      <span class="chip role-calc">Hashed by the verifier</span>
    {/if}
  </p>
  <div class="readouts">
    {#if step === MAKE}
      <div class="readout role-secret">
        <span>Hashes to walk 51 chains to their ends</span>
        <b class="big">765</b>
      </div>
      <div class="readout role-public">
        <span>Hashes to turn the 51 ends into the public key</span>
        <b class="big">1</b>
      </div>
      <div class="readout">
        <span>Chain values that are published</span>
        <b class="big">None</b>
      </div>
    {:else if step === SIGN}
      <div class="readout">
        <span>Message hash, then the checksum's 3 digits</span>
        <output for="ots-message">{toHex(q)} + {row.slice(MESSAGE_CHAINS).map((d) => d.toString(16)).join("")}</output>
      </div>
      <div class="readout role-sig">
        <span>Chain {selected} signs digit {row[selected]}, so the signature holds its value {row[selected]}</span>
        <output for="ots-chain ots-message">{toHex(chainValues[row[selected]])}</output>
      </div>
      <div class="readout role-sig">
        <span>Signature: 51 values of 24 bytes, a 24-byte randomizer and a 4-byte type</span>
        <b class="big">1,252 bytes</b>
      </div>
    {:else}
      <div class="readout role-calc">
        <span>Chain {selected}: hashes from value {row[selected]} to the end</span>
        <b class="big">{MAX_DIGIT - row[selected]}</b>
      </div>
      <div class="readout role-calc">
        <span>Hashes to finish all 51 chains, then 1 for the ends</span>
        <b class="big">{CHAINS * MAX_DIGIT - signerSteps} + 1</b>
      </div>
      <div class="readout" class:role-public={equal(computed, publicKey)} class:role-bad={!equal(computed, publicKey)}>
        <span>Result against the published key</span>
        <b class="big">{equal(computed, publicKey) ? "Equal: valid" : "Different"}</b>
      </div>
    {/if}
  </div>
  <figcaption>
    {#if step === MAKE}
      This happens before there is any message. The signer walks every chain from its secret start to its end, then
      hashes the 51 ends into one 24-byte value. That value is the public key, and it is the only thing published. The
      ends themselves are not.
    {:else if step === SIGN}
      Each digit of the message hash picks one value from its chain: digit 9 picks value 9. Those 51 values are the
      signature. Type a different message and every column moves.
    {:else}
      The verifier has only the signature and the public key. It hashes each signature value the rest of the way up its
      chain, hashes the 51 ends it arrives at, and accepts if the result is the public key. It never learns anything
      below the signature's values.
    {/if}
  </figcaption>
</figure>

<style>
  svg {
    min-width: 46rem;
  }

  .key rect {
    fill: var(--public-soft);
    stroke: var(--public);
    stroke-width: 1.5;
  }

  .key-label {
    font-size: 12.5px;
    font-weight: 600;
    fill: var(--public);
  }

  .key-value {
    font-size: 11.5px;
  }

  .key.dim {
    opacity: 0.45;
  }

  .funnel {
    fill: none;
    stroke: var(--public);
    stroke-width: 1.5;
  }

  .funnel-label {
    font-size: 12.5px;
    font-weight: 500;
    fill: var(--public);
  }

  .cell.secret {
    fill: var(--secret-soft);
  }

  .cell.sig {
    fill: var(--sig);
  }

  .cell.calc {
    fill: var(--calc);
    opacity: 0.55;
  }

  .cell.unused,
  .cell.unknown {
    fill: var(--sunken);
  }

  .hit {
    fill: transparent;
    cursor: pointer;
  }

  .column.selected .hit {
    fill: none;
    stroke: var(--accent);
    stroke-width: 1.5;
  }

  .digit {
    font-size: 12px;
    fill: var(--muted);
  }

  .column.selected .digit {
    fill: var(--accent);
    font-weight: 600;
  }

  .axis,
  .group {
    font-size: 12.5px;
    fill: var(--muted);
  }

  .group {
    font-weight: 600;
  }

  .key-chips {
    display: flex;
    flex-wrap: wrap;
    gap: 0.3rem 1.1rem;
  }
</style>
