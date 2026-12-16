<script lang="ts">
  // A whole one-time signature: 51 chains, one column each.
  import { demoTree } from "../../lib/demo.ts";
  import { CHAINS, digits, MAX_DIGIT, MESSAGE_CHAINS, messageHash, toHex, utf8 } from "../../lib/lms.ts";

  let message = $state("Send 10 STX to Alice");
  let selected = $state(7);

  const key = demoTree().leaf(0);
  const publicKey = key.publicKey();

  const q = $derived(messageHash(key.iq, key.randomizer(), utf8(message)));
  const row = $derived(digits(q));
  const signerSteps = $derived(row.reduce((sum, digit) => sum + digit, 0));
  const chainValues = $derived(key.positions(selected));

  const CELL = 16;
  const ROW = 13;
  const TOP = 50;
  const x = (i: number) => 30 + i * CELL + (i >= MESSAGE_CHAINS ? 14 : 0);
  const y = (j: number) => TOP + (MAX_DIGIT - j) * ROW;
  const role = (digit: number, j: number) => (j === MAX_DIGIT ? "public" : j < digit ? "secret" : j === digit ? "sig" : "calc");
</script>

<figure class="widget">
  <div class="widget-title">
    <strong>A whole one-time signature</strong>
    <span>Leaf 0 of the demo key</span>
  </div>
  <div class="controls">
    <label class="field grow" for="ots-message">
      Message
      <input id="ots-message" type="text" bind:value={message} autocomplete="off" spellcheck="false" />
    </label>
    <label class="field" for="ots-chain">
      Chain to inspect: {selected}
      <input id="ots-chain" type="range" min="0" max={CHAINS - 1} bind:value={selected} />
    </label>
  </div>
  <div class="diagram">
    <svg viewBox="0 0 880 292" role="img" aria-label="51 columns of 16 cells. Each column is a hash chain, marked at the digit it signs.">
      <text class="group" x={(x(0) + x(47) + CELL) / 2} y="14" text-anchor="middle">48 digits of the message hash</text>
      <text class="group" x={x(49) + CELL / 2} y="14" text-anchor="middle">checksum</text>
      <text class="axis" x="22" y={y(MAX_DIGIT) + 10} text-anchor="end">15</text>
      <text class="axis" x="22" y={y(0) + 10} text-anchor="end">0</text>
      {#each row as digit, i}
        <g class="column" class:selected={i === selected}>
          <text class="mono digit" x={x(i) + CELL / 2 - 1} y="36" text-anchor="middle">{digit.toString(16)}</text>
          {#each { length: MAX_DIGIT + 1 } as _, j}
            <rect class="cell role-{role(digit, j)}" class:revealed={j === digit} x={x(i)} y={y(j)} width={CELL - 3} height={ROW - 3} rx="2" />
          {/each}
          <!-- svelte-ignore a11y_no_static_element_interactions, a11y_click_events_have_key_events -->
          <rect class="hit" x={x(i) - 1.5} y="22" width={CELL} height="244" onmouseenter={() => (selected = i)} onclick={() => (selected = i)} />
        </g>
      {/each}
      <text class="axis" x={(x(0) + x(50) + CELL) / 2} y="282" text-anchor="middle">
        Row 15 holds the 51 chain ends. Their hash is the one-time public key.
      </text>
    </svg>
  </div>
  <div class="readouts">
    <div class="readout">
      <span>Message hash, with the checksum's 3 digits</span>
      <output for="ots-message">{toHex(q)} + {row.slice(MESSAGE_CHAINS).map((d) => d.toString(16)).join("")}</output>
    </div>
    <div class="readout role-sig">
      <span>Chain {selected} signs digit {row[selected]}, so the signature holds its value {row[selected]}</span>
      <output for="ots-chain ots-message">{toHex(chainValues[row[selected]])}</output>
    </div>
    <div class="readout role-public">
      <span>One-time public key</span>
      <b>{toHex(publicKey)}</b>
    </div>
  </div>
  <div class="readouts">
    <div class="readout role-secret">
      <span>Hashes by the signer</span>
      <b class="big">{signerSteps}</b>
    </div>
    <div class="readout role-calc">
      <span>Hashes by the verifier</span>
      <b class="big">{CHAINS * MAX_DIGIT - signerSteps}</b>
    </div>
    <div class="readout role-sig">
      <span>Signature: 51 values of 24 bytes, a 24-byte randomizer and a 4-byte type</span>
      <b class="big">1,252 bytes</b>
    </div>
  </div>
  <figcaption>
    Type a different message and every column moves. The signer and the verifier always make 765 chain hashes between
    them, 15 for each chain.
  </figcaption>
</figure>

<style>
  svg {
    min-width: 46rem;
  }

  .cell {
    fill: var(--role-soft);
  }

  .cell.revealed,
  .cell.role-public {
    fill: var(--role);
  }

  .cell.role-calc {
    fill: var(--calc-soft);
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
</style>
