<script lang="ts">
  // A small version of the checksum: four message digits and the two digits
  // of their checksum. Raising a message digit lowers the checksum, and a
  // lower checksum needs some chain to go backward.
  import { MAX_DIGIT } from "../../lib/lms.ts";

  const SIGNED = [3, 9, 12, 6];
  let forged = $state([5, 9, 12, 6]);

  const sum = (digits: number[]) => digits.reduce((total, digit) => total + MAX_DIGIT - digit, 0);
  const withChecksum = (digits: number[]) => [...digits, sum(digits) >> 4, sum(digits) & 15];

  const signedRow = withChecksum(SIGNED);
  const forgedRow = $derived(withChecksum(forged));
  const backward = $derived(forgedRow.flatMap((digit, i) => (digit < signedRow[i] ? [i] : [])));
  const same = $derived(forgedRow.every((digit, i) => digit === signedRow[i]));

  const name = (i: number) => (i < 4 ? `Message digit ${i + 1}` : `Checksum digit ${i - 3}`);

  const TOP = 44;
  const ROW = 16;
  const WIDTH = 46;
  const colX = (i: number) => 70 + i * 78 + (i >= 4 ? 34 : 0);
  const rowY = (j: number) => TOP + (MAX_DIGIT - j) * ROW;

  function cell(i: number, j: number) {
    const [from, to] = [signedRow[i], forgedRow[i]];
    if (j === from) return "signed";
    if (j === to) return to > from ? "reach" : "stuck";
    if (j > from && j < to) return "forward";
    if (j < from && j > to) return "backward";
    return "";
  }
</script>

<figure class="widget">
  <div class="widget-title">
    <strong>Why a forger cannot raise a digit</strong>
    <span>A small example: 4 message digits, 2 checksum digits</span>
  </div>
  <div class="controls">
    {#each forged as digit, i}
      <div class="field">
        <span id="checksum-label-{i}">Forged digit {i + 1}</span>
        <div class="stepper" role="group" aria-labelledby="checksum-label-{i}">
          <button id="checksum-down-{i}" disabled={digit === 0} onclick={() => (forged[i] = digit - 1)} aria-label="Lower forged digit {i + 1}">−</button>
          <output>{digit}</output>
          <button id="checksum-up-{i}" disabled={digit === MAX_DIGIT} onclick={() => (forged[i] = digit + 1)} aria-label="Raise forged digit {i + 1}">+</button>
        </div>
      </div>
    {/each}
    <button id="checksum-reset" onclick={() => (forged = [...SIGNED])}>Reset to the signed message</button>
  </div>
  <div class="diagram">
    <svg viewBox="0 0 600 340" role="img" aria-label="Six chains. Each shows the signed digit and the digit a forgery would need.">
      <text class="axis" x="46" y={rowY(MAX_DIGIT) + 12} text-anchor="end">15</text>
      <text class="axis" x="46" y={rowY(0) + 12} text-anchor="end">0</text>
      <text class="group" x={(colX(0) + colX(3) + WIDTH) / 2} y="20" text-anchor="middle">Message digits</text>
      <text class="group" x={(colX(4) + colX(5) + WIDTH) / 2} y="20" text-anchor="middle">Checksum</text>
      {#each signedRow as signed, i}
        {#each { length: MAX_DIGIT + 1 } as _, j}
          <rect class="cell {cell(i, j)}" x={colX(i)} y={rowY(j)} width={WIDTH} height={ROW - 3} rx="3" />
        {/each}
        <text class="digits" class:bad={forgedRow[i] < signed} x={colX(i) + WIDTH / 2} y={rowY(0) + 34} text-anchor="middle">
          {signed}{forgedRow[i] === signed ? "" : ` → ${forgedRow[i]}`}
        </text>
      {/each}
    </svg>
  </div>
  <p class="key">
    <span class="chip role-sig">Signed digit</span>
    <span class="chip role-calc">Forward: anyone can hash there</span>
    <span class="chip role-bad">Backward: impossible</span>
  </p>
  <div class="readouts">
    <div class="readout role-sig">
      <span>Signed checksum</span>
      <b>{sum(SIGNED)} = {signedRow[4]}×16 + {signedRow[5]}</b>
    </div>
    <div class="readout" class:role-bad={backward.length > 0}>
      <span>Checksum the forgery needs</span>
      <b>{sum(forged)} = {forgedRow[4]}×16 + {forgedRow[5]}</b>
    </div>
  </div>
  <figcaption>
    {#if same}
      This is the signed message. Raise one of its digits to try a forgery.
    {:else}
      The forgery fails. {#each backward as i, n}{n > 0 ? " " : ""}{name(i)} would have to go from {signedRow[i]} back to
        {forgedRow[i]}.{/each}
      {#if backward.some((i) => i >= 4)}
        The checksum is how far the message digits are from 15 in total, so when a message digit goes up, the checksum
        goes down.
      {/if}
    {/if}
  </figcaption>
</figure>

<style>
  svg {
    min-width: 30rem;
    max-width: 40rem;
  }

  .stepper {
    display: inline-flex;
    align-items: center;
    gap: 0.3rem;
  }

  .stepper output {
    min-width: 2ch;
    text-align: center;
    font-family: var(--font-mono);
    font-size: 1rem;
    color: var(--ink);
  }

  .stepper button {
    width: 2.1rem;
    padding: 0.3rem 0;
  }

  .key {
    display: flex;
    flex-wrap: wrap;
    gap: 0.3rem 1.1rem;
  }

  .cell {
    fill: var(--sunken);
  }

  .cell.signed {
    fill: var(--sig);
  }

  .cell.forward {
    fill: var(--calc-soft);
  }

  .cell.reach {
    fill: var(--calc);
  }

  .cell.backward {
    fill: var(--bad-soft);
  }

  .cell.stuck {
    fill: var(--bad);
  }

  .axis,
  .group {
    font-size: 13px;
    fill: var(--muted);
  }

  .group {
    font-weight: 600;
  }

  .digits {
    font-family: var(--font-mono);
    font-size: 15px;
    font-weight: 500;
  }

  .digits.bad {
    fill: var(--bad);
  }
</style>
