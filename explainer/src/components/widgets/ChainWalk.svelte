<script lang="ts">
  // One hash chain. The signer reveals the value `digit` steps along, and the
  // verifier walks the rest of the way to the public end.
  import { demoTree } from "../../lib/demo.ts";
  import { MAX_DIGIT, toHex } from "../../lib/lms.ts";

  let digit = $state(6);

  const positions = demoTree().leaf(0).positions(0);

  const X0 = 36;
  const STEP = 55.2;
  const Y = 104;
  const R = 19;
  const x = (j: number) => X0 + j * STEP;

  const role = (j: number) => (j === MAX_DIGIT ? "public" : j < digit ? "secret" : j === digit ? "sig" : "calc");
  const higher = $derived(
    digit === MAX_DIGIT ? "" : digit === MAX_DIGIT - 1 ? "15" : `${digit + 1} to 15`,
  );
</script>

<figure class="widget">
  <div class="widget-title">
    <strong>Signing one digit with a hash chain</strong>
    <span>Chain 0 of the demo key</span>
  </div>
  <div class="controls">
    <label class="field grow" for="chain-digit">
      Digit to sign: {digit}
      <input id="chain-digit" type="range" min="0" max={MAX_DIGIT} bind:value={digit} />
    </label>
  </div>
  <div class="diagram">
    <svg viewBox="0 0 900 200" role="img" aria-label="A chain of 16 values. The signer reveals value {digit}.">
      <defs>
        <marker id="chain-arrow" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto">
          <path d="M0 0 8 4 0 8z" fill="var(--calc)" />
        </marker>
      </defs>

      <!-- Who walks which part -->
      {#if digit > 0}
        <path class="span role-secret" d="M{x(0)} 56 v-10 H{x(digit)} v10" />
        <text class="span-label role-secret" x={(x(0) + x(digit)) / 2} y="36" text-anchor="middle">
          signer: {digit} {digit === 1 ? "step" : "steps"}
        </text>
      {/if}
      {#if digit < MAX_DIGIT}
        <path class="span role-calc" d="M{x(digit)} 152 v10 H{x(MAX_DIGIT)} v-10" />
        <text class="span-label role-calc" x={(x(digit) + x(MAX_DIGIT)) / 2} y="182" text-anchor="middle">
          verifier: {MAX_DIGIT - digit} {MAX_DIGIT - digit === 1 ? "step" : "steps"}
        </text>
      {/if}

      {#each positions as value, j}
        {#if j < MAX_DIGIT}
          <line class="step" x1={x(j) + R + 2} y1={Y} x2={x(j + 1) - R - 3} y2={Y} marker-end="url(#chain-arrow)" />
        {/if}
        <g class="node role-{role(j)}" class:revealed={j === digit}>
          <circle cx={x(j)} cy={Y} r={R} />
          <text x={x(j)} y={Y + 5} text-anchor="middle">{j}</text>
          <text class="mono value" x={x(j)} y={Y + 38} text-anchor="middle">
            {role(j) === "secret" ? "····" : toHex(value).slice(0, 4)}
          </text>
        </g>
      {/each}
    </svg>
  </div>
  <div class="readouts">
    <div class="readout role-sig">
      <span>The signature for digit {digit}: value {digit}</span>
      <output for="chain-digit">{toHex(positions[digit])}</output>
    </div>
    <div class="readout role-public">
      <span>The public key: value 15</span>
      <b>{toHex(positions[MAX_DIGIT])}</b>
    </div>
  </div>
  <figcaption>
    {#if digit === MAX_DIGIT}
      Signing 15 reveals the end of the chain, which is already public. The verifier has nothing left to hash.
    {:else if digit === 0}
      Signing 0 reveals the start of the chain. Anyone can hash forward from it to every other value, so this signature
      also works as a signature of any digit at all.
    {:else}
      Each arrow is one hash. From value {digit} anyone can hash forward to values {higher}, so this signature also
      works as a signature of any higher digit. Nobody can hash backward to values below {digit}.
    {/if}
  </figcaption>
</figure>

<style>
  svg {
    min-width: 46rem;
  }

  .step {
    stroke: var(--calc);
    stroke-width: 1.5;
  }

  .node circle {
    fill: var(--role-soft);
    stroke: var(--role);
    stroke-width: 2;
  }

  .node.role-calc circle {
    stroke-dasharray: 4 3;
  }

  .node.revealed circle {
    stroke-width: 3.5;
  }

  .node text {
    fill: var(--role);
    font-size: 15px;
    font-weight: 600;
  }

  .node .value {
    font-size: 12px;
    font-weight: 400;
  }

  .span {
    fill: none;
    stroke: var(--role);
    stroke-width: 1.5;
  }

  .span-label {
    fill: var(--role);
    font-size: 14px;
    font-weight: 500;
  }
</style>
