<script lang="ts">
  // What a forger learns when one key signs more than one message.
  import { demoTree } from "../../lib/demo.ts";
  import { exposed, forgeryOdds } from "../../lib/forge.ts";
  import { digits, MAX_DIGIT, MESSAGE_CHAINS, messageHash, utf8 } from "../../lib/lms.ts";

  const MAX_MESSAGES = 4;
  const EXTRA = ["Send 10 STX to Carol", "Send 10 STX to Dave"];

  let messages = $state(["Send 10 STX to Alice", "Send 10 STX to Bob"]);

  const key = demoTree().leaf(0);

  // Signatures of the same text reveal the same values, so count each text once
  const rows = $derived([...new Set(messages)].map((text) => digits(messageHash(key.iq, key.randomizer(), utf8(text)))));
  const low = $derived(exposed(rows));
  const bits = $derived(Math.round(-forgeryOdds(rows)));
  const stillSecret = $derived(low.reduce((sum, digit) => sum + digit, 0));

  const CELL = 16;
  const ROW = 13;
  const TOP = 30;
  const x = (i: number) => 30 + i * CELL + (i >= MESSAGE_CHAINS ? 14 : 0);
  const y = (j: number) => TOP + (MAX_DIGIT - j) * ROW;

  function cell(i: number, j: number) {
    if (rows.some((row) => row[i] === j)) return "signed";
    return j < low[i] ? "secret" : "open";
  }

  function add() {
    messages.push(EXTRA[messages.length - 2] ?? "");
  }
</script>

<figure class="widget">
  <div class="widget-title">
    <strong>One key, more than one message</strong>
    <span>The demo's first one-time key</span>
  </div>
  <div class="messages">
    {#each messages as _, n}
      <label class="field" for="reuse-message-{n}">
        Message {n + 1}
        <span class="line">
          <input id="reuse-message-{n}" type="text" bind:value={messages[n]} autocomplete="off" spellcheck="false" />
          {#if n > 0}
            <button id="reuse-remove-{n}" onclick={() => messages.splice(n, 1)} aria-label="Remove message {n + 1}">Remove</button>
          {/if}
        </span>
      </label>
    {/each}
    <div>
      <button id="reuse-add" disabled={messages.length >= MAX_MESSAGES} onclick={add}>Sign another message with the same key</button>
    </div>
  </div>
  <div class="diagram">
    <svg viewBox="0 0 880 262" role="img" aria-label="51 hash chains. {stillSecret} of their 765 positions are still secret.">
      <text class="axis" x="22" y={y(MAX_DIGIT) + 10} text-anchor="end">15</text>
      <text class="axis" x="22" y={y(0) + 10} text-anchor="end">0</text>
      {#each low as _, i}
        {#each { length: MAX_DIGIT + 1 } as _, j}
          <rect class="cell {cell(i, j)}" x={x(i)} y={y(j)} width={CELL - 3} height={ROW - 3} rx="2" />
        {/each}
      {/each}
      <text class="axis" x={(x(0) + x(50) + CELL) / 2} y="256" text-anchor="middle">
        One column for each of the 51 chains
      </text>
    </svg>
  </div>
  <p class="key">
    <span class="chip role-sig">Revealed by a signature</span>
    <span class="chip role-calc">Reachable by hashing forward</span>
    <span class="chip role-secret">Still secret</span>
  </p>
  <div class="readouts">
    <div class="readout" class:role-bad={bits < 100} class:role-public={bits >= 100}>
      <span>Hashes a forger must try to sign a message of their own</span>
      <b class="big">about 2<sup>{bits}</sup></b>
    </div>
    <div class="readout role-secret">
      <span>Chain positions still secret</span>
      <b class="big">{stillSecret} of 765</b>
    </div>
  </div>
  <div class="meter" aria-hidden="true">
    <div style:width="{(bits / 192) * 100}%" class:bad={bits < 100}></div>
  </div>
  <figcaption>
    {#if rows.length === 1}
      The grey cells are open to anyone, but no other hash can use them. A hash that differs from the signed one needs
      some digit to be lower than the one signed, either in the message or in the checksum. So a forger needs a
      different message with exactly the same hash. That takes about 2<sup>192</sup> tries, the same as with no
      signature at all.
    {:else}
      A forged message needs every digit of its hash to land at or above the lowest revealed position on its chain. The
      forger keeps changing the randomizer until one does.
      {#if bits < 60}
        Bitcoin miners compute more than 2<sup>{bits}</sup> hashes every second.
      {/if}
    {/if}
  </figcaption>
</figure>

<style>
  svg {
    min-width: 46rem;
  }

  .messages {
    display: flex;
    flex-direction: column;
    gap: 0.6rem;
  }

  .line {
    display: flex;
    gap: 0.5rem;
  }

  .key {
    display: flex;
    flex-wrap: wrap;
    gap: 0.3rem 1.1rem;
  }

  .cell.secret {
    fill: var(--secret-soft);
    stroke: var(--secret);
    stroke-width: 0.6;
  }

  .cell.open {
    fill: var(--calc-soft);
  }

  .cell.signed {
    fill: var(--sig);
  }

  .axis {
    font-size: 12.5px;
    fill: var(--muted);
  }

  .meter {
    height: 0.6rem;
    border-radius: 999px;
    background: var(--sunken);
    overflow: hidden;
  }

  .meter div {
    height: 100%;
    border-radius: 999px;
    background: var(--public);
  }

  @media (prefers-reduced-motion: no-preference) {
    .meter div {
      transition: width 0.25s;
    }
  }

  .meter div.bad {
    background: var(--bad);
  }

  sup {
    font-size: 0.65em;
  }
</style>
