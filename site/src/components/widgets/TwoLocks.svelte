<script lang="ts">
  // The vault opens only for both signatures. Give an attacker either key and
  // see what they can do.
  let account = $state(true);
  let lms = $state(false);

  const taken = $derived(account && lms);

  const cases = {
    none: "Nobody but you can move anything, in the vault or outside it.",
    account:
      "The attacker can send transactions as you, so whatever your account holds outside the vault is theirs. They can call the vault as you too, but every withdrawal, transfer and key rotation fails without a valid LMS signature.",
    lms: "The attacker can make valid LMS signatures, but the vault acts only on calls from your account. A signature also names the vault's owner in what it signs, so it is no use from any other account.",
    both: "The attacker can withdraw everything. That takes both keys.",
  };

  const text = $derived(cases[account && lms ? "both" : account ? "account" : lms ? "lms" : "none"]);
</script>

<figure class="widget">
  <div class="widget-title">
    <strong>What an attacker needs</strong>
    <span>Tick what the attacker has</span>
  </div>
  <div class="controls">
    <label class="check" for="locks-account">
      <input id="locks-account" type="checkbox" bind:checked={account} />
      Your account's secp256k1 key, worked out by a quantum computer
    </label>
    <label class="check" for="locks-lms">
      <input id="locks-lms" type="checkbox" bind:checked={lms} />
      Your LMS seed, stolen from your wallet
    </label>
  </div>
  <div class="diagram">
    <svg viewBox="0 0 820 210" role="img" aria-label="A vault with two locks. {taken ? 'Both are open.' : 'At least one holds.'}">
      <defs>
        <marker id="locks-arrow" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="8" markerHeight="8" orient="auto">
          <path d="M0 0 8 4 0 8z" fill="context-stroke" />
        </marker>
      </defs>

      <rect class="vault" x="20" y="16" width="536" height="178" rx="14" />
      <text class="title" x="40" y="44">The vault checks two signatures</text>

      {#each [{ x: 40, broken: account, name: "Transaction signature", detail: "secp256k1, your account" }, { x: 302, broken: lms, name: "LMS signature", detail: "hashes only" }] as lock}
        <g class="lock" class:broken={lock.broken}>
          <rect class="card" x={lock.x} y="62" width="238" height="112" rx="10" />
          <path class="shackle" d={lock.broken ? `M${lock.x + 26} 104 v-14 a13 13 0 0 1 26 0 v4` : `M${lock.x + 26} 112 v-14 a13 13 0 0 1 26 0 v14`} />
          <rect class="body" x={lock.x + 18} y="112" width="42" height="34" rx="6" />
          <text class="name" x={lock.x + 72} y="106">{lock.name}</text>
          <text class="detail" x={lock.x + 72} y="126">{lock.detail}</text>
          <text class="status" x={lock.x + 72} y="150">{lock.broken ? "Attacker has it" : "Holds"}</text>
        </g>
      {/each}

      <line class="flow" class:taken x1="562" y1="105" x2="622" y2="105" marker-end="url(#locks-arrow)" />
      <g class="assets" class:taken>
        <rect x="630" y="62" width="172" height="86" rx="10" />
        <text class="name" x="716" y="98" text-anchor="middle">STX, tokens, NFTs</text>
        <text class="status" x="716" y="124" text-anchor="middle">{taken ? "Can be taken" : "Stay in the vault"}</text>
      </g>
    </svg>
  </div>
  <p class="verdict" class:taken aria-live="polite">{text}</p>
</figure>

<style>
  svg {
    min-width: 40rem;
  }

  .controls {
    flex-direction: column;
    align-items: flex-start;
    gap: 0.5rem;
  }

  .check {
    display: inline-flex;
    align-items: center;
    gap: 0.5rem;
    font-size: 0.98rem;
  }

  .vault {
    fill: var(--sunken);
    stroke: var(--rule);
    stroke-width: 1.5;
  }

  .title {
    font-family: var(--font-display);
    font-size: 15px;
    font-weight: 650;
  }

  .lock {
    --state: var(--public);
    --state-soft: var(--public-soft);
  }

  .lock.broken {
    --state: var(--bad);
    --state-soft: var(--bad-soft);
  }

  .card {
    fill: var(--surface);
    stroke: var(--state);
    stroke-width: 1.5;
  }

  .shackle {
    fill: none;
    stroke: var(--state);
    stroke-width: 5;
    stroke-linecap: round;
  }

  .body {
    fill: var(--state);
  }

  .name {
    font-size: 14.5px;
    font-weight: 600;
  }

  .detail {
    font-size: 12.5px;
    fill: var(--muted);
  }

  .status {
    font-size: 13px;
    font-weight: 600;
    fill: var(--state, var(--public));
  }

  .flow {
    stroke: var(--rule);
    stroke-width: 2.5;
    stroke-dasharray: 5 5;
  }

  .flow.taken {
    stroke: var(--bad);
    stroke-dasharray: none;
  }

  .assets rect {
    fill: var(--public-soft);
    stroke: var(--public);
    stroke-width: 1.5;
  }

  .assets.taken rect {
    fill: var(--bad-soft);
    stroke: var(--bad);
  }

  .assets.taken .status {
    fill: var(--bad);
  }

  .verdict {
    padding: 0.7rem 0.9rem;
    border-radius: 8px;
    border-left: 3px solid var(--public);
    background: var(--public-soft);
  }

  .verdict.taken {
    border-color: var(--bad);
    background: var(--bad-soft);
  }
</style>
