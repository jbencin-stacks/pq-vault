<script lang="ts">
  // A vault with a key of height 5. Pick a leaf, make a call and see what
  // the contract returns and how `get-vault` changes.
  import { short } from "../../lib/demo.ts";
  import { call, ERRORS, message, openVault, type Vault } from "../../lib/vault.ts";

  type Entry = { call: string; leaf: number; keyIndex: number; result: string; kind: "ok" | "warn" | "bad"; effect: string };

  let vault = $state.raw<Vault>(openVault(100));
  /** Leaves of the current key that have signed */
  let signed = $state.raw<number[]>([]);
  let log = $state.raw<Entry[]>([]);
  let q = $state(0);
  let nextKey = $state(false);

  function submit(name: string, amount: number | null, withNextKey: boolean) {
    const text = message(vault, amount === null ? name : `${name} ${amount}`, withNextKey);
    const outcome = call(vault, vault.key.sign(q, text), text, amount, withNextKey);
    const entry = { call: amount === null ? name : `${name} ${amount} STX`, leaf: q, keyIndex: vault.keyIndex };

    if (!outcome.ok) {
      const effect =
        outcome.error === 106
          ? `Leaf ${q} is below the vault's leaf, ${vault.leaf}. Nothing changes.`
          : `Leaf ${q} is the key's last. The call must name a next key. Nothing changes.`;
      log = [{ ...entry, result: `(err u${outcome.error})`, kind: "bad", effect: `${ERRORS[outcome.error]}. ${effect}` }, ...log];
      return;
    }

    const rotated = outcome.vault.keyIndex !== vault.keyIndex;
    const moved = amount === null ? "" : outcome.sent ? `${amount} STX sent. ` : "The balance is too low, so nothing was sent, but the leaf is used up. ";
    const after = rotated
      ? `The vault now holds key ${outcome.vault.keyIndex} and starts again at leaf 0.`
      : q > vault.leaf + 1
        ? `Leaves ${vault.leaf} to ${q - 1} were skipped and are lost. The vault's leaf is now ${q + 1}.`
        : q > vault.leaf
          ? `Leaf ${vault.leaf} was skipped and is lost. The vault's leaf is now ${q + 1}.`
          : `The vault's leaf is now ${q + 1}.`;
    log = [{ ...entry, result: outcome.sent ? "(ok true)" : "(ok false)", kind: outcome.sent ? "ok" : "warn", effect: moved + after }, ...log];
    signed = rotated ? [] : [...signed, q];
    vault = outcome.vault;
    q = Math.min(vault.leaf, vault.key.leaves - 1);
  }

  function reset() {
    vault = openVault(100);
    signed = [];
    log = [];
    q = 0;
    nextKey = false;
  }

  // Open on a vault that has seen some use
  submit("withdraw-stx", 10, false);
  q = 2;
  submit("withdraw-stx", 10, false);

  const leafState = (leaf: number) => (signed.includes(leaf) ? "used" : leaf < vault.leaf ? "skipped" : leaf === vault.leaf ? "next" : "free");
  const leaves = $derived(Array.from({ length: vault.key.leaves }, (_, leaf) => leaf));
</script>

<figure class="widget">
  <div class="widget-title">
    <strong>A vault and its leaves</strong>
    <span>A model of the contract's rules, with a key of height 5</span>
  </div>

  <div class="table-scroll">
    <table>
      <thead>
        <tr><th>What <code>get-vault</code> returns</th><th>Value</th><th>Meaning</th></tr>
      </thead>
      <tbody>
        <tr><td><code>key</code></td><td class="hex">{short(vault.key.publicKey(), 10)}</td><td>The public key the vault checks signatures against</td></tr>
        <tr><td><code>key-index</code></td><td class="hex">{vault.keyIndex}</td><td>How many keys the vault has replaced</td></tr>
        <tr><td><code>leaf</code></td><td class="hex">{vault.leaf}</td><td>The first leaf the vault still accepts</td></tr>
      </tbody>
    </table>
  </div>

  <div>
    <p class="strip-label" id="vault-leaves">Leaf to sign with: {q}. Balance: {vault.balance} STX.</p>
    <div class="strip" role="group" aria-labelledby="vault-leaves">
      {#each leaves as leaf}
        <button id="vault-leaf-{leaf}" class={leafState(leaf)} aria-pressed={leaf === q} onclick={() => (q = leaf)}>{leaf}</button>
      {/each}
    </div>
    <p class="key">
      <span class="chip role-sig">Signed</span>
      <span class="chip skipped">Skipped</span>
      <span class="chip role-public">Still accepted</span>
    </p>
  </div>

  <div class="controls">
    <button id="vault-withdraw" class="primary" onclick={() => submit("withdraw-stx", 10, nextKey)}>Withdraw 10 STX</button>
    <button id="vault-overdraw" onclick={() => submit("withdraw-stx", 500, nextKey)}>Withdraw 500 STX</button>
    <button id="vault-rotate" onclick={() => submit("rotate-key", null, true)}>Rotate the key</button>
    <label class="check" for="vault-next-key">
      <input id="vault-next-key" type="checkbox" bind:checked={nextKey} />
      Name a next key in the withdrawal
    </label>
    <button id="vault-reset" onclick={reset}>Start over</button>
  </div>

  <ol class="log" aria-live="polite">
    {#each log.slice(0, 4) as entry}
      <li class={entry.kind}>
        <span class="what"><code>{entry.call}</code>, signed with leaf {entry.leaf} of key {entry.keyIndex}</span>
        <b>{entry.result}</b>
        <span class="effect">{entry.effect}</span>
      </li>
    {:else}
      <li><span class="effect">No calls yet. The vault holds key 0 and accepts any of its leaves.</span></li>
    {/each}
  </ol>
  <figcaption>
    Try a leaf that has already signed, skip ahead, or use leaf 31 without naming a next key. A real wallet never
    signs two messages with one leaf. Once the vault has accepted a signature from a leaf, it refuses any other from
    that leaf.
  </figcaption>
</figure>

<style>
  .strip-label {
    font-size: 0.85rem;
    font-weight: 500;
    color: var(--muted);
    margin-bottom: 0.4rem;
  }

  .strip {
    display: grid;
    grid-template-columns: repeat(16, minmax(0, 1fr));
    gap: 4px;
  }

  .strip button {
    padding: 0.35rem 0;
    font-family: var(--font-mono);
    font-size: 0.8rem;
    border-width: 1.5px;
    color: var(--public);
    background: var(--public-soft);
    border-color: transparent;
  }

  .strip button.next {
    border-color: var(--public);
    font-weight: 600;
  }

  .strip button.used {
    color: var(--sig);
    background: var(--sig-soft);
    text-decoration: line-through;
  }

  .strip button.skipped {
    color: var(--muted);
    background: var(--sunken);
    text-decoration: line-through;
  }

  .strip button[aria-pressed="true"] {
    outline: 2.5px solid var(--accent);
    outline-offset: 1px;
  }

  .key {
    display: flex;
    flex-wrap: wrap;
    gap: 0.3rem 1.1rem;
    margin-top: 0.5rem;
  }

  .controls {
    align-items: center;
  }

  .check {
    display: inline-flex;
    align-items: center;
    gap: 0.45rem;
    font-size: 0.92rem;
  }

  .log {
    list-style: none;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: 0.4rem;
  }

  .log li {
    margin: 0;
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto;
    gap: 0.1rem 1rem;
    padding: 0.55rem 0.75rem;
    border-radius: 8px;
    border-left: 3px solid var(--rule);
    background: var(--sunken);
    font-size: 0.9rem;
  }

  .log li.ok {
    border-color: var(--public);
  }

  .log li.warn {
    border-color: var(--sig);
  }

  .log li.bad {
    border-color: var(--bad);
  }

  .log b {
    font-family: var(--font-mono);
    font-weight: 500;
  }

  .log .ok b {
    color: var(--public);
  }

  .log .warn b {
    color: var(--sig);
  }

  .log .bad b {
    color: var(--bad);
  }

  .log li:not(:first-child) {
    opacity: 0.7;
  }

  .effect {
    grid-column: 1 / -1;
    color: var(--muted);
  }

  @media (max-width: 40rem) {
    .strip {
      grid-template-columns: repeat(8, minmax(0, 1fr));
    }
  }
</style>
