<script lang="ts">
  // The fields of the three signed messages, and what each one prevents.
  import { TESTNET_VAULT } from "../../data/deployment.ts";

  type Field = { name: string; type: string; value: string; means: string; stops: string };

  const VAULT = `'${TESTNET_VAULT}`;
  const OWNER = "'ST1SJ3DTE5DN7X54YDH5D64R3BCB6A2AG2ZQ8YPD5";
  const RECIPIENT = "'ST2CY5V39NHDPWSXMW9QDT3HC3GD6Q6XX4CFRK9AG";

  const vault: Field = {
    name: "vault",
    type: "principal",
    value: VAULT,
    means: "The pqstx contract that the signature is for.",
    stops: "Another deployment of the contract that holds the same key would accept the signature too.",
  };
  const chain: Field = {
    name: "chain",
    type: "uint",
    value: "u2147483648",
    means: "The chain ID. This one is testnet's.",
    stops: "The signature would pass on any other chain where a contract exists at the same address, such as a fork.",
  };
  const owner = (name: string): Field => ({
    name,
    type: "principal",
    value: OWNER,
    means: name === "owner" ? "The owner of the vault." : "The owner of the vault that sends.",
    stops:
      "Anyone can register a public key they have seen. A signature made for one vault would then pass in every other vault that holds the same key.",
  });
  const keyIndex: Field = {
    name: "key-index",
    type: "uint",
    value: "u0",
    means: "How many keys the vault has replaced so far.",
    stops:
      "If a vault ever returned to a key it held before, its leaf count would start again at 0 and every old signature of that key would pass a second time.",
  };
  const asset: Field = {
    name: "asset",
    type: "(string-ascii 3)",
    value: '"stx"',
    means: 'The kind of asset: "stx", "ft" or "nft".',
    stops: "An amount of a token could be read as the ID of an NFT in the same contract.",
  };
  const token: Field = {
    name: "token",
    type: "(optional principal)",
    value: "none",
    means: "The token contract, or none for STX.",
    stops: "A signature to move 10 of a cheap token would also move 10 of a valuable one.",
  };
  const amount: Field = {
    name: "amount",
    type: "uint",
    value: "u10000000",
    means: "The amount in the asset's smallest unit, or the ID of an NFT. This is 10 STX.",
    stops: "Someone with the account key could copy a signature from a pending transaction and raise the amount.",
  };
  const recipient: Field = {
    name: "recipient",
    type: "principal",
    value: RECIPIENT,
    means: "Who receives the asset.",
    stops:
      "Someone with the account key could copy a signature from a pending transaction and send the asset to themselves.",
  };
  const memo: Field = {
    name: "memo",
    type: "(optional (buff 34))",
    value: "none",
    means: "A note for the recipient, such as an exchange's deposit tag.",
    stops: "The memo could be changed on the way, crediting a different account at the recipient.",
  };
  const nextKey = (optional: boolean): Field => ({
    name: "next-key",
    type: optional ? "(optional (buff 48))" : "(buff 48)",
    value: optional ? "none" : "0x0000000a00000007c67f…23f0",
    means: optional
      ? "The key that replaces the vault's key, or none to keep it."
      : "The key that replaces the vault's key.",
    stops:
      "Someone with the account key could copy a signature from a pending transaction and attach a key of their own, taking over the vault.",
  });

  const messages = [
    {
      id: "withdrawal",
      label: "Withdrawal",
      fn: "withdrawal-message",
      fields: [vault, chain, owner("owner"), keyIndex, asset, token, amount, recipient, nextKey(true)],
    },
    {
      id: "transfer",
      label: "Transfer to a vault",
      fn: "transfer-message",
      fields: [vault, chain, owner("sender"), keyIndex, asset, token, amount, recipient, memo, nextKey(true)],
    },
    {
      id: "rotation",
      label: "Key rotation",
      fn: "rotation-message",
      fields: [vault, chain, owner("owner"), keyIndex, nextKey(false)],
    },
  ];

  let tab = $state(0);
  let picked = $state("recipient");

  const current = $derived(messages[tab]);
  const field = $derived(current.fields.find((f) => f.name === picked) ?? current.fields[0]);
</script>

<figure class="widget">
  <div class="widget-title">
    <strong>What each field is for</strong>
    <span>Pick a message, then a field</span>
  </div>
  <div class="segmented" role="group" aria-label="Message">
    {#each messages as message, n}
      <button id="message-tab-{message.id}" aria-pressed={n === tab} onclick={() => (tab = n)}>{message.label}</button>
    {/each}
  </div>
  <div class="split">
    <div class="tuple" role="group" aria-label="Fields of {current.fn}">
      <span class="brace">{"{"}</span>
      {#each current.fields as f}
        <button id="message-field-{f.name}" class="row" aria-pressed={f.name === field.name} onclick={() => (picked = f.name)}>
          <span class="name">{f.name}:</span>
          <span class="value">{f.value}</span>
        </button>
      {/each}
      <span class="brace">{"}"}</span>
    </div>
    <div class="about" aria-live="polite">
      <h3><code>{field.name}</code></h3>
      <p class="type">{field.type}</p>
      <p>{field.means}</p>
      <div class="callout role-bad">
        <strong>If it were not signed</strong>
        {field.stops}
      </div>
    </div>
  </div>
  <figcaption>
    The wallet signs the Clarity serialization of this tuple, which <code>{current.fn}</code> returns. The contract builds
    the same bytes from the call's own arguments, so a signature passes only for exactly the call it was made for.
  </figcaption>
</figure>

<style>
  .split {
    display: grid;
    grid-template-columns: minmax(0, 3fr) minmax(0, 2fr);
    gap: 1.2rem;
    align-items: start;
  }

  .tuple {
    display: flex;
    flex-direction: column;
    gap: 2px;
    padding: 0.7rem;
    border-radius: 8px;
    background: var(--sunken);
    font-family: var(--font-mono);
    font-size: 0.85rem;
  }

  .brace {
    color: var(--muted);
  }

  .row {
    display: flex;
    flex-wrap: wrap;
    gap: 0 0.6rem;
    margin-left: 1rem;
    padding: 0.3rem 0.5rem;
    border: 1px solid transparent;
    background: none;
    font-family: inherit;
    font-size: inherit;
    font-weight: 400;
    text-align: left;
  }

  .row .name {
    color: var(--accent);
    font-weight: 500;
  }

  .row .value {
    color: var(--ink);
    overflow-wrap: anywhere;
  }

  .about {
    display: flex;
    flex-direction: column;
    gap: 0.6rem;
  }

  .about h3 code {
    background: none;
    padding: 0;
    font-size: 1.1rem;
  }

  .type {
    font-family: var(--font-mono);
    font-size: 0.85rem;
    color: var(--muted);
  }

  .callout {
    font-size: 0.95rem;
  }

  @media (max-width: 48rem) {
    .split {
      grid-template-columns: minmax(0, 1fr);
    }
  }
</style>
