<script lang="ts">
  // A tree of height 5 and what a verifier computes on the way from one
  // leaf's signature to the root.
  import { demoTree, short } from "../../lib/demo.ts";
  import { climb, equal, toHex, utf8 } from "../../lib/lms.ts";

  let q = $state(7);
  let signed = $state("Send 10 STX to Alice");
  let checked = $state("Send 10 STX to Alice");

  const tree = demoTree();
  const root = tree.root;
  const publicKey = toHex(tree.publicKey());
  const nodes = Array.from({ length: 2 * tree.leaves - 1 }, (_, n) => n + 1);

  const sig = $derived(tree.sign(q, utf8(signed)));
  const result = $derived(climb(tree.i, utf8(checked), sig));
  const valid = $derived(equal(result.values[tree.height].value, root));
  /** The node numbers the verifier computes, lowest level first */
  const climbed = $derived(result.values.map((step) => step.node));
  /** The node numbers whose hashes are in the signature */
  const siblings = $derived(climbed.slice(0, -1).map((node) => node ^ 1));

  const depth = (node: number) => Math.floor(Math.log2(node));
  const x = (node: number) => 20 + ((node - 2 ** depth(node) + 0.5) * 860) / 2 ** depth(node);
  const y = (node: number) => 34 + depth(node) * 54;
  const radius = (node: number) => (node >= tree.leaves ? 9 : 11);

  function role(node: number) {
    if (node === 1) return "public";
    if (climbed.includes(node)) return valid ? "calc" : "bad";
    if (siblings.includes(node)) return "sig";
    return "idle";
  }
</script>

<figure class="widget">
  <div class="widget-title">
    <strong>From one leaf to the root</strong>
    <span>The demo key: height 5, 32 leaves</span>
  </div>
  <div class="controls">
    <label class="field" for="tree-leaf">
      Leaf that signs: {q}
      <input id="tree-leaf" type="range" min="0" max={tree.leaves - 1} bind:value={q} />
    </label>
    <label class="field grow" for="tree-signed">
      Message that was signed
      <input id="tree-signed" type="text" bind:value={signed} autocomplete="off" spellcheck="false" />
    </label>
    <label class="field grow" for="tree-checked">
      Message the verifier is given
      <input id="tree-checked" type="text" bind:value={checked} autocomplete="off" spellcheck="false" />
    </label>
  </div>
  <div class="diagram">
    <svg viewBox="0 0 900 340" role="img" aria-label="A binary tree with 32 leaves. The path from leaf {q} to the root is marked.">
      {#each nodes.slice(1) as node}
        <line
          class="edge role-{role(node)}"
          class:up={climbed.includes(node)}
          x1={x(node)}
          y1={y(node)}
          x2={x(node >> 1)}
          y2={y(node >> 1)}
        />
      {/each}
      {#each nodes as node}
        {#if node >= tree.leaves}
          <!-- svelte-ignore a11y_no_static_element_interactions, a11y_click_events_have_key_events -->
          <circle class="node leaf role-{role(node)}" cx={x(node)} cy={y(node)} r={radius(node)} onclick={() => (q = node - tree.leaves)}>
            <title>Leaf {node - tree.leaves}, node {node}</title>
          </circle>
        {:else}
          <circle class="node role-{role(node)}" class:mismatch={node === 1 && !valid} cx={x(node)} cy={y(node)} r={radius(node)}>
            <title>Node {node}</title>
          </circle>
        {/if}
      {/each}
      {#each climbed as node}
        <text class="label" x={x(node) + (node & 1 ? 15 : -15)} y={y(node) - 9} text-anchor={node & 1 ? "start" : "end"}>
          {node === 1 ? "node 1, the root" : node}
        </text>
      {/each}
      <text class="axis" x="450" y="334" text-anchor="middle">Leaves 0 to 31 are nodes 32 to 63. Click one to sign with it.</text>
    </svg>
  </div>
  <p class="key-chips">
    <span class="chip role-sig">Sibling hash, in the signature</span>
    <span class="chip role-calc">Computed by the verifier</span>
    <span class="chip role-public">Root, in the public key</span>
    <span class="chip">Not needed to verify</span>
  </p>
  <div class="table-scroll">
    <table>
      <thead>
        <tr><th>The verifier computes</th><th>By hashing</th><th>Result</th></tr>
      </thead>
      <tbody>
        <tr>
          <td>One-time public key</td>
          <td>the ends of the 51 chains, finished from <span class="in-sig">the signature</span></td>
          <td class="hex" class:bad={!valid}>{short(result.k, 6)}</td>
        </tr>
        {#each result.values as step, level}
          <tr>
            <td>Node {step.node}</td>
            <td>
              {#if level === 0}
                the one-time public key
              {:else if climbed[level - 1] & 1}
                <span class="in-sig">node {siblings[level - 1]} ({short(sig.path[level - 1], 4)})</span>, then node {climbed[level - 1]}
              {:else}
                node {climbed[level - 1]}, then <span class="in-sig">node {siblings[level - 1]} ({short(sig.path[level - 1], 4)})</span>
              {/if}
            </td>
            <td class="hex" class:bad={!valid}>{short(step.value, 6)}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
  <div class="readouts">
    <div class="readout role-public">
      <span>Root in the public key</span>
      <b>{toHex(root)}</b>
    </div>
    <div class="readout" class:role-public={valid} class:role-bad={!valid}>
      <span>Root the verifier computed</span>
      <output for="tree-leaf tree-signed tree-checked">{toHex(result.values[tree.height].value)}</output>
    </div>
    <div class="readout" class:role-public={valid} class:role-bad={!valid}>
      <span>Verdict</span>
      <b class="big">{valid ? "Valid" : "Not valid"}</b>
    </div>
  </div>
  <figcaption>
    {#if valid}
      The signer built every node of this tree to make the key. The verifier rebuilds only the six on the way up, with
      one sibling hash from the signature at each level. Change the message the verifier is given to see a signature
      fail.
    {:else}
      A different message gives a different one-time public key, so every node on the way up changes and the root does
      not match.
    {/if}
    The full public key is <span class="hex">{publicKey}</span>: two type codes, the tree's identifier and the root.
  </figcaption>
</figure>

<style>
  svg {
    min-width: 46rem;
  }

  .key-chips {
    display: flex;
    flex-wrap: wrap;
    gap: 0.3rem 1.1rem;
  }

  .edge {
    stroke: var(--rule);
    stroke-width: 1.2;
  }

  .edge.role-sig {
    stroke: var(--sig);
    stroke-width: 1.5;
  }

  .edge.up {
    stroke: var(--role);
    stroke-width: 2.5;
  }

  .node {
    fill: var(--role-soft, var(--surface));
    stroke: var(--role, var(--rule));
    stroke-width: 2;
  }

  .node.role-idle {
    stroke-width: 1.2;
  }

  .node.role-sig,
  .node.role-public {
    fill: var(--role);
  }

  .node.role-calc {
    stroke-dasharray: 4 2.5;
  }

  .node.mismatch {
    stroke: var(--bad);
    stroke-width: 4;
  }

  .leaf {
    cursor: pointer;
  }

  .leaf:hover {
    stroke: var(--accent);
    stroke-width: 2.5;
  }

  .label {
    font-size: 12.5px;
    font-weight: 600;
    fill: var(--muted);
  }

  .axis {
    font-size: 12.5px;
    fill: var(--muted);
  }

  .in-sig {
    color: var(--sig);
    font-weight: 500;
  }

  td.hex {
    white-space: nowrap;
    color: var(--calc);
  }

  td.hex.bad {
    color: var(--bad);
  }
</style>
