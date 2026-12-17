# pqSTX vault

A vault for STX, tokens and NFTs on Stacks. Taking an asset out needs a
hash-based, post-quantum LMS signature as well as the owner's ordinary
transaction signature, so the assets stay safe even if the owner's secp256k1
key is broken.

The contracts have not been audited and are deployed only on testnet.

**[Read the explainer](https://pqstx-explainer.jeff-4ed.workers.dev/)** for
how LMS signatures work and how the vault uses them, with interactive diagrams.

| Directory | Holds |
|---|---|
| [`clarity`](clarity) | The contracts and their tests, as a Clarinet project |
| [`explainer`](explainer) | The source of that site |

Each directory has its own README.
