# pqSTX vault

A vault for STX, tokens and NFTs on Stacks. Taking an asset out needs a
hash-based, post-quantum LMS signature as well as the owner's ordinary
transaction signature, so the assets stay safe even if the owner's secp256k1
key is broken.

The contracts have not been audited and are deployed only on testnet.

| Directory | Holds |
|---|---|
| [`clarity`](clarity) | The contracts and their tests, as a Clarinet project |
| [`explainer`](explainer) | A static site that explains LMS and the vault with interactive diagrams |

Each directory has its own README.
