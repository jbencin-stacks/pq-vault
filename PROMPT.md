I want to create a Clarity contract or set of contracts that functions as a quantum-safe vault. 

This is intended to be a safe place to keep STX and other on-chain assets while users wait for native PQ-safety on the Stacks Blockchain.

Threat Model:
- We're assuming that an secp256k1 private key can be derived from the corresponding public key
- We will also assume that this isn't "cheap", and can't be done by a random guy with a graphics card
- The current rumor is that 256-bit ECDSA has been reduced to 85-bits of security, which would still take massive computational resources to break

A typical use-case would look like this:
- User registers a public key for a PQ-safe algorithm
- User deposits funds. These can be STX, but also FT/NFTs
- User withdraws funds later by providing a PQ-safe signature during withdrawal

Additional requirements:
- Uses LM-OTS SHA256/192, which is a hash-based, PQ-safe signature scheme
  - One-time signature scheme with chained key commitments. User only needs to track seed
    - Note that as an OTS (One-time signature) scheme, key reuse can compromise funds!
  - Provides 192-bit classical security and 96-bit quantum security
  - Can choose between parameters `w=16` and `w=256` (leaning towards `w=16`):
    - `w=16` gives 1252 byte signatures, with 765 hashes / fold steps
    - `w=256` gives 652 byte signatures, with 6630 hashes / fold steps
  - We can use RFC 9858 test vectors to prove our implementation
- Ownership of funds would be tracked using Stacks principals:
  - Any account can deposit funds on behalf themselves or any other account with a registered LM-OTS key, but only the associated account can withdraw funds
  - This means withdrawals still require ECDSA signature. Our threat model assumes these still require substantial effort to break, so this requirement adds some protection while protecting against potential vulnerabilities in PQ signatures
  - Requiring the ECDSA signature means users can still gate withdrawals on a signature from a hardware wallet (like Ledger). There would be no way to allow this with PQ-safe signatures, whose keys would be stored in a less secure way
  - But user can withdraw directly into a different account, which can be a native PQ-safe account (once that is implemented)
- No admin or update process, to keep things simple
  - To be secure, these processes would require the same sort of PQ signatures as withdrawal of funds.
  - Any update process would allow the authorized updater to steal funds, which would reduce trust in the contract

While creating this project, try to use the Clarinet CLI to do tasks, like initialize the project, add files, etc.

I will be away for the next 8 hours. Use as much time as you need to implement this. Commit as needed, do not do anything on GitHub
