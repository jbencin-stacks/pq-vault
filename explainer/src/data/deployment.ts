// Where the contracts are deployed, testnet only so far, and where their
// source is.

/** The repository of the contracts and of this site */
export const REPOSITORY = "https://github.com/jbencin-stacks/pq-vault";

/** The principal that deployed `pqstx`, `lms`, `lmots-w4` and `lmots-w8` on testnet */
export const TESTNET_DEPLOYER = "ST22AD155SXP2B6GKCVAXKXW0RC6MVE6YWFRSQV80";

/** The vault contract on testnet */
export const TESTNET_VAULT = `${TESTNET_DEPLOYER}.pqstx`;

/** The vault contract's page on the Stacks explorer */
export const TESTNET_EXPLORER = `https://explorer.hiro.so/txid/${TESTNET_VAULT}?chain=testnet`;
