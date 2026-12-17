// Where the contracts are deployed. Testnet only, so far.

/** The principal that deployed `pqstx`, `lms` and `lmots` on testnet */
export const TESTNET_DEPLOYER = "ST1EQE9TQSR4YWVK4V03TXJ6356Q98C6HED35G2M3";

/** The vault contract on testnet */
export const TESTNET_VAULT = `${TESTNET_DEPLOYER}.pqstx`;

/** The vault contract's page on the Stacks explorer */
export const TESTNET_EXPLORER = `https://explorer.hiro.so/txid/${TESTNET_VAULT}?chain=testnet`;
