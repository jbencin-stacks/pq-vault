import { Cl } from "@stacks/transactions";
import { describe, expect, it } from "vitest";
import { deriveTree, hashInput, messageHash, secrets, signature, signingKey, Vault } from "./helpers/derive";

const deployer = simnet.deployer;
const alice = simnet.getAccounts().get("wallet_1")!;
const bob = simnet.getAccounts().get("wallet_2")!;

const toHex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");

// The seed phrase is public. Never use it to secure funds.
const MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const TESTNET = 0x80000000;
const MAINNET = 1;

const VAULT: Vault = {
  account: 0,
  keyIndex: 0,
  chainId: TESTNET,
  vault: "ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM.pqstx",
  owner: "ST1SJ3DTE5DN7X54YDH5D64R3BCB6A2AG2ZQ8YPD5",
};

// The same values are in the README. `tests/helpers/derive.ts` and a second
// implementation written from the wallet notes both gave them.
describe("the test vector", () => {
  const key = signingKey(MNEMONIC, VAULT.account, VAULT.keyIndex);
  const sig = signature(key);
  const input = hashInput(sig, VAULT.chainId, VAULT.vault, VAULT.owner);
  const { seed, i } = secrets(input);

  it("is for the vault contract and an owner of these tests", () => {
    expect(VAULT.vault).toBe(`${deployer}.pqstx`);
    expect(VAULT.owner).toBe(alice);
  });

  it("derives the secp256k1 key from the seed phrase", () => {
    expect(toHex(key)).toBe("5583e7e00b54e777bd64cc9a8b6ac8f532f93aa912f6306bccc41705628ec042");
  });

  it("signs pqSTX as a Stacks signed message", () => {
    expect(toHex(messageHash())).toBe("946f3253d6d334b12cf3d3353e7f6e8c288b1bc53e592b8d9643f13d41d696a7");
    expect(toHex(sig)).toBe(
      "406fbe8c7cf738e2052033ce9e066aaa3808d4a56bf327dfe6a47cbfe1bb71be" +
        "15f792999928b1743bda8678a4bb7cee8aa09e67fbdd3b46097654b50159f2eb",
    );
  });

  it("hashes the Clarity serialization of a tuple", () => {
    expect(toHex(input)).toBe(
      "0c00000004" +
        `05${toHex(Buffer.from("chain"))}0100000000000000000000000080000000` +
        `05${toHex(Buffer.from("owner"))}051a7321b74e2b6a7e949e6c4ad313035b1665095017` +
        `09${toHex(Buffer.from("signature"))}0200000040${toHex(sig)}` +
        `05${toHex(Buffer.from("vault"))}061a6d78de7b0625dfbfc16c3a8a5735f6dc3dc3f2ce057071737478`,
    );
  });

  it("hashes what to-consensus-buff? gives for that tuple", () => {
    const tuple = `{signature: 0x${toHex(sig)}, chain: u${VAULT.chainId}, vault: '${VAULT.vault}, owner: '${VAULT.owner}}`;
    expect(simnet.execute(`(to-consensus-buff? ${tuple})`).result).toBeSome(Cl.buffer(input));
  });

  it("hashes the tuple into the seed and I", () => {
    expect(toHex(seed)).toBe("2eb1b324b40a1fd7b98a685a2a61a67ff920628292a8006e");
    expect(toHex(i)).toBe("a98f69ec2fbc31137ae29e7ea57d4bb6");
  });

  it("builds the tree of height 5", () => {
    expect(toHex(deriveTree(MNEMONIC, VAULT).publicKey())).toBe(
      "0000000a00000007a98f69ec2fbc31137ae29e7ea57d4bb63cd85f780f37b1eec982555e01c26df11ec80abb9d278c32",
    );
  });

  it("gives another tree for the key that replaces it", () => {
    expect(toHex(deriveTree(MNEMONIC, { ...VAULT, keyIndex: 1 }).publicKey())).toBe(
      "0000000a00000007c67fbe0afa0526de793f98e31fc91a566beae863ecfa2214616ef6d91628294c3c7f2502a1dc23f0",
    );
  });
});

describe("a derived key", () => {
  it("opens a vault and signs for it", () => {
    const tree = deriveTree(MNEMONIC, VAULT);
    const key = Cl.buffer(tree.publicKey());
    expect(simnet.callPublicFn("pqstx", "register", [key], alice).result).toBeOk(Cl.bool(true));

    const message = new TextEncoder().encode("message");
    const args = [key, Cl.buffer(message), Cl.buffer(tree.sign(0, message))];
    expect(simnet.callReadOnlyFn("lms", "verify", args, deployer).result).toBeSome(
      Cl.tuple({ leaf: Cl.uint(0), leaves: Cl.uint(32) }),
    );
  });

  it("is the same every time", () => {
    expect(deriveTree(MNEMONIC, VAULT).publicKey()).toEqual(deriveTree(MNEMONIC, VAULT).publicKey());
  });

  it("differs for every chain, vault contract, owner, account and key index", () => {
    const others: Vault[] = [
      { ...VAULT, chainId: MAINNET },
      { ...VAULT, vault: `${deployer}.pqstx-v2` },
      { ...VAULT, vault: `${bob}.pqstx` },
      { ...VAULT, owner: bob },
      { ...VAULT, owner: `${deployer}.proxy` },
      { ...VAULT, account: 1 },
      { ...VAULT, keyIndex: 1 },
    ];
    const keys = [VAULT, ...others].map((v) => toHex(deriveTree(MNEMONIC, v).publicKey()));
    expect(new Set(keys).size).toBe(keys.length);
  });

  it("signs with the lower s", () => {
    const s = BigInt(`0x${toHex(signature(signingKey(MNEMONIC, 0, 0)).subarray(32))}`);
    expect(s <= 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n).toBe(true);
  });
});
