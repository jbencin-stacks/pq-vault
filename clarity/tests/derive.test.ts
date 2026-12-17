import { Cl } from "@stacks/transactions";
import { describe, expect, it } from "vitest";
import { deriveTree, hashInput, messageHash, secrets, signature, signingKey, Vault } from "./helpers/derive";
import { WIDTHS } from "./helpers/lmots";
import { keyTypes } from "./helpers/lms";

const deployer = simnet.deployer;
const alice = simnet.getAccounts().get("wallet_1")!;
const bob = simnet.getAccounts().get("wallet_2")!;

const toHex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");
const HEIGHTS = [5, 10, 15, 20, 25];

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
  // A tree of height 5 whose one-time keys have width 4
  const types = keyTypes(5, 4);
  const input = hashInput(sig, types, VAULT.chainId, VAULT.vault, VAULT.owner);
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

  it("names the kind of tree by the first eight bytes of its key", () => {
    expect(toHex(types)).toBe("0000000a00000007");
    expect(deriveTree(MNEMONIC, VAULT).publicKey().subarray(0, 8)).toEqual(types);
  });

  it("hashes the Clarity serialization of a tuple", () => {
    expect(toHex(input)).toBe(
      "0c00000005" +
        `05${toHex(Buffer.from("chain"))}0100000000000000000000000080000000` +
        `05${toHex(Buffer.from("owner"))}051a7321b74e2b6a7e949e6c4ad313035b1665095017` +
        `09${toHex(Buffer.from("signature"))}0200000040${toHex(sig)}` +
        `05${toHex(Buffer.from("types"))}02000000080000000a00000007` +
        `05${toHex(Buffer.from("vault"))}061a6d78de7b0625dfbfc16c3a8a5735f6dc3dc3f2ce057071737478`,
    );
  });

  it("hashes what to-consensus-buff? gives for that tuple", () => {
    const tuple =
      `{signature: 0x${toHex(sig)}, types: 0x${toHex(types)}, chain: u${VAULT.chainId}, ` +
      `vault: '${VAULT.vault}, owner: '${VAULT.owner}}`;
    expect(simnet.execute(`(to-consensus-buff? ${tuple})`).result).toBeSome(Cl.buffer(input));
  });

  it("hashes the tuple into the seed and I", () => {
    expect(toHex(seed)).toBe("e7f7022504b3e401890f2403cb1778672fb6d8b8d36bbe99");
    expect(toHex(i)).toBe("17a6d3e8354e61bf11bed7af3c117117");
  });

  it("builds the tree of height 5", () => {
    expect(toHex(deriveTree(MNEMONIC, VAULT).publicKey())).toBe(
      "0000000a0000000717a6d3e8354e61bf11bed7af3c1171174891ddf2850a3fa176d9d87421ff49c1adb62f72f9beca70",
    );
  });

  it("gives another tree for the key that replaces it", () => {
    expect(toHex(deriveTree(MNEMONIC, { ...VAULT, keyIndex: 1 }).publicKey())).toBe(
      "0000000a00000007ae048784702cfc55097613dda21868e017173c649fa7ebc18648c8e79c78446576cc3359c26710c4",
    );
  });

  it("gives another seed, I and tree for one-time keys of width 8", () => {
    const other = secrets(hashInput(sig, keyTypes(5, 8), VAULT.chainId, VAULT.vault, VAULT.owner));
    expect(toHex(other.seed)).toBe("83e5d0eff1299e371cb7ae7102fb65aee6ce04fd89ea7b1c");
    expect(toHex(other.i)).toBe("3c837fd54be0f13dc2d47a858cc2edeb");
    expect(toHex(deriveTree(MNEMONIC, VAULT, 5, 8).publicKey())).toBe(
      "0000000a000000083c837fd54be0f13dc2d47a858cc2edebd19824773b8b5867afd7aac3877de1d8b4971f024f49280d",
    );
  });

  it("gives another tree for height 10", () => {
    expect(toHex(deriveTree(MNEMONIC, VAULT, 10).publicKey())).toBe(
      "0000000b00000007f23f60ef9634c4d966c9ff1435126904c011b0be8154f58326c9baa87e9eb63c9910b003c1c1c035",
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

  it("shares its seed and I with no other height or width at the same key index", () => {
    // Trees that shared them would share one-time keys: leaf 3 of a tree of
    // height 5 would be leaf 3 of the tree of height 10, and the chains of a
    // key of width 4 would be the first steps of those of a key of width 8.
    const sig = signature(signingKey(MNEMONIC, VAULT.account, VAULT.keyIndex));
    const all = WIDTHS.flatMap((w) =>
      HEIGHTS.map((height) => secrets(hashInput(sig, keyTypes(height, w), VAULT.chainId, VAULT.vault, VAULT.owner))),
    );
    expect(all).toHaveLength(10);
    expect(new Set(all.map(({ seed }) => toHex(seed))).size).toBe(10);
    expect(new Set(all.map(({ i }) => toHex(i))).size).toBe(10);
  });

  it("signs with the lower s", () => {
    const s = BigInt(`0x${toHex(signature(signingKey(MNEMONIC, 0, 0)).subarray(32))}`);
    expect(s <= 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n).toBe(true);
  });
});
