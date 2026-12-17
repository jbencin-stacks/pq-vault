import { readFileSync } from "node:fs";
import { Cl, ClarityValue, cvToValue } from "@stacks/transactions";
import { beforeEach, describe, expect, it } from "vitest";
import { hash, Width, WIDTHS } from "./helpers/lmots";
import { lmsPublicKey, Tree } from "./helpers/lms";

const ERR_ALREADY_REGISTERED = Cl.uint(100);
const ERR_NOT_REGISTERED = Cl.uint(101);
const ERR_INVALID_KEY = Cl.uint(102);
const ERR_INVALID_SIGNATURE = Cl.uint(103);
const ERR_NOT_TRANSFERABLE = Cl.uint(104);
const ERR_NOT_OWNER = Cl.uint(105);
const ERR_LEAF_USED = Cl.uint(106);
const ERR_NEXT_KEY_REQUIRED = Cl.uint(107);

const accounts = simnet.getAccounts();
const deployer = simnet.deployer;
const alice = accounts.get("wallet_1")!;
const bob = accounts.get("wallet_2")!;
const carol = accounts.get("wallet_3")!;

const vault = `${deployer}.pqstx`;
const ft = Cl.contractPrincipal(deployer, "mock-ft");
const otherFt = Cl.contractPrincipal(deployer, "other-ft");
const nft = Cl.contractPrincipal(deployer, "mock-nft");
const proxy = `${deployer}.proxy`;

/** The height of the trees that the vaults in these tests start with. */
const HEIGHT = 5;
/** The width of their one-time keys. The vault itself never looks at it. */
const WIDTH: Width = 4;
const LAST_LEAF = 2 ** HEIGHT - 1;

const trees = new Map<string, Tree>();

/** The tree whose root is `owner`'s key number `keyIndex`. */
function treeOf(owner: string, keyIndex = 0, height = HEIGHT, w = WIDTH) {
  const name = `${owner} ${keyIndex} ${height} ${w}`;
  let tree = trees.get(name);
  if (!tree) {
    const encode = (s: string) => new TextEncoder().encode(s);
    tree = new Tree(hash(encode(`seed ${name}`)), hash(encode(`I ${name}`)).subarray(0, 16), height, w);
    trees.set(name, tree);
  }
  return tree;
}

const publicKey = (owner: string, keyIndex = 0) => Cl.buffer(treeOf(owner, keyIndex).publicKey());

type Signing = {
  /** The vault's key index, which the message names. */
  keyIndex?: number;
  /** The tree that signs. By default the signer's key number `keyIndex`. */
  tree?: Tree;
  /** The key that replaces the vault's key. By default the vault keeps its key. */
  nextKey?: ClarityValue;
};

/** A signature with leaf `leaf` of `tree` over a message that the vault returned. */
const sign = (tree: Tree, leaf: number, message: ClarityValue) =>
  Cl.buffer(tree.sign(leaf, Buffer.from(cvToValue(message).slice(2), "hex")));

const optional = (value?: ClarityValue) => (value ? Cl.some(value) : Cl.none());

type Withdrawal = {
  asset: "stx" | "ft" | "nft";
  token?: ClarityValue;
  /** The token ID for an NFT */
  amount: number;
  recipient: string;
};

/**
 * The arguments that authorize `withdrawal`: the next key, if any, and `owner`'s
 * signature with leaf `leaf`.
 */
function authorize(owner: string, withdrawal: Withdrawal, leaf = 0, signing: Signing = {}) {
  const { keyIndex = 0, tree = treeOf(owner, keyIndex), nextKey } = signing;
  const { result } = simnet.callReadOnlyFn(
    "pqstx",
    "withdrawal-message",
    [
      Cl.principal(owner),
      Cl.uint(keyIndex),
      Cl.stringAscii(withdrawal.asset),
      optional(withdrawal.token),
      Cl.uint(withdrawal.amount),
      Cl.principal(withdrawal.recipient),
      optional(nextKey),
    ],
    owner,
  );
  return [optional(nextKey), sign(tree, leaf, result)];
}

type Transfer = {
  asset: "stx" | "ft" | "nft";
  token?: ClarityValue;
  /** The token ID for an NFT */
  amount: number | bigint;
  sender: string;
  recipient: string;
  memo?: ClarityValue;
};

/**
 * The arguments that authorize `transfer`: the next key, if any, and a signature
 * with leaf `leaf`. By default the sender signs.
 */
function authorizeTransfer(transfer: Transfer, leaf = 0, signing: Signing = {}) {
  const { asset, token, amount, sender, recipient, memo = Cl.none() } = transfer;
  const { keyIndex = 0, tree = treeOf(sender, keyIndex), nextKey } = signing;
  const { result } = simnet.callReadOnlyFn(
    "pqstx",
    "transfer-message",
    [
      Cl.principal(sender),
      Cl.uint(keyIndex),
      Cl.stringAscii(asset),
      optional(token),
      Cl.uint(amount),
      Cl.principal(recipient),
      memo,
      optional(nextKey),
    ],
    sender,
  );
  return [optional(nextKey), sign(tree, leaf, result)];
}

/**
 * The arguments of `rotate-key`: the next key and `owner`'s signature with
 * leaf `leaf`.
 */
function authorizeRotation(owner: string, nextKey: ClarityValue, leaf = 0, signing: Signing = {}) {
  const { keyIndex = 0, tree = treeOf(owner, keyIndex) } = signing;
  const args = [Cl.principal(owner), Cl.uint(keyIndex), nextKey];
  const { result } = simnet.callReadOnlyFn("pqstx", "rotation-message", args, owner);
  return [nextKey, sign(tree, leaf, result)];
}

/** The values printed by the most recent call to the vault, and the last of them. */
let prints: ClarityValue[] = [];
let printed: ClarityValue | undefined;

function call(fn: string, args: ClarityValue[], sender: string) {
  const { result, events } = simnet.callPublicFn("pqstx", fn, args, sender);
  prints = events.filter((e) => e.event === "print_event").map((e) => e.data.value!);
  printed = prints.at(-1);
  return result;
}

const register = (owner: string) => call("register", [publicKey(owner)], owner);

const depositStx = (amount: number, owner: string, sender = owner) =>
  call("deposit-stx", [Cl.uint(amount), Cl.principal(owner)], sender);

/** Withdraw as `owner`, signing exactly what is submitted. */
function withdraw(owner: string, withdrawal: Withdrawal, leaf = 0, signing: Signing = {}) {
  return submit(owner, withdrawal, authorize(owner, withdrawal, leaf, signing));
}

/** Submit `withdrawal` as `sender` with the given next key and signature. */
function submit(sender: string, { asset, token, amount, recipient }: Withdrawal, authorization: ClarityValue[]) {
  const args = [Cl.uint(amount), Cl.principal(recipient), ...authorization];
  return call(`withdraw-${asset}`, token ? [token, ...args] : args, sender);
}

/** The arguments of the transfer function for `transfer`'s asset. Only an NFT's takes no memo. */
const transferArgs = (
  { asset, token, amount, sender, recipient, memo = Cl.none() }: Transfer,
  authorization: ClarityValue[],
) => [
  ...(token ? [token] : []),
  Cl.uint(amount),
  Cl.principal(sender),
  Cl.principal(recipient),
  ...(asset === "nft" ? [] : [memo]),
  ...authorization,
];

/** Transfer as the sender, signing exactly what is submitted. */
function transferAs(transfer: Transfer, leaf = 0, signing: Signing = {}) {
  return submitTransfer(transfer.sender, transfer, authorizeTransfer(transfer, leaf, signing));
}

/** Submit `transfer` as `caller` with the given next key and signature. */
function submitTransfer(caller: string, transfer: Transfer, authorization: ClarityValue[]) {
  return call(`transfer-${transfer.asset}`, transferArgs(transfer, authorization), caller);
}

const vaultOf = (owner: string) =>
  simnet.callReadOnlyFn("pqstx", "get-vault", [Cl.principal(owner)], deployer).result;

/** Replace `owner`'s key with `nextKey`, signing exactly what is submitted. */
const rotate = (owner: string, nextKey: ClarityValue, leaf = 0, signing: Signing = {}) =>
  call("rotate-key", authorizeRotation(owner, nextKey, leaf, signing), owner);

/** Expect `owner`'s vault to hold their key number `keyIndex` and to take its leaves from `leaf` on. */
const expectVault = (owner: string, leaf: number, keyIndex = 0, key = publicKey(owner, keyIndex)) =>
  expect(vaultOf(owner)).toBeSome(Cl.tuple({ key, "key-index": Cl.uint(keyIndex), leaf: Cl.uint(leaf) }));

const readOnly = (fn: string, ...args: ClarityValue[]) => simnet.callReadOnlyFn("pqstx", fn, args, deployer).result;

/** `owner`'s pqSTX */
const stxBalance = (owner: string) => readOnly("get-balance", Cl.principal(owner));

const ftBalance = (owner: string, token = ft) =>
  simnet.callReadOnlyFn("pqstx", "get-ft-balance", [Cl.principal(owner), token], owner).result;

const nftOwner = (id: number) => simnet.callReadOnlyFn("pqstx", "get-nft-owner", [nft, Cl.uint(id)], alice).result;

/** What `address` holds on chain, outside the vault's own bookkeeping. */
const held = (asset: string, address: string) => simnet.getAssetsMap().get(asset)?.get(address) ?? 0n;
const FT_ASSET = ".mock-ft.mock";
const PQSTX_ASSET = ".pqstx.pqstx";

beforeEach(() => {
  for (const [name, file] of [
    ["mock-ft", "mock-ft"],
    ["other-ft", "mock-ft"],
    ["mock-nft", "mock-nft"],
    ["proxy", "proxy"],
  ]) {
    const source = readFileSync(`tests/contracts/${file}.clar`, "utf8");
    simnet.deployContract(name, source, null, deployer);
  }
  simnet.callPublicFn("mock-ft", "mint", [Cl.uint(1000), Cl.principal(alice)], deployer);
  simnet.callPublicFn("mock-nft", "mint", [Cl.uint(1), Cl.principal(alice)], deployer);
  simnet.callPublicFn("mock-nft", "mint", [Cl.uint(2), Cl.principal(bob)], deployer);
});

describe("register", () => {
  it("opens a vault with the given key", () => {
    expect(vaultOf(alice)).toBeNone();
    expect(register(alice)).toBeOk(Cl.bool(true));
    expectVault(alice, 0);
  });

  it.each(WIDTHS)("accepts a key of any standard height with one-time keys of w = %i", (w) => {
    [5, 10, 15, 20, 25].forEach((height, n) => {
      const owner = accounts.get(`wallet_${n + 1}`)!;
      const key = Cl.buffer(lmsPublicKey(height, w, new Uint8Array(16).fill(n), new Uint8Array(24).fill(n)));
      expect(call("register", [key], owner)).toBeOk(Cl.bool(true));
      expectVault(owner, 0, 0, key);
    });
  });

  it("rejects a malformed key", () => {
    const key = treeOf(alice).publicKey();
    const badType = Uint8Array.from(key);
    badType[3] = 9;
    const oneTimeKey = treeOf(alice).leaf(0).publicKey();
    expect(call("register", [Cl.buffer(badType)], alice)).toBeErr(ERR_INVALID_KEY);
    expect(call("register", [Cl.buffer(oneTimeKey)], alice)).toBeErr(ERR_INVALID_KEY);
    expect(call("register", [Cl.buffer(key.subarray(0, 47))], alice)).toBeErr(ERR_INVALID_KEY);
    expect(vaultOf(alice)).toBeNone();
  });

  it("cannot replace the key of an open vault", () => {
    register(alice);
    expect(call("register", [publicKey(alice, 1)], alice)).toBeErr(ERR_ALREADY_REGISTERED);
    expectVault(alice, 0);
  });

  it("opens the vault of the calling contract, not of the transaction's sender", () => {
    simnet.callPublicFn("proxy", "register", [publicKey(alice)], alice);
    expect(vaultOf(alice)).toBeNone();
    expectVault(proxy, 0, 0, publicKey(alice));
  });
});

describe("deposits", () => {
  beforeEach(() => {
    register(alice);
  });

  it("credit STX to the named vault, whoever sends them", () => {
    expect(depositStx(100, alice)).toBeOk(Cl.bool(true));
    expect(depositStx(50, alice, bob)).toBeOk(Cl.bool(true));
    expect(stxBalance(alice)).toBeOk(Cl.uint(150));
    expect(stxBalance(bob)).toBeOk(Cl.uint(0));
    expect(held("STX", vault)).toBe(150n);
    expect(held(PQSTX_ASSET, alice)).toBe(150n);
    expect(readOnly("get-total-supply")).toBeOk(Cl.uint(150));
  });

  it("credit fungible tokens", () => {
    expect(call("deposit-ft", [ft, Cl.uint(300), Cl.principal(alice)], alice)).toBeOk(Cl.bool(true));
    expect(ftBalance(alice)).toBeUint(300);
    expect(held(FT_ASSET, vault)).toBe(300n);
  });

  it("record the owner of an NFT", () => {
    expect(call("deposit-nft", [nft, Cl.uint(1), Cl.principal(alice)], alice)).toBeOk(Cl.bool(true));
    expect(nftOwner(1)).toBeSome(Cl.principal(alice));
  });

  it("are refused for a principal without a vault", () => {
    expect(depositStx(100, bob)).toBeErr(ERR_NOT_REGISTERED);
    expect(call("deposit-ft", [ft, Cl.uint(300), Cl.principal(bob)], alice)).toBeErr(ERR_NOT_REGISTERED);
    expect(call("deposit-nft", [nft, Cl.uint(1), Cl.principal(bob)], alice)).toBeErr(ERR_NOT_REGISTERED);
  });

  it("fail if the token transfer fails", () => {
    expect(call("deposit-ft", [ft, Cl.uint(1001), Cl.principal(alice)], alice)).toBeErr(Cl.uint(1));
    expect(call("deposit-nft", [nft, Cl.uint(2), Cl.principal(alice)], alice)).toBeErr(Cl.uint(1));
    expect(ftBalance(alice)).toBeUint(0);
    expect(nftOwner(2)).toBeNone();
  });
});

describe("withdraw-stx", () => {
  const withdrawal: Withdrawal = { asset: "stx", amount: 40, recipient: carol };

  beforeEach(() => {
    register(alice);
    depositStx(100, alice);
  });

  it("sends to the recipient and moves to the next leaf", () => {
    const before = held("STX", carol);
    expect(withdraw(alice, withdrawal)).toBeOk(Cl.bool(true));
    expect(held("STX", carol) - before).toBe(40n);
    expect(stxBalance(alice)).toBeOk(Cl.uint(60));
    expect(readOnly("get-total-supply")).toBeOk(Cl.uint(60));
    expectVault(alice, 1);
    expect(printed).toBeTuple({
      event: Cl.stringAscii("withdraw-stx"),
      owner: Cl.principal(alice),
      amount: Cl.uint(40),
      recipient: Cl.principal(carol),
      sent: Cl.bool(true),
    });
  });

  it("can be repeated with each next leaf", () => {
    withdraw(alice, withdrawal);
    expect(withdraw(alice, withdrawal, 1)).toBeOk(Cl.bool(true));
    expect(withdraw(alice, { ...withdrawal, amount: 20 }, 2)).toBeOk(Cl.bool(true));
    expect(stxBalance(alice)).toBeOk(Cl.uint(0));
    expectVault(alice, 3);
  });

  it("rejects a withdrawal that was already made", () => {
    const authorization = authorize(alice, withdrawal);
    submit(alice, withdrawal, authorization);
    expect(submit(alice, withdrawal, authorization)).toBeErr(ERR_LEAF_USED);
    expect(stxBalance(alice)).toBeOk(Cl.uint(60));
    expectVault(alice, 1);
  });

  it("accepts a later leaf than the next, and none before it from then on", () => {
    expect(withdraw(alice, { ...withdrawal, amount: 10 }, 3)).toBeOk(Cl.bool(true));
    expectVault(alice, 4);
    for (const leaf of [0, 2, 3]) {
      expect(withdraw(alice, { ...withdrawal, amount: 10 }, leaf)).toBeErr(ERR_LEAF_USED);
    }
    expect(stxBalance(alice)).toBeOk(Cl.uint(90));
    expectVault(alice, 4);
    expect(withdraw(alice, { ...withdrawal, amount: 10 }, 4)).toBeOk(Cl.bool(true));
    expectVault(alice, 5);
  });

  it("rejects an earlier signature even if the vault returns to the key that made it", () => {
    const first = authorize(alice, withdrawal);
    submit(alice, withdrawal, first);
    // Move to key 1 and back to key 0, which starts again at its first leaf
    rotate(alice, publicKey(alice, 1), 1);
    rotate(alice, publicKey(alice, 0), 0, { keyIndex: 1 });
    expectVault(alice, 0, 2, publicKey(alice, 0));
    expect(submit(alice, withdrawal, first)).toBeErr(ERR_INVALID_SIGNATURE);
    expect(stxBalance(alice)).toBeOk(Cl.uint(60));
  });

  it("rejects a signature made for a different amount, recipient or next key", () => {
    const [none, sig] = authorize(alice, withdrawal);
    expect(submit(alice, { ...withdrawal, amount: 41 }, [none, sig])).toBeErr(ERR_INVALID_SIGNATURE);
    expect(submit(alice, { ...withdrawal, recipient: bob }, [none, sig])).toBeErr(ERR_INVALID_SIGNATURE);
    expect(submit(alice, withdrawal, [Cl.some(publicKey(alice, 1)), sig])).toBeErr(ERR_INVALID_SIGNATURE);

    const [nextKey, rotating] = authorize(alice, withdrawal, 0, { nextKey: publicKey(alice, 1) });
    expect(submit(alice, withdrawal, [none, rotating])).toBeErr(ERR_INVALID_SIGNATURE);
    expect(submit(alice, withdrawal, [Cl.some(publicKey(alice, 2)), rotating])).toBeErr(ERR_INVALID_SIGNATURE);
    expectVault(alice, 0);
    expect(submit(alice, withdrawal, [nextKey, rotating])).toBeOk(Cl.bool(true));
  });

  it("rejects a signature from a tree that is not the vault's key", () => {
    const authorization = authorize(alice, withdrawal, 0, { tree: treeOf(alice, 1) });
    expect(submit(alice, withdrawal, authorization)).toBeErr(ERR_INVALID_SIGNATURE);
    expectVault(alice, 0);
  });

  it("rejects a signature made for another asset", () => {
    call("deposit-ft", [ft, Cl.uint(100), Cl.principal(alice)], alice);
    const authorization = authorize(alice, withdrawal);
    expect(submit(alice, { ...withdrawal, asset: "ft", token: ft }, authorization)).toBeErr(ERR_INVALID_SIGNATURE);
  });

  it("rejects the owner's signature when someone else submits it", () => {
    // Bob's vault has the same key as Alice's
    call("register", [publicKey(alice)], bob);
    depositStx(100, bob);
    expect(submit(bob, withdrawal, authorize(alice, withdrawal))).toBeErr(ERR_INVALID_SIGNATURE);
    expect(stxBalance(alice)).toBeOk(Cl.uint(100));
  });

  it("rejects the owner's signature when a contract submits it for them", () => {
    const args = [Cl.uint(40), Cl.principal(carol), ...authorize(alice, withdrawal)];
    expect(simnet.callPublicFn("proxy", "withdraw-stx", args, alice).result).toBeErr(ERR_NOT_REGISTERED);
  });

  it("rejects a caller without a vault", () => {
    expect(withdraw(bob, withdrawal)).toBeErr(ERR_NOT_REGISTERED);
  });

  it("rejects a next key that is malformed or the same as the current key", () => {
    const malformed = Cl.buffer(treeOf(alice, 1).publicKey().subarray(0, 47));
    expect(withdraw(alice, withdrawal, 0, { nextKey: malformed })).toBeErr(ERR_INVALID_KEY);
    expect(withdraw(alice, withdrawal, 0, { nextKey: publicKey(alice) })).toBeErr(ERR_INVALID_KEY);
    expectVault(alice, 0);
  });

  it("uses up the leaf without sending anything if the balance is too low", () => {
    register(bob);
    const before = held("STX", carol);
    // Bob's vault is empty, but the contract holds Alice's 100
    expect(withdraw(bob, withdrawal)).toBeOk(Cl.bool(false));
    expect(held("STX", carol)).toBe(before);
    expect(stxBalance(alice)).toBeOk(Cl.uint(100));
    expectVault(bob, 1);

    depositStx(40, bob);
    expect(withdraw(bob, withdrawal, 1)).toBeOk(Cl.bool(true));
  });

  it("uses up the leaf if the transfer fails", () => {
    expect(withdraw(alice, { ...withdrawal, amount: 0 })).toBeOk(Cl.bool(false));
    expect(stxBalance(alice)).toBeOk(Cl.uint(100));
    expectVault(alice, 1);
  });
});

describe("withdraw-ft", () => {
  const withdrawal: Withdrawal = { asset: "ft", token: ft, amount: 40, recipient: carol };

  beforeEach(() => {
    register(alice);
    call("deposit-ft", [ft, Cl.uint(100), Cl.principal(alice)], alice);
  });

  it("sends to the recipient and moves to the next leaf", () => {
    expect(withdraw(alice, withdrawal)).toBeOk(Cl.bool(true));
    expect(held(FT_ASSET, carol)).toBe(40n);
    expect(ftBalance(alice)).toBeUint(60);
    expectVault(alice, 1);
  });

  it("rejects a signature made for a different token", () => {
    const authorization = authorize(alice, withdrawal);
    expect(submit(alice, { ...withdrawal, token: otherFt }, authorization)).toBeErr(ERR_INVALID_SIGNATURE);
  });

  it("keeps each token's balances apart", () => {
    expect(withdraw(alice, { ...withdrawal, token: otherFt })).toBeOk(Cl.bool(false));
    expect(ftBalance(alice)).toBeUint(100);
  });

  it("uses up the leaf without sending anything if the balance is too low", () => {
    register(bob);
    expect(withdraw(bob, withdrawal)).toBeOk(Cl.bool(false));
    expect(held(FT_ASSET, carol)).toBe(0n);
    expectVault(bob, 1);
  });

  it("uses up the leaf if the token refuses the transfer", () => {
    simnet.callPublicFn("mock-ft", "set-failing", [Cl.bool(true)], deployer);
    expect(withdraw(alice, withdrawal)).toBeOk(Cl.bool(false));
    expect(ftBalance(alice)).toBeUint(100);
    expectVault(alice, 1);

    simnet.callPublicFn("mock-ft", "set-failing", [Cl.bool(false)], deployer);
    expect(withdraw(alice, withdrawal, 1)).toBeOk(Cl.bool(true));
    expect(ftBalance(alice)).toBeUint(60);
  });

  it("does not let the token take more than the amount withdrawn", () => {
    simnet.callPublicFn("mock-ft", "set-skim", [Cl.uint(10)], deployer);
    expect(withdraw(alice, withdrawal)).toBeOk(Cl.bool(false));
    expect(held(FT_ASSET, vault)).toBe(100n);
    expect(ftBalance(alice)).toBeUint(100);
    expect(printed).toBeTuple({
      event: Cl.stringAscii("withdraw-ft"),
      owner: Cl.principal(alice),
      token: ft,
      amount: Cl.uint(40),
      recipient: Cl.principal(carol),
      sent: Cl.bool(false),
    });
  });
});

describe("withdraw-nft", () => {
  const withdrawal: Withdrawal = { asset: "nft", token: nft, amount: 1, recipient: carol };
  const ownerOnChain = (id: number) => simnet.callReadOnlyFn("mock-nft", "get-owner", [Cl.uint(id)], alice).result;

  beforeEach(() => {
    register(alice);
    register(bob);
    call("deposit-nft", [nft, Cl.uint(1), Cl.principal(alice)], alice);
  });

  it("sends to the recipient and moves to the next leaf", () => {
    expect(withdraw(alice, withdrawal)).toBeOk(Cl.bool(true));
    expect(ownerOnChain(1)).toBeOk(Cl.some(Cl.principal(carol)));
    expect(nftOwner(1)).toBeNone();
    expectVault(alice, 1);
  });

  it("uses up the leaf without sending anything if the NFT is in someone else's vault", () => {
    expect(withdraw(bob, withdrawal)).toBeOk(Cl.bool(false));
    expect(ownerOnChain(1)).toBeOk(Cl.some(Cl.principal(vault)));
    expect(nftOwner(1)).toBeSome(Cl.principal(alice));
    expectVault(bob, 1);
  });

  it("rejects a signature made for a fungible token withdrawal", () => {
    const authorization = authorize(alice, { ...withdrawal, asset: "ft" });
    expect(submit(alice, withdrawal, authorization)).toBeErr(ERR_INVALID_SIGNATURE);
  });
});

describe("transfer-stx", () => {
  const memo = Cl.some(Cl.bufferFromAscii("invoice 7"));
  const transfer: Transfer = { asset: "stx", amount: 40, sender: alice, recipient: bob, memo };

  beforeEach(() => {
    register(alice);
    register(bob);
    depositStx(100, alice);
  });

  it("moves pqSTX to the recipient's vault and moves the sender to the next leaf", () => {
    expect(transferAs(transfer)).toBeOk(Cl.bool(true));
    expect(stxBalance(alice)).toBeOk(Cl.uint(60));
    expect(stxBalance(bob)).toBeOk(Cl.uint(40));
    expectVault(alice, 1);
    expectVault(bob, 0);
    // The STX stay where they are
    expect(held("STX", vault)).toBe(100n);
    expect(readOnly("get-total-supply")).toBeOk(Cl.uint(100));
    expect(printed).toBeTuple({
      event: Cl.stringAscii("transfer-stx"),
      sender: Cl.principal(alice),
      amount: Cl.uint(40),
      recipient: Cl.principal(bob),
      memo,
      sent: Cl.bool(true),
    });
  });

  it("lets the recipient withdraw what they received with their own key", () => {
    transferAs(transfer);
    const before = held("STX", carol);
    expect(withdraw(bob, { asset: "stx", amount: 40, recipient: carol })).toBeOk(Cl.bool(true));
    expect(held("STX", carol) - before).toBe(40n);
    expect(withdraw(alice, { asset: "stx", amount: 61, recipient: carol }, 1)).toBeOk(Cl.bool(false));
  });

  it("can be repeated with each next leaf", () => {
    transferAs(transfer);
    expect(transferAs({ ...transfer, memo: undefined }, 1)).toBeOk(Cl.bool(true));
    expect(stxBalance(bob)).toBeOk(Cl.uint(80));
    expectVault(alice, 2);
  });

  it("rejects a transfer that was already made", () => {
    const authorization = authorizeTransfer(transfer);
    submitTransfer(alice, transfer, authorization);
    expect(submitTransfer(alice, transfer, authorization)).toBeErr(ERR_LEAF_USED);
    expect(stxBalance(bob)).toBeOk(Cl.uint(40));
  });

  it("accepts a later leaf than the next, and none before it from then on", () => {
    expect(transferAs(transfer, 3)).toBeOk(Cl.bool(true));
    expect(transferAs(transfer, 2)).toBeErr(ERR_LEAF_USED);
    expect(transferAs({ ...transfer, memo: undefined }, 3)).toBeErr(ERR_LEAF_USED);
    expect(stxBalance(bob)).toBeOk(Cl.uint(40));
    expectVault(alice, 4);
  });

  it("rejects an earlier signature even if the vault returns to the key that made it", () => {
    const first = authorizeTransfer(transfer);
    submitTransfer(alice, transfer, first);
    // Move to key 1 and back to key 0, which starts again at its first leaf
    rotate(alice, publicKey(alice, 1), 1);
    rotate(alice, publicKey(alice, 0), 0, { keyIndex: 1 });
    expectVault(alice, 0, 2, publicKey(alice, 0));
    expect(submitTransfer(alice, transfer, first)).toBeErr(ERR_INVALID_SIGNATURE);
    expect(stxBalance(bob)).toBeOk(Cl.uint(40));
  });

  it("rejects a signature made for a different amount, recipient, memo or next key", () => {
    register(carol);
    const [none, sig] = authorizeTransfer(transfer);
    const otherMemo = Cl.some(Cl.bufferFromAscii("invoice 8"));
    expect(submitTransfer(alice, { ...transfer, amount: 41 }, [none, sig])).toBeErr(ERR_INVALID_SIGNATURE);
    expect(submitTransfer(alice, { ...transfer, recipient: carol }, [none, sig])).toBeErr(ERR_INVALID_SIGNATURE);
    expect(submitTransfer(alice, { ...transfer, memo: otherMemo }, [none, sig])).toBeErr(ERR_INVALID_SIGNATURE);
    expect(submitTransfer(alice, { ...transfer, memo: undefined }, [none, sig])).toBeErr(ERR_INVALID_SIGNATURE);
    expect(submitTransfer(alice, transfer, [Cl.some(publicKey(alice, 1)), sig])).toBeErr(ERR_INVALID_SIGNATURE);

    const [, rotating] = authorizeTransfer(transfer, 0, { nextKey: publicKey(alice, 1) });
    expect(submitTransfer(alice, transfer, [none, rotating])).toBeErr(ERR_INVALID_SIGNATURE);
    expect(submitTransfer(alice, transfer, [Cl.some(publicKey(alice, 2)), rotating])).toBeErr(ERR_INVALID_SIGNATURE);
    expectVault(alice, 0);
  });

  it("rejects a signature made for a withdrawal, and a withdrawal signed as a transfer", () => {
    const withdrawal: Withdrawal = { asset: "stx", amount: 40, recipient: bob };
    const plain = { ...transfer, memo: undefined };
    expect(submitTransfer(alice, plain, authorize(alice, withdrawal))).toBeErr(ERR_INVALID_SIGNATURE);
    expect(submit(alice, withdrawal, authorizeTransfer(plain))).toBeErr(ERR_INVALID_SIGNATURE);
    expectVault(alice, 0);
  });

  it("rejects a sender who is not the caller, whoever signed", () => {
    expect(submitTransfer(bob, transfer, authorizeTransfer(transfer))).toBeErr(ERR_NOT_OWNER);
    // Bob's key is the one that his call is checked against
    expect(submitTransfer(bob, transfer, authorizeTransfer(transfer, 0, { tree: treeOf(bob) }))).toBeErr(ERR_NOT_OWNER);
    expect(stxBalance(alice)).toBeOk(Cl.uint(100));
    expectVault(alice, 0);
  });

  it("rejects the sender's signature when someone else transfers from their own vault with it", () => {
    // Carol's vault has the same key as Alice's
    call("register", [publicKey(alice)], carol);
    depositStx(100, carol);
    const authorization = authorizeTransfer(transfer);
    expect(submitTransfer(carol, { ...transfer, sender: carol }, authorization)).toBeErr(ERR_INVALID_SIGNATURE);
    expect(stxBalance(carol)).toBeOk(Cl.uint(100));
  });

  it("rejects the sender's signature when a contract submits it for them", () => {
    const args = transferArgs(transfer, authorizeTransfer(transfer));
    expect(simnet.callPublicFn("proxy", "transfer-stx", args, alice).result).toBeErr(ERR_NOT_REGISTERED);
    // Even if that contract has a vault of its own
    simnet.callPublicFn("proxy", "register", [publicKey(alice)], alice);
    expect(simnet.callPublicFn("proxy", "transfer-stx", args, alice).result).toBeErr(ERR_NOT_OWNER);
    expect(stxBalance(alice)).toBeOk(Cl.uint(100));
  });

  it("rejects a caller without a vault", () => {
    expect(transferAs({ ...transfer, sender: carol })).toBeErr(ERR_NOT_REGISTERED);
  });

  it("rejects a next key that is malformed or the same as the current key", () => {
    const malformed = Cl.buffer(treeOf(alice, 1).publicKey().subarray(0, 47));
    expect(transferAs(transfer, 0, { nextKey: malformed })).toBeErr(ERR_INVALID_KEY);
    expect(transferAs(transfer, 0, { nextKey: publicKey(alice) })).toBeErr(ERR_INVALID_KEY);
    expectVault(alice, 0);
  });

  it("uses up the leaf without sending anything if the recipient has no vault", () => {
    expect(transferAs({ ...transfer, recipient: carol })).toBeOk(Cl.bool(false));
    expect(stxBalance(alice)).toBeOk(Cl.uint(100));
    expect(stxBalance(carol)).toBeOk(Cl.uint(0));
    expectVault(alice, 1);
    expect(printed).toBeTuple({
      event: Cl.stringAscii("transfer-stx"),
      sender: Cl.principal(alice),
      amount: Cl.uint(40),
      recipient: Cl.principal(carol),
      memo,
      sent: Cl.bool(false),
    });

    register(carol);
    expect(transferAs({ ...transfer, recipient: carol }, 1)).toBeOk(Cl.bool(true));
    expect(stxBalance(carol)).toBeOk(Cl.uint(40));
  });

  it("uses up the leaf without sending anything if the balance is too low", () => {
    expect(transferAs({ ...transfer, amount: 101 })).toBeOk(Cl.bool(false));
    expect(stxBalance(alice)).toBeOk(Cl.uint(100));
    expect(stxBalance(bob)).toBeOk(Cl.uint(0));
    expectVault(alice, 1);
  });

  it("uses up the leaf if the amount is zero or the recipient is the sender", () => {
    expect(transferAs({ ...transfer, amount: 0 })).toBeOk(Cl.bool(false));
    expect(transferAs({ ...transfer, recipient: alice }, 1)).toBeOk(Cl.bool(false));
    expect(stxBalance(alice)).toBeOk(Cl.uint(100));
    expectVault(alice, 2);
  });
});

describe("transfer-ft", () => {
  const memo = Cl.some(Cl.bufferFromAscii("invoice 7"));
  const transfer: Transfer = { asset: "ft", token: ft, amount: 40, sender: alice, recipient: bob, memo };

  beforeEach(() => {
    register(alice);
    register(bob);
    call("deposit-ft", [ft, Cl.uint(100), Cl.principal(alice)], alice);
  });

  it("moves the balance to the recipient's vault and moves the sender to the next leaf", () => {
    expect(transferAs(transfer)).toBeOk(Cl.bool(true));
    expect(ftBalance(alice)).toBeUint(60);
    expect(ftBalance(bob)).toBeUint(40);
    expectVault(alice, 1);
    expectVault(bob, 0);
    // The tokens stay where they are
    expect(held(FT_ASSET, vault)).toBe(100n);
    expect(printed).toBeTuple({
      event: Cl.stringAscii("transfer-ft"),
      sender: Cl.principal(alice),
      token: ft,
      amount: Cl.uint(40),
      recipient: Cl.principal(bob),
      memo,
      sent: Cl.bool(true),
    });
  });

  it("lets the recipient withdraw what they received with their own key", () => {
    transferAs(transfer);
    expect(withdraw(bob, { asset: "ft", token: ft, amount: 40, recipient: carol })).toBeOk(Cl.bool(true));
    expect(held(FT_ASSET, carol)).toBe(40n);
    expect(withdraw(alice, { asset: "ft", token: ft, amount: 61, recipient: carol }, 1)).toBeOk(Cl.bool(false));
  });

  it("adds to what the recipient already has", () => {
    call("deposit-ft", [ft, Cl.uint(5), Cl.principal(bob)], alice);
    expect(transferAs(transfer)).toBeOk(Cl.bool(true));
    expect(ftBalance(bob)).toBeUint(45);
  });

  it("does not call the token", () => {
    simnet.callPublicFn("mock-ft", "set-failing", [Cl.bool(true)], deployer);
    expect(transferAs(transfer)).toBeOk(Cl.bool(true));
    expect(ftBalance(bob)).toBeUint(40);
  });

  it("rejects a signature made for a different token, memo or asset", () => {
    const authorization = authorizeTransfer(transfer);
    const pqstx: Transfer = { ...transfer, asset: "stx", token: undefined };
    depositStx(100, alice);
    expect(submitTransfer(alice, { ...transfer, token: otherFt }, authorization)).toBeErr(ERR_INVALID_SIGNATURE);
    expect(submitTransfer(alice, { ...transfer, memo: undefined }, authorization)).toBeErr(ERR_INVALID_SIGNATURE);
    expect(submitTransfer(alice, pqstx, authorization)).toBeErr(ERR_INVALID_SIGNATURE);
    expect(submitTransfer(alice, transfer, authorizeTransfer(pqstx))).toBeErr(ERR_INVALID_SIGNATURE);
    expectVault(alice, 0);
  });

  it("rejects a signature made for a withdrawal, and a withdrawal signed as a transfer", () => {
    const withdrawal: Withdrawal = { asset: "ft", token: ft, amount: 40, recipient: bob };
    const plain = { ...transfer, memo: undefined };
    expect(submitTransfer(alice, plain, authorize(alice, withdrawal))).toBeErr(ERR_INVALID_SIGNATURE);
    expect(submit(alice, withdrawal, authorizeTransfer(plain))).toBeErr(ERR_INVALID_SIGNATURE);
  });

  it("rejects a sender who is not the caller, whoever signed", () => {
    expect(submitTransfer(bob, transfer, authorizeTransfer(transfer))).toBeErr(ERR_NOT_OWNER);
    expect(submitTransfer(bob, transfer, authorizeTransfer(transfer, 0, { tree: treeOf(bob) }))).toBeErr(ERR_NOT_OWNER);
    expect(ftBalance(alice)).toBeUint(100);
  });

  it("rejects a caller without a vault", () => {
    expect(transferAs({ ...transfer, sender: carol })).toBeErr(ERR_NOT_REGISTERED);
  });

  it("keeps each token's balances apart", () => {
    expect(transferAs({ ...transfer, token: otherFt })).toBeOk(Cl.bool(false));
    expect(ftBalance(alice)).toBeUint(100);
    expect(ftBalance(bob, otherFt)).toBeUint(0);
  });

  it("uses up the leaf without sending anything if the recipient has no vault", () => {
    expect(transferAs({ ...transfer, recipient: carol })).toBeOk(Cl.bool(false));
    expect(ftBalance(alice)).toBeUint(100);
    expect(ftBalance(carol)).toBeUint(0);
    expectVault(alice, 1);
    expect(printed).toBeTuple({
      event: Cl.stringAscii("transfer-ft"),
      sender: Cl.principal(alice),
      token: ft,
      amount: Cl.uint(40),
      recipient: Cl.principal(carol),
      memo,
      sent: Cl.bool(false),
    });
  });

  it("uses up the leaf without sending anything if the balance is too low", () => {
    expect(transferAs({ ...transfer, amount: 101 })).toBeOk(Cl.bool(false));
    expect(transferAs({ ...transfer, amount: 100 }, 1)).toBeOk(Cl.bool(true));
    expect(ftBalance(alice)).toBeUint(0);
    expect(ftBalance(bob)).toBeUint(100);
    expectVault(alice, 2);
  });

  it("uses up the leaf if the amount is zero or the recipient is the sender", () => {
    expect(transferAs({ ...transfer, amount: 0 })).toBeOk(Cl.bool(false));
    expect(transferAs({ ...transfer, recipient: alice }, 1)).toBeOk(Cl.bool(false));
    expect(ftBalance(alice)).toBeUint(100);
    expectVault(alice, 2);
  });

  it("uses up the leaf rather than abort if the recipient's balance would overflow", () => {
    // A token that reports deposits it did not make can record any balance
    const max = 2n ** 128n - 1n;
    simnet.callPublicFn("mock-ft", "set-hollow", [Cl.bool(true)], deployer);
    call("deposit-ft", [ft, Cl.uint(max - 39n), Cl.principal(bob)], bob);
    expect(transferAs(transfer)).toBeOk(Cl.bool(false));
    expect(ftBalance(alice)).toBeUint(100);
    expect(ftBalance(bob)).toBeUint(max - 39n);
    expectVault(alice, 1);
    expect(transferAs({ ...transfer, amount: 39 }, 1)).toBeOk(Cl.bool(true));
    expect(ftBalance(bob)).toBeUint(max);
  });
});

describe("transfer-nft", () => {
  const transfer: Transfer = { asset: "nft", token: nft, amount: 1, sender: alice, recipient: bob };
  const ownerOnChain = (id: number) => simnet.callReadOnlyFn("mock-nft", "get-owner", [Cl.uint(id)], alice).result;

  beforeEach(() => {
    register(alice);
    register(bob);
    call("deposit-nft", [nft, Cl.uint(1), Cl.principal(alice)], alice);
  });

  it("moves the NFT to the recipient's vault and moves the sender to the next leaf", () => {
    expect(transferAs(transfer)).toBeOk(Cl.bool(true));
    expect(nftOwner(1)).toBeSome(Cl.principal(bob));
    expectVault(alice, 1);
    expectVault(bob, 0);
    // The NFT stays where it is
    expect(ownerOnChain(1)).toBeOk(Cl.some(Cl.principal(vault)));
    expect(printed).toBeTuple({
      event: Cl.stringAscii("transfer-nft"),
      sender: Cl.principal(alice),
      token: nft,
      id: Cl.uint(1),
      recipient: Cl.principal(bob),
      sent: Cl.bool(true),
    });
  });

  it("lets the recipient withdraw it with their own key, and no longer the sender", () => {
    transferAs(transfer);
    const withdrawal: Withdrawal = { asset: "nft", token: nft, amount: 1, recipient: carol };
    expect(withdraw(alice, withdrawal, 1)).toBeOk(Cl.bool(false));
    expect(withdraw(bob, withdrawal)).toBeOk(Cl.bool(true));
    expect(ownerOnChain(1)).toBeOk(Cl.some(Cl.principal(carol)));
  });

  it("rejects a signature made for a different ID or recipient, or for a fungible token", () => {
    register(carol);
    const authorization = authorizeTransfer(transfer);
    expect(submitTransfer(alice, { ...transfer, amount: 2 }, authorization)).toBeErr(ERR_INVALID_SIGNATURE);
    expect(submitTransfer(alice, { ...transfer, recipient: carol }, authorization)).toBeErr(ERR_INVALID_SIGNATURE);
    expect(submitTransfer(alice, transfer, authorizeTransfer({ ...transfer, asset: "ft" }))).toBeErr(
      ERR_INVALID_SIGNATURE,
    );
    expectVault(alice, 0);
  });

  it("rejects a signature made for a withdrawal, and a withdrawal signed as a transfer", () => {
    const withdrawal: Withdrawal = { asset: "nft", token: nft, amount: 1, recipient: bob };
    expect(submitTransfer(alice, transfer, authorize(alice, withdrawal))).toBeErr(ERR_INVALID_SIGNATURE);
    expect(submit(alice, withdrawal, authorizeTransfer(transfer))).toBeErr(ERR_INVALID_SIGNATURE);
  });

  it("rejects a sender who is not the caller, whoever signed", () => {
    expect(submitTransfer(bob, transfer, authorizeTransfer(transfer))).toBeErr(ERR_NOT_OWNER);
    expect(submitTransfer(bob, transfer, authorizeTransfer(transfer, 0, { tree: treeOf(bob) }))).toBeErr(ERR_NOT_OWNER);
    expect(nftOwner(1)).toBeSome(Cl.principal(alice));
  });

  it("rejects a caller without a vault", () => {
    expect(transferAs({ ...transfer, sender: carol })).toBeErr(ERR_NOT_REGISTERED);
  });

  it("uses up the leaf without sending anything if the NFT is in someone else's vault", () => {
    register(carol);
    expect(transferAs({ ...transfer, sender: bob, recipient: carol })).toBeOk(Cl.bool(false));
    expect(nftOwner(1)).toBeSome(Cl.principal(alice));
    expectVault(bob, 1);
  });

  it("uses up the leaf without sending anything if the NFT is not in the vault at all", () => {
    expect(transferAs({ ...transfer, amount: 2 })).toBeOk(Cl.bool(false));
    expect(nftOwner(2)).toBeNone();
    expectVault(alice, 1);
  });

  it("uses up the leaf without sending anything if the recipient has no vault", () => {
    expect(transferAs({ ...transfer, recipient: carol })).toBeOk(Cl.bool(false));
    expect(nftOwner(1)).toBeSome(Cl.principal(alice));
    expectVault(alice, 1);
    expect(printed).toBeTuple({
      event: Cl.stringAscii("transfer-nft"),
      sender: Cl.principal(alice),
      token: nft,
      id: Cl.uint(1),
      recipient: Cl.principal(carol),
      sent: Cl.bool(false),
    });
  });

  it("uses up the leaf if the recipient is the sender", () => {
    expect(transferAs({ ...transfer, recipient: alice })).toBeOk(Cl.bool(false));
    expect(nftOwner(1)).toBeSome(Cl.principal(alice));
    expectVault(alice, 1);
  });
});

describe("a signature that names a next key", () => {
  const withdrawal: Withdrawal = { asset: "stx", amount: 10, recipient: carol };
  const transfer: Transfer = { asset: "stx", amount: 10, sender: alice, recipient: bob };

  beforeEach(() => {
    register(alice);
    register(bob);
    depositStx(100, alice);
  });

  it("replaces the vault's key after a withdrawal", () => {
    expect(withdraw(alice, withdrawal, 0, { nextKey: publicKey(alice, 1) })).toBeOk(Cl.bool(true));
    expect(stxBalance(alice)).toBeOk(Cl.uint(90));
    expectVault(alice, 0, 1);
    // The withdrawal's own event comes last
    expect(prints).toHaveLength(2);
    expect(prints[0]).toBeTuple({
      event: Cl.stringAscii("rotate-key"),
      owner: Cl.principal(alice),
      key: publicKey(alice, 1),
      "key-index": Cl.uint(1),
    });
    expect(printed).toBeTuple({
      event: Cl.stringAscii("withdraw-stx"),
      owner: Cl.principal(alice),
      amount: Cl.uint(10),
      recipient: Cl.principal(carol),
      sent: Cl.bool(true),
    });
  });

  it("replaces the vault's key after a transfer", () => {
    expect(transferAs(transfer, 0, { nextKey: publicKey(alice, 1) })).toBeOk(Cl.bool(true));
    expect(stxBalance(bob)).toBeOk(Cl.uint(10));
    expectVault(alice, 0, 1);
    expectVault(bob, 0);
  });

  it("hands over to the next key, which starts at its first leaf", () => {
    withdraw(alice, withdrawal, 7, { nextKey: publicKey(alice, 1) });
    expectVault(alice, 0, 1);
    // The old key no longer signs, whichever key index its signature names
    expect(withdraw(alice, withdrawal, 8)).toBeErr(ERR_INVALID_SIGNATURE);
    expect(withdraw(alice, withdrawal, 8, { keyIndex: 1, tree: treeOf(alice, 0) })).toBeErr(ERR_INVALID_SIGNATURE);
    // The new key signs for key index 1 only
    expect(withdraw(alice, withdrawal, 0, { tree: treeOf(alice, 1) })).toBeErr(ERR_INVALID_SIGNATURE);
    expect(withdraw(alice, withdrawal, 0, { keyIndex: 1 })).toBeOk(Cl.bool(true));
    expect(transferAs(transfer, 1, { keyIndex: 1 })).toBeOk(Cl.bool(true));
    expectVault(alice, 2, 1);
  });

  it("replaces the key even if nothing is sent", () => {
    expect(withdraw(alice, { ...withdrawal, amount: 101 }, 0, { nextKey: publicKey(alice, 1) })).toBeOk(Cl.bool(false));
    expect(stxBalance(alice)).toBeOk(Cl.uint(100));
    expectVault(alice, 0, 1);
  });

  it("can be repeated, counting the keys", () => {
    withdraw(alice, withdrawal, 0, { nextKey: publicKey(alice, 1) });
    withdraw(alice, withdrawal, 0, { keyIndex: 1, nextKey: publicKey(alice, 2) });
    expect(withdraw(alice, withdrawal, 3, { keyIndex: 2, nextKey: publicKey(alice, 3) })).toBeOk(Cl.bool(true));
    expectVault(alice, 0, 3);
    expect(stxBalance(alice)).toBeOk(Cl.uint(70));
  });

  it("can move to a tree of another height", () => {
    const tall = treeOf(alice, 1, 10);
    const nextKey = Cl.buffer(tall.publicKey());
    expect(withdraw(alice, withdrawal, 0, { nextKey })).toBeOk(Cl.bool(true));
    expectVault(alice, 0, 1, nextKey);
    // More leaves than the first key had
    expect(withdraw(alice, withdrawal, 1000, { keyIndex: 1, tree: tall })).toBeOk(Cl.bool(true));
    expectVault(alice, 1001, 1, nextKey);
    expect(withdraw(alice, withdrawal, 1023, { keyIndex: 1, tree: tall })).toBeErr(ERR_NEXT_KEY_REQUIRED);
  });
});

// A key names the width of its one-time keys, so the owner chooses it key by
// key. The tests above use one width, because the vault leaves it to `lms`.
describe.each(WIDTHS)("a vault whose key has one-time keys of w = %i", (w) => {
  const other: Width = w === 4 ? 8 : 4;
  const withdrawal: Withdrawal = { asset: "stx", amount: 10, recipient: carol };
  const transfer: Transfer = { asset: "stx", amount: 10, sender: alice, recipient: bob };
  const tree = treeOf(alice, 0, HEIGHT, w);
  const key = Cl.buffer(tree.publicKey());

  beforeEach(() => {
    call("register", [key], alice);
    register(bob);
    depositStx(100, alice);
  });

  it("withdraws, transfers and replaces its key", () => {
    expect(withdraw(alice, withdrawal, 0, { tree })).toBeOk(Cl.bool(true));
    expect(transferAs(transfer, 1, { tree })).toBeOk(Cl.bool(true));
    expect(stxBalance(alice)).toBeOk(Cl.uint(80));
    expect(stxBalance(bob)).toBeOk(Cl.uint(10));
    expectVault(alice, 2, 0, key);
    const nextKey = Cl.buffer(treeOf(alice, 1, HEIGHT, w).publicKey());
    expect(rotate(alice, nextKey, 2, { tree })).toBeOk(Cl.bool(true));
    expectVault(alice, 0, 1, nextKey);
  });

  it("uses up its leaves, and must name a next key at the last", () => {
    expect(withdraw(alice, withdrawal, 3, { tree })).toBeOk(Cl.bool(true));
    expect(withdraw(alice, withdrawal, 3, { tree })).toBeErr(ERR_LEAF_USED);
    expect(withdraw(alice, withdrawal, LAST_LEAF, { tree })).toBeErr(ERR_NEXT_KEY_REQUIRED);
    expectVault(alice, 4, 0, key);
  });

  it("rejects a signature that does not match the withdrawal", () => {
    const authorization = authorize(alice, withdrawal, 0, { tree });
    expect(submit(alice, { ...withdrawal, amount: 11 }, authorization)).toBeErr(ERR_INVALID_SIGNATURE);
    expect(stxBalance(alice)).toBeOk(Cl.uint(100));
    expectVault(alice, 0, 0, key);
  });

  it("can move to a key of the other width, and back", () => {
    const second = treeOf(alice, 1, HEIGHT, other);
    const secondKey = Cl.buffer(second.publicKey());
    expect(withdraw(alice, withdrawal, 0, { tree, nextKey: secondKey })).toBeOk(Cl.bool(true));
    expectVault(alice, 0, 1, secondKey);
    // The first key no longer signs
    expect(withdraw(alice, withdrawal, 1, { keyIndex: 1, tree })).toBeErr(ERR_INVALID_SIGNATURE);

    const third = treeOf(alice, 2, HEIGHT, w);
    const thirdKey = Cl.buffer(third.publicKey());
    expect(rotate(alice, thirdKey, 0, { keyIndex: 1, tree: second })).toBeOk(Cl.bool(true));
    expect(withdraw(alice, withdrawal, 0, { keyIndex: 2, tree: third })).toBeOk(Cl.bool(true));
    expectVault(alice, 1, 2, thirdKey);
    expect(stxBalance(alice)).toBeOk(Cl.uint(80));
  });
});

describe("a key's last leaf", () => {
  const withdrawal: Withdrawal = { asset: "stx", amount: 10, recipient: carol };
  const transfer: Transfer = { asset: "stx", amount: 10, sender: alice, recipient: bob };

  beforeEach(() => {
    register(alice);
    register(bob);
    depositStx(100, alice);
  });

  it("cannot sign a withdrawal that names no next key", () => {
    expect(withdraw(alice, withdrawal, LAST_LEAF)).toBeErr(ERR_NEXT_KEY_REQUIRED);
    expect(stxBalance(alice)).toBeOk(Cl.uint(100));
    expectVault(alice, 0);
  });

  it("cannot sign a transfer that names no next key", () => {
    expect(transferAs(transfer, LAST_LEAF)).toBeErr(ERR_NEXT_KEY_REQUIRED);
    expect(stxBalance(bob)).toBeOk(Cl.uint(0));
    expectVault(alice, 0);
  });

  it("signs a withdrawal that names one", () => {
    expect(withdraw(alice, withdrawal, LAST_LEAF, { nextKey: publicKey(alice, 1) })).toBeOk(Cl.bool(true));
    expect(stxBalance(alice)).toBeOk(Cl.uint(90));
    expectVault(alice, 0, 1);
  });

  it("signs a transfer that names one", () => {
    expect(transferAs(transfer, LAST_LEAF, { nextKey: publicKey(alice, 1) })).toBeOk(Cl.bool(true));
    expect(stxBalance(bob)).toBeOk(Cl.uint(10));
    expectVault(alice, 0, 1);
  });

  it("is all that is left after the leaf before it", () => {
    expect(withdraw(alice, withdrawal, LAST_LEAF - 1)).toBeOk(Cl.bool(true));
    expectVault(alice, LAST_LEAF);
    expect(withdraw(alice, withdrawal, LAST_LEAF)).toBeErr(ERR_NEXT_KEY_REQUIRED);
    expect(rotate(alice, publicKey(alice, 1), LAST_LEAF)).toBeOk(Cl.bool(true));
    expectVault(alice, 0, 1);
  });

  it("is reached one signature at a time", () => {
    for (let leaf = 0; leaf < LAST_LEAF; leaf++) {
      expect(withdraw(alice, { ...withdrawal, amount: 1 }, leaf)).toBeOk(Cl.bool(true));
    }
    expectVault(alice, LAST_LEAF);
    expect(withdraw(alice, { ...withdrawal, amount: 1 }, LAST_LEAF)).toBeErr(ERR_NEXT_KEY_REQUIRED);
    const signing = { nextKey: publicKey(alice, 1) };
    expect(withdraw(alice, { ...withdrawal, amount: 1 }, LAST_LEAF, signing)).toBeOk(Cl.bool(true));
    expect(stxBalance(alice)).toBeOk(Cl.uint(100 - 2 ** HEIGHT));
    expectVault(alice, 0, 1);
  });
});

describe("rotate-key", () => {
  beforeEach(() => {
    register(alice);
    depositStx(100, alice);
  });

  it("replaces the vault's key and moves nothing", () => {
    expect(rotate(alice, publicKey(alice, 1))).toBeOk(Cl.bool(true));
    expectVault(alice, 0, 1);
    expect(stxBalance(alice)).toBeOk(Cl.uint(100));
    expect(prints).toHaveLength(1);
    expect(printed).toBeTuple({
      event: Cl.stringAscii("rotate-key"),
      owner: Cl.principal(alice),
      key: publicKey(alice, 1),
      "key-index": Cl.uint(1),
    });
  });

  it("can be signed with any unused leaf, the last one included", () => {
    const withdrawal: Withdrawal = { asset: "stx", amount: 10, recipient: carol };
    withdraw(alice, withdrawal, 4);
    expect(rotate(alice, publicKey(alice, 1), 4)).toBeErr(ERR_LEAF_USED);
    expect(rotate(alice, publicKey(alice, 1), 2)).toBeErr(ERR_LEAF_USED);
    expectVault(alice, 5);
    expect(rotate(alice, publicKey(alice, 1), LAST_LEAF)).toBeOk(Cl.bool(true));
    expect(rotate(alice, publicKey(alice, 2), 5, { keyIndex: 1 })).toBeOk(Cl.bool(true));
    expectVault(alice, 0, 2);
  });

  it("rejects a signature made for a different next key", () => {
    const [, sig] = authorizeRotation(alice, publicKey(alice, 1));
    expect(call("rotate-key", [publicKey(alice, 2), sig], alice)).toBeErr(ERR_INVALID_SIGNATURE);
    expectVault(alice, 0);
  });

  it("rejects a signature made for a withdrawal or a transfer that names the same next key", () => {
    register(bob);
    const nextKey = publicKey(alice, 1);
    const withdrawal: Withdrawal = { asset: "stx", amount: 10, recipient: carol };
    const transfer: Transfer = { asset: "stx", amount: 10, sender: alice, recipient: bob };
    const [, withdrawing] = authorize(alice, withdrawal, 0, { nextKey });
    const [, transferring] = authorizeTransfer(transfer, 0, { nextKey });
    const rotating = authorizeRotation(alice, nextKey);
    expect(call("rotate-key", [nextKey, withdrawing], alice)).toBeErr(ERR_INVALID_SIGNATURE);
    expect(call("rotate-key", [nextKey, transferring], alice)).toBeErr(ERR_INVALID_SIGNATURE);
    // And the other way round
    expect(submit(alice, withdrawal, [Cl.some(nextKey), rotating[1]])).toBeErr(ERR_INVALID_SIGNATURE);
    expect(submitTransfer(alice, transfer, [Cl.some(nextKey), rotating[1]])).toBeErr(ERR_INVALID_SIGNATURE);
    expectVault(alice, 0);
  });

  it("rejects a signature made for another key index", () => {
    const stale = authorizeRotation(alice, publicKey(alice, 2));
    rotate(alice, publicKey(alice, 1));
    rotate(alice, publicKey(alice, 0), 0, { keyIndex: 1 });
    // Back at key 0, whose earlier signature named key index 0
    expect(call("rotate-key", stale, alice)).toBeErr(ERR_INVALID_SIGNATURE);
    expectVault(alice, 0, 2, publicKey(alice, 0));
  });

  it("rejects a next key that is malformed or the same as the current key", () => {
    const malformed = Cl.buffer(treeOf(alice, 1).publicKey().subarray(0, 47));
    const oneTimeKey = Cl.buffer(treeOf(alice, 1).leaf(0).publicKey());
    expect(rotate(alice, malformed)).toBeErr(ERR_INVALID_KEY);
    expect(rotate(alice, oneTimeKey)).toBeErr(ERR_INVALID_KEY);
    expect(rotate(alice, publicKey(alice))).toBeErr(ERR_INVALID_KEY);
    expectVault(alice, 0);
  });

  it("rejects the owner's signature when someone else submits it", () => {
    // Bob's vault has the same key as Alice's
    call("register", [publicKey(alice)], bob);
    expect(call("rotate-key", authorizeRotation(alice, publicKey(alice, 1)), bob)).toBeErr(ERR_INVALID_SIGNATURE);
    expectVault(bob, 0, 0, publicKey(alice));
  });

  it("rejects the owner's signature when a contract submits it for them", () => {
    const args = authorizeRotation(alice, publicKey(alice, 1));
    expect(simnet.callPublicFn("proxy", "rotate-key", args, alice).result).toBeErr(ERR_NOT_REGISTERED);
    expectVault(alice, 0);
  });

  it("rejects a caller without a vault", () => {
    expect(rotate(bob, publicKey(bob, 1))).toBeErr(ERR_NOT_REGISTERED);
  });
});

describe("pqSTX", () => {
  it("cannot be transferred with the SIP-010 function", () => {
    register(alice);
    depositStx(100, alice);
    const args = [Cl.uint(40), Cl.principal(alice), Cl.principal(bob), Cl.none()];
    expect(call("transfer", args, alice)).toBeErr(ERR_NOT_TRANSFERABLE);
    expect(stxBalance(alice)).toBeOk(Cl.uint(100));
  });

  it("describes itself as SIP-010 requires", () => {
    expect(readOnly("get-name")).toBeOk(Cl.stringAscii("pqSTX"));
    expect(readOnly("get-symbol")).toBeOk(Cl.stringAscii("pqSTX"));
    expect(readOnly("get-decimals")).toBeOk(Cl.uint(6));
    expect(readOnly("get-token-uri")).toBeOk(Cl.none());
  });
});

describe("withdrawal-message", () => {
  it("is the Clarity serialization of the withdrawal, the vault contract and the chain", () => {
    for (const nextKey of [Cl.none(), Cl.some(publicKey(alice, 6))]) {
      const { result } = simnet.callReadOnlyFn(
        "pqstx",
        "withdrawal-message",
        [Cl.principal(alice), Cl.uint(5), Cl.stringAscii("ft"), Cl.some(ft), Cl.uint(40), Cl.principal(carol), nextKey],
        alice,
      );
      const expected = Cl.tuple({
        vault: Cl.principal(vault),
        chain: Cl.uint(0x80000000),
        owner: Cl.principal(alice),
        "key-index": Cl.uint(5),
        asset: Cl.stringAscii("ft"),
        token: Cl.some(ft),
        amount: Cl.uint(40),
        recipient: Cl.principal(carol),
        "next-key": nextKey,
      });
      expect(result).toBeBuff(Buffer.from(Cl.serialize(expected), "hex"));
    }
  });
});

describe("transfer-message", () => {
  it("is the Clarity serialization of the transfer, the vault contract and the chain", () => {
    const memo = Cl.some(Cl.bufferFromAscii("invoice 7"));
    for (const nextKey of [Cl.none(), Cl.some(publicKey(alice, 6))]) {
      const { result } = simnet.callReadOnlyFn(
        "pqstx",
        "transfer-message",
        [
          Cl.principal(alice),
          Cl.uint(5),
          Cl.stringAscii("ft"),
          Cl.some(ft),
          Cl.uint(40),
          Cl.principal(bob),
          memo,
          nextKey,
        ],
        alice,
      );
      const expected = Cl.tuple({
        vault: Cl.principal(vault),
        chain: Cl.uint(0x80000000),
        sender: Cl.principal(alice),
        "key-index": Cl.uint(5),
        asset: Cl.stringAscii("ft"),
        token: Cl.some(ft),
        amount: Cl.uint(40),
        recipient: Cl.principal(bob),
        memo,
        "next-key": nextKey,
      });
      expect(result).toBeBuff(Buffer.from(Cl.serialize(expected), "hex"));
    }
  });
});

describe("rotation-message", () => {
  it("is the Clarity serialization of the next key, the vault contract and the chain", () => {
    const args = [Cl.principal(alice), Cl.uint(5), publicKey(alice, 6)];
    const { result } = simnet.callReadOnlyFn("pqstx", "rotation-message", args, alice);
    const expected = Cl.tuple({
      vault: Cl.principal(vault),
      chain: Cl.uint(0x80000000),
      owner: Cl.principal(alice),
      "key-index": Cl.uint(5),
      "next-key": publicKey(alice, 6),
    });
    expect(result).toBeBuff(Buffer.from(Cl.serialize(expected), "hex"));
  });
});
