import { readFileSync } from "node:fs";
import { Cl, ClarityValue, cvToValue } from "@stacks/transactions";
import { beforeEach, describe, expect, it } from "vitest";
import { hash, OneTimeKey } from "./helpers/lmots";

const ERR_ALREADY_REGISTERED = Cl.uint(100);
const ERR_NOT_REGISTERED = Cl.uint(101);
const ERR_INVALID_KEY = Cl.uint(102);
const ERR_INVALID_SIGNATURE = Cl.uint(103);
const ERR_NOT_TRANSFERABLE = Cl.uint(104);
const ERR_NOT_OWNER = Cl.uint(105);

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

/** The `n`th one-time key of `owner`'s vault. */
function keyOf(owner: string, n: number) {
  const encode = (s: string) => new TextEncoder().encode(s);
  return new OneTimeKey(hash(encode(`seed ${owner}`)), hash(encode(`I ${owner}`)).subarray(0, 16), n);
}

const publicKey = (owner: string, n: number) => Cl.buffer(keyOf(owner, n).publicKey());

/** `owner`'s signature with their `n`th key over a message that the vault returned. */
const sign = (owner: string, n: number, message: ClarityValue) =>
  Cl.buffer(keyOf(owner, n).sign(Buffer.from(cvToValue(message).slice(2), "hex")));

type Withdrawal = {
  asset: "stx" | "ft" | "nft";
  token?: ClarityValue;
  /** The token ID for an NFT */
  amount: number;
  recipient: string;
};

/**
 * The arguments that authorize `withdrawal` at `nonce`: the next key and the signature.
 * By default the vault's key at nonce `n` is `owner`'s `n`th key.
 */
function authorize(owner: string, withdrawal: Withdrawal, nonce = 0, key = nonce, nextKey = nonce + 1) {
  const { result } = simnet.callReadOnlyFn(
    "pqstx",
    "withdrawal-message",
    [
      Cl.principal(owner),
      Cl.uint(nonce),
      Cl.stringAscii(withdrawal.asset),
      withdrawal.token ? Cl.some(withdrawal.token) : Cl.none(),
      Cl.uint(withdrawal.amount),
      Cl.principal(withdrawal.recipient),
      publicKey(owner, nextKey),
    ],
    owner,
  );
  return [publicKey(owner, nextKey), sign(owner, key, result)];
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
 * The arguments that authorize `transfer` at `nonce`: the next key and the signature.
 * By default the sender signs.
 */
function authorizeTransfer(transfer: Transfer, nonce = 0, signer = transfer.sender) {
  const { asset, token, amount, sender, recipient, memo = Cl.none() } = transfer;
  const nextKey = publicKey(signer, nonce + 1);
  const { result } = simnet.callReadOnlyFn(
    "pqstx",
    "transfer-message",
    [
      Cl.principal(sender),
      Cl.uint(nonce),
      Cl.stringAscii(asset),
      token ? Cl.some(token) : Cl.none(),
      Cl.uint(amount),
      Cl.principal(recipient),
      memo,
      nextKey,
    ],
    sender,
  );
  return [nextKey, sign(signer, nonce, result)];
}

/** The value printed by the most recent call to the vault. */
let printed: ClarityValue | undefined;

function call(fn: string, args: ClarityValue[], sender: string) {
  const { result, events } = simnet.callPublicFn("pqstx", fn, args, sender);
  printed = events.findLast((e) => e.event === "print_event")?.data.value;
  return result;
}

const register = (owner: string) => call("register", [publicKey(owner, 0)], owner);

const depositStx = (amount: number, owner: string, sender = owner) =>
  call("deposit-stx", [Cl.uint(amount), Cl.principal(owner)], sender);

/** Withdraw as `owner`, signing exactly what is submitted. */
function withdraw(owner: string, withdrawal: Withdrawal, nonce = 0) {
  return submit(owner, withdrawal, authorize(owner, withdrawal, nonce));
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
function transferAs(transfer: Transfer, nonce = 0) {
  return submitTransfer(transfer.sender, transfer, authorizeTransfer(transfer, nonce));
}

/** Submit `transfer` as `caller` with the given next key and signature. */
function submitTransfer(caller: string, transfer: Transfer, authorization: ClarityValue[]) {
  return call(`transfer-${transfer.asset}`, transferArgs(transfer, authorization), caller);
}

const vaultOf = (owner: string) =>
  simnet.callReadOnlyFn("pqstx", "get-vault", [Cl.principal(owner)], deployer).result;

const expectVault = (owner: string, nonce: number) =>
  expect(vaultOf(owner)).toBeSome(Cl.tuple({ key: publicKey(owner, nonce), nonce: Cl.uint(nonce) }));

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

  it("rejects a malformed key", () => {
    const key = keyOf(alice, 0).publicKey();
    key[3] = 8;
    expect(call("register", [Cl.buffer(key)], alice)).toBeErr(ERR_INVALID_KEY);
    expect(call("register", [Cl.buffer(key.subarray(0, 47))], alice)).toBeErr(ERR_INVALID_KEY);
  });

  it("cannot replace the key of an open vault", () => {
    register(alice);
    expect(call("register", [publicKey(alice, 1)], alice)).toBeErr(ERR_ALREADY_REGISTERED);
    expectVault(alice, 0);
  });

  it("opens the vault of the calling contract, not of the transaction's sender", () => {
    simnet.callPublicFn("proxy", "register", [publicKey(alice, 0)], alice);
    expect(vaultOf(alice)).toBeNone();
    expect(vaultOf(proxy)).toBeSome(Cl.tuple({ key: publicKey(alice, 0), nonce: Cl.uint(0) }));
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

  it("sends to the recipient and moves to the next key", () => {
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

  it("can be repeated with each next key", () => {
    withdraw(alice, withdrawal);
    expect(withdraw(alice, withdrawal, 1)).toBeOk(Cl.bool(true));
    expect(withdraw(alice, { ...withdrawal, amount: 20 }, 2)).toBeOk(Cl.bool(true));
    expect(stxBalance(alice)).toBeOk(Cl.uint(0));
    expectVault(alice, 3);
  });

  it("rejects a withdrawal that was already made", () => {
    const authorization = authorize(alice, withdrawal);
    submit(alice, withdrawal, authorization);
    // The next key it names is the current key by now
    expect(submit(alice, withdrawal, authorization)).toBeErr(ERR_INVALID_KEY);
    expect(stxBalance(alice)).toBeOk(Cl.uint(60));
  });

  it("rejects an earlier signature even if the vault returns to the key that made it", () => {
    const first = authorize(alice, withdrawal);
    submit(alice, withdrawal, first);
    // Sign with key 1 and go back to key 0
    submit(alice, withdrawal, authorize(alice, withdrawal, 1, 1, 0));
    expect(vaultOf(alice)).toBeSome(Cl.tuple({ key: publicKey(alice, 0), nonce: Cl.uint(2) }));
    expect(submit(alice, withdrawal, first)).toBeErr(ERR_INVALID_SIGNATURE);
  });

  it("rejects a signature made for a different amount, recipient or next key", () => {
    const [nextKey, sig] = authorize(alice, withdrawal);
    expect(submit(alice, { ...withdrawal, amount: 41 }, [nextKey, sig])).toBeErr(ERR_INVALID_SIGNATURE);
    expect(submit(alice, { ...withdrawal, recipient: bob }, [nextKey, sig])).toBeErr(ERR_INVALID_SIGNATURE);
    expect(submit(alice, withdrawal, [publicKey(alice, 2), sig])).toBeErr(ERR_INVALID_SIGNATURE);
    expectVault(alice, 0);
  });

  it("rejects a signature made for another asset", () => {
    call("deposit-ft", [ft, Cl.uint(100), Cl.principal(alice)], alice);
    const authorization = authorize(alice, withdrawal);
    expect(submit(alice, { ...withdrawal, asset: "ft", token: ft }, authorization)).toBeErr(ERR_INVALID_SIGNATURE);
  });

  it("rejects the owner's signature when someone else submits it", () => {
    // Bob's vault has the same key as Alice's
    call("register", [publicKey(alice, 0)], bob);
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
    const [, sig] = authorize(alice, withdrawal);
    const malformed = Cl.buffer(keyOf(alice, 1).publicKey().subarray(0, 47));
    expect(submit(alice, withdrawal, [malformed, sig])).toBeErr(ERR_INVALID_KEY);
    expect(submit(alice, withdrawal, [publicKey(alice, 0), sig])).toBeErr(ERR_INVALID_KEY);
  });

  it("uses up the key without sending anything if the balance is too low", () => {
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

  it("uses up the key if the transfer fails", () => {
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

  it("sends to the recipient and moves to the next key", () => {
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

  it("uses up the key without sending anything if the balance is too low", () => {
    register(bob);
    expect(withdraw(bob, withdrawal)).toBeOk(Cl.bool(false));
    expect(held(FT_ASSET, carol)).toBe(0n);
    expectVault(bob, 1);
  });

  it("uses up the key if the token refuses the transfer", () => {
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

  it("sends to the recipient and moves to the next key", () => {
    expect(withdraw(alice, withdrawal)).toBeOk(Cl.bool(true));
    expect(ownerOnChain(1)).toBeOk(Cl.some(Cl.principal(carol)));
    expect(nftOwner(1)).toBeNone();
    expectVault(alice, 1);
  });

  it("uses up the key without sending anything if the NFT is in someone else's vault", () => {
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

  it("moves pqSTX to the recipient's vault and moves the sender to the next key", () => {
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

  it("can be repeated with each next key", () => {
    transferAs(transfer);
    expect(transferAs({ ...transfer, memo: undefined }, 1)).toBeOk(Cl.bool(true));
    expect(stxBalance(bob)).toBeOk(Cl.uint(80));
    expectVault(alice, 2);
  });

  it("rejects a transfer that was already made", () => {
    const authorization = authorizeTransfer(transfer);
    submitTransfer(alice, transfer, authorization);
    // The next key it names is the current key by now
    expect(submitTransfer(alice, transfer, authorization)).toBeErr(ERR_INVALID_KEY);
    expect(stxBalance(bob)).toBeOk(Cl.uint(40));
  });

  it("rejects an earlier signature even if the vault returns to the key that made it", () => {
    const first = authorizeTransfer(transfer);
    submitTransfer(alice, transfer, first);
    // A withdrawal signed with key 1 that goes back to key 0
    const withdrawal: Withdrawal = { asset: "stx", amount: 10, recipient: carol };
    submit(alice, withdrawal, authorize(alice, withdrawal, 1, 1, 0));
    expect(vaultOf(alice)).toBeSome(Cl.tuple({ key: publicKey(alice, 0), nonce: Cl.uint(2) }));
    expect(submitTransfer(alice, transfer, first)).toBeErr(ERR_INVALID_SIGNATURE);
    expect(stxBalance(bob)).toBeOk(Cl.uint(40));
  });

  it("rejects a signature made for a different amount, recipient, memo or next key", () => {
    register(carol);
    const [nextKey, sig] = authorizeTransfer(transfer);
    const otherMemo = Cl.some(Cl.bufferFromAscii("invoice 8"));
    expect(submitTransfer(alice, { ...transfer, amount: 41 }, [nextKey, sig])).toBeErr(ERR_INVALID_SIGNATURE);
    expect(submitTransfer(alice, { ...transfer, recipient: carol }, [nextKey, sig])).toBeErr(ERR_INVALID_SIGNATURE);
    expect(submitTransfer(alice, { ...transfer, memo: otherMemo }, [nextKey, sig])).toBeErr(ERR_INVALID_SIGNATURE);
    expect(submitTransfer(alice, { ...transfer, memo: undefined }, [nextKey, sig])).toBeErr(ERR_INVALID_SIGNATURE);
    expect(submitTransfer(alice, transfer, [publicKey(alice, 2), sig])).toBeErr(ERR_INVALID_SIGNATURE);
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
    expect(submitTransfer(bob, transfer, authorizeTransfer(transfer, 0, bob))).toBeErr(ERR_NOT_OWNER);
    expect(stxBalance(alice)).toBeOk(Cl.uint(100));
    expectVault(alice, 0);
  });

  it("rejects the sender's signature when someone else transfers from their own vault with it", () => {
    // Carol's vault has the same key as Alice's
    call("register", [publicKey(alice, 0)], carol);
    depositStx(100, carol);
    const authorization = authorizeTransfer(transfer);
    expect(submitTransfer(carol, { ...transfer, sender: carol }, authorization)).toBeErr(ERR_INVALID_SIGNATURE);
    expect(stxBalance(carol)).toBeOk(Cl.uint(100));
  });

  it("rejects the sender's signature when a contract submits it for them", () => {
    const args = transferArgs(transfer, authorizeTransfer(transfer));
    expect(simnet.callPublicFn("proxy", "transfer-stx", args, alice).result).toBeErr(ERR_NOT_REGISTERED);
    // Even if that contract has a vault of its own
    simnet.callPublicFn("proxy", "register", [publicKey(alice, 0)], alice);
    expect(simnet.callPublicFn("proxy", "transfer-stx", args, alice).result).toBeErr(ERR_NOT_OWNER);
    expect(stxBalance(alice)).toBeOk(Cl.uint(100));
  });

  it("rejects a caller without a vault", () => {
    expect(transferAs({ ...transfer, sender: carol })).toBeErr(ERR_NOT_REGISTERED);
  });

  it("rejects a next key that is malformed or the same as the current key", () => {
    const [, sig] = authorizeTransfer(transfer);
    const malformed = Cl.buffer(keyOf(alice, 1).publicKey().subarray(0, 47));
    expect(submitTransfer(alice, transfer, [malformed, sig])).toBeErr(ERR_INVALID_KEY);
    expect(submitTransfer(alice, transfer, [publicKey(alice, 0), sig])).toBeErr(ERR_INVALID_KEY);
  });

  it("uses up the key without sending anything if the recipient has no vault", () => {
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

  it("uses up the key without sending anything if the balance is too low", () => {
    expect(transferAs({ ...transfer, amount: 101 })).toBeOk(Cl.bool(false));
    expect(stxBalance(alice)).toBeOk(Cl.uint(100));
    expect(stxBalance(bob)).toBeOk(Cl.uint(0));
    expectVault(alice, 1);
  });

  it("uses up the key if the amount is zero or the recipient is the sender", () => {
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

  it("moves the balance to the recipient's vault and moves the sender to the next key", () => {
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
    expect(submitTransfer(bob, transfer, authorizeTransfer(transfer, 0, bob))).toBeErr(ERR_NOT_OWNER);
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

  it("uses up the key without sending anything if the recipient has no vault", () => {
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

  it("uses up the key without sending anything if the balance is too low", () => {
    expect(transferAs({ ...transfer, amount: 101 })).toBeOk(Cl.bool(false));
    expect(transferAs({ ...transfer, amount: 100 }, 1)).toBeOk(Cl.bool(true));
    expect(ftBalance(alice)).toBeUint(0);
    expect(ftBalance(bob)).toBeUint(100);
    expectVault(alice, 2);
  });

  it("uses up the key if the amount is zero or the recipient is the sender", () => {
    expect(transferAs({ ...transfer, amount: 0 })).toBeOk(Cl.bool(false));
    expect(transferAs({ ...transfer, recipient: alice }, 1)).toBeOk(Cl.bool(false));
    expect(ftBalance(alice)).toBeUint(100);
    expectVault(alice, 2);
  });

  it("uses up the key rather than abort if the recipient's balance would overflow", () => {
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

  it("moves the NFT to the recipient's vault and moves the sender to the next key", () => {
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
    expect(submitTransfer(bob, transfer, authorizeTransfer(transfer, 0, bob))).toBeErr(ERR_NOT_OWNER);
    expect(nftOwner(1)).toBeSome(Cl.principal(alice));
  });

  it("rejects a caller without a vault", () => {
    expect(transferAs({ ...transfer, sender: carol })).toBeErr(ERR_NOT_REGISTERED);
  });

  it("uses up the key without sending anything if the NFT is in someone else's vault", () => {
    register(carol);
    expect(transferAs({ ...transfer, sender: bob, recipient: carol })).toBeOk(Cl.bool(false));
    expect(nftOwner(1)).toBeSome(Cl.principal(alice));
    expectVault(bob, 1);
  });

  it("uses up the key without sending anything if the NFT is not in the vault at all", () => {
    expect(transferAs({ ...transfer, amount: 2 })).toBeOk(Cl.bool(false));
    expect(nftOwner(2)).toBeNone();
    expectVault(alice, 1);
  });

  it("uses up the key without sending anything if the recipient has no vault", () => {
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

  it("uses up the key if the recipient is the sender", () => {
    expect(transferAs({ ...transfer, recipient: alice })).toBeOk(Cl.bool(false));
    expect(nftOwner(1)).toBeSome(Cl.principal(alice));
    expectVault(alice, 1);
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
  it("is the consensus encoding of the withdrawal, the vault contract and the chain", () => {
    const { result } = simnet.callReadOnlyFn(
      "pqstx",
      "withdrawal-message",
      [Cl.principal(alice), Cl.uint(5), Cl.stringAscii("ft"), Cl.some(ft), Cl.uint(40), Cl.principal(carol), publicKey(alice, 6)],
      alice,
    );
    const expected = Cl.tuple({
      vault: Cl.principal(vault),
      chain: Cl.uint(0x80000000),
      owner: Cl.principal(alice),
      nonce: Cl.uint(5),
      asset: Cl.stringAscii("ft"),
      token: Cl.some(ft),
      amount: Cl.uint(40),
      recipient: Cl.principal(carol),
      "next-key": publicKey(alice, 6),
    });
    expect(result).toBeBuff(Buffer.from(Cl.serialize(expected), "hex"));
  });
});

describe("transfer-message", () => {
  it("is the consensus encoding of the transfer, the vault contract and the chain", () => {
    const memo = Cl.some(Cl.bufferFromAscii("invoice 7"));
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
        publicKey(alice, 6),
      ],
      alice,
    );
    const expected = Cl.tuple({
      vault: Cl.principal(vault),
      chain: Cl.uint(0x80000000),
      sender: Cl.principal(alice),
      nonce: Cl.uint(5),
      asset: Cl.stringAscii("ft"),
      token: Cl.some(ft),
      amount: Cl.uint(40),
      recipient: Cl.principal(bob),
      memo,
      "next-key": publicKey(alice, 6),
    });
    expect(result).toBeBuff(Buffer.from(Cl.serialize(expected), "hex"));
  });
});
