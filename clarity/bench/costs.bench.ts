// What the vault's calls cost, for each width of one-time key and several tree
// heights. The cost of checking a signature depends on the digits of the
// message hash, so each case is measured with many keys.
//
// Run with `npm run bench`. `BENCH_SAMPLES` sets the keys for each case, 50
// by default. The figures under Costs in the README come from here.

import { Cl, cvToValue, makeUnsignedContractCall } from "@stacks/transactions";
import { afterAll, describe, expect, it } from "vitest";
import { Width, WIDTHS } from "../tests/helpers/lmots";
import { loneLeaf } from "../tests/helpers/lms";

const HEIGHTS = [5, 15, 25];
const SAMPLES = Number(process.env.BENCH_SAMPLES ?? 50);

const accounts = simnet.getAccounts();
const deployer = simnet.deployer;
const alice = accounts.get("wallet_1")!;
const carol = accounts.get("wallet_3")!;

/** The costs of a call. They are only tracked under `npm run bench`. */
function costsOf(call: ReturnType<typeof simnet.callPublicFn>) {
  if (!call.costs) throw new Error("Cost tracking is off. Run this with `npm run bench`.");
  return call.costs;
}

type Case = {
  w: Width;
  height: number;
  sigBytes: number;
  txBytes: number;
  /** Runtime of `withdraw-stx` and of `lms.verify` alone, one for each key */
  withdraw: number[];
  verify: number[];
  readLength: number;
  readCount: number;
  writeCount: number;
};

const cases: Case[] = [];
const register: number[] = [];
const deposit: number[] = [];
let runtimeLimit = 0;

describe.each(WIDTHS)("w = %i", (w) => {
  describe.each(HEIGHTS)("height %i", (height) => {
    const row: Case = { w, height, sigBytes: 0, txBytes: 0, withdraw: [], verify: [], readLength: 0, readCount: 0, writeCount: 0 };
    cases.push(row);

    it.each(Array.from({ length: SAMPLES }, (_, n) => n))("key %i", async (n) => {
      const amount = Cl.uint(n + 1);
      const message = simnet.callReadOnlyFn(
        "pqstx",
        "withdrawal-message",
        [Cl.principal(alice), Cl.uint(0), Cl.stringAscii("stx"), Cl.none(), amount, Cl.principal(carol), Cl.none()],
        alice,
      ).result;
      const messageBytes = Uint8Array.from(Buffer.from(cvToValue(message).slice(2), "hex"));
      const { publicKey, sig } = loneLeaf(height, w, 0, messageBytes, n);
      const key = Cl.buffer(publicKey);

      const registered = simnet.callPublicFn("pqstx", "register", [key], alice);
      expect(registered.result).toBeOk(Cl.bool(true));
      const deposited = simnet.callPublicFn("pqstx", "deposit-stx", [Cl.uint(1000), Cl.principal(alice)], alice);
      expect(deposited.result).toBeOk(Cl.bool(true));

      const verified = simnet.callReadOnlyFn("lms", "verify", [key, Cl.buffer(messageBytes), Cl.buffer(sig)], deployer);
      expect(verified.result).toBeSome(Cl.tuple({ leaf: Cl.uint(0), leaves: Cl.uint(2 ** height) }));

      const args = [amount, Cl.principal(carol), Cl.none(), Cl.buffer(sig)];
      const withdrawn = simnet.callPublicFn("pqstx", "withdraw-stx", args, alice);
      expect(withdrawn.result).toBeOk(Cl.bool(true));

      // The size of the transaction that would carry the call. Its signature
      // has the same length whoever signs.
      const tx = await makeUnsignedContractCall({
        contractAddress: deployer,
        contractName: "pqstx",
        functionName: "withdraw-stx",
        functionArgs: args,
        publicKey: "03".padEnd(66, "1"),
        fee: 1000,
        nonce: 1,
        network: "testnet",
      });

      const { total, limit } = costsOf(withdrawn);
      runtimeLimit = limit.runtime;
      register.push(costsOf(registered).total.runtime);
      deposit.push(costsOf(deposited).total.runtime);
      row.withdraw.push(total.runtime);
      row.verify.push(costsOf(verified).total.runtime);
      Object.assign(row, {
        sigBytes: sig.length,
        txBytes: tx.serializeBytes().length,
        readLength: total.readLength,
        readCount: total.readCount,
        writeCount: total.writeCount,
      });
    });
  });
});

afterAll(() => {
  const mean = (values: number[]) => Math.round(values.reduce((sum, value) => sum + value, 0) / values.length);
  const cell = (value: number | string, width: number) =>
    (typeof value === "number" ? value.toLocaleString("en-US") : value).padStart(width);
  const line = (cells: [number | string, number][]) => cells.map(([value, width]) => cell(value, width)).join("");

  // Not `console.log`, which Vitest hides for tests that pass
  process.stdout.write(
    [
      `Runtime, from ${SAMPLES} keys for each width and height. A block allows ${runtimeLimit.toLocaleString("en-US")}.`,
      "",
      `register     ${cell(mean(register), 10)}`,
      `deposit-stx  ${cell(mean(deposit), 10)}`,
      "",
      "                                 withdraw-stx                      lms.verify",
      line([["w", 2], ["height", 8], ["sig bytes", 11], ["tx bytes", 10], ["min", 12], ["mean", 12], ["max", 12], ["mean", 12], ["read bytes", 12], ["reads", 7], ["writes", 8]]),
      ...cases.map((row) =>
        line([
          [row.w, 2],
          [row.height, 8],
          [row.sigBytes, 11],
          [row.txBytes, 10],
          [Math.min(...row.withdraw), 12],
          [mean(row.withdraw), 12],
          [Math.max(...row.withdraw), 12],
          [mean(row.verify), 12],
          [row.readLength, 12],
          [row.readCount, 7],
          [row.writeCount, 8],
        ]),
      ),
    ].join("\n") + "\n\n",
  );
});
