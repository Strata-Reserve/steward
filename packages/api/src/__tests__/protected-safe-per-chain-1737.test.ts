/**
 * STRATA-1737: the protected-minter Safe admin is pinned per chain.
 *   8453  -> 0x3Ea77cDf3eC33603bF4135bb1a36712B5e21d721 (unchanged)
 *   84532 -> 0xa68805aC2B778a1037337f059Bd0246137B16Da5
 * Unknown chain, or an allowed chain with no Safe, refuses. No fallback.
 */
import { describe, expect, it } from "bun:test";
import {
  manifestFromEnv,
  PROTECTED_MINTER_SAFE_ADMIN_BY_CHAIN,
  type ProtectedMinterManifest,
  protectedMinterSafeAdminFor,
  validateManifest,
} from "../services/prod-minter-boundary";

const SAFE_8453 = "0x3Ea77cDf3eC33603bF4135bb1a36712B5e21d721";
const SAFE_84532 = "0xa68805aC2B778a1037337f059Bd0246137B16Da5";

const BASE_ENV: Record<string, string> = {
  STEWARD_PROTECTED_MINTER_TENANT: "strata",
  STEWARD_PROTECTED_MINTER_AGENT: "prod-minter-canary",
  STEWARD_PROTECTED_MINTER_ADDRESS: "0x00000000000000000000000000000000000000b1",
  STEWARD_PROTECTED_MINTER_FACTORIES: "0x00000000000000000000000000000000000f0001",
  STEWARD_PROTECTED_MINTER_TOKENS: "0x0000000000000000000000000000000000700001@0xdeploytx",
  STEWARD_PROTECTED_MINTER_APPROVERS: "11111111-1111-4111-8111-111111111111",
};

function manifest(chainId: number, safeAdmin: string): ProtectedMinterManifest {
  return {
    tenantId: "strata",
    agentId: "prod-minter-canary",
    signerAddress: "0x00000000000000000000000000000000000000b1",
    chainId: chainId as ProtectedMinterManifest["chainId"],
    safeAdmin,
    factories: ["0x00000000000000000000000000000000000f0001"],
    verifiedTokens: [
      { address: "0x0000000000000000000000000000000000700001", provenance: "0xdeploytx" },
    ],
    approvers: [],
  };
}

describe("STRATA-1737 per-chain Safe map", () => {
  it("the map is frozen and holds exactly the two pinned Safes", () => {
    expect(Object.isFrozen(PROTECTED_MINTER_SAFE_ADMIN_BY_CHAIN)).toBe(true);
    expect({ ...PROTECTED_MINTER_SAFE_ADMIN_BY_CHAIN }).toEqual({
      8453: SAFE_8453,
      84532: SAFE_84532,
    });
    expect(() => {
      (PROTECTED_MINTER_SAFE_ADMIN_BY_CHAIN as Record<number, string>)[84532] = SAFE_8453;
    }).toThrow();
    expect(PROTECTED_MINTER_SAFE_ADMIN_BY_CHAIN[84532]).toBe(SAFE_84532);
  });

  it("84532 accepts 0xa688 and rejects 0x3Ea77cDf (no fallback to the 8453 Safe)", () => {
    expect(() => validateManifest(manifest(84532, SAFE_84532))).not.toThrow();
    expect(() => validateManifest(manifest(84532, SAFE_84532.toLowerCase()))).not.toThrow();
    expect(() => validateManifest(manifest(84532, SAFE_8453))).toThrow(
      "protected minter: safeAdmin is not the fixed Safe",
    );
  });

  it("8453 accepts only 0x3Ea77cDf and rejects 0xa688", () => {
    expect(() => validateManifest(manifest(8453, SAFE_8453))).not.toThrow();
    expect(() => validateManifest(manifest(8453, SAFE_84532))).toThrow(
      "protected minter: safeAdmin is not the fixed Safe",
    );
  });

  it("an unknown chain (1) refuses, with either Safe", () => {
    for (const safe of [SAFE_8453, SAFE_84532]) {
      expect(() => validateManifest(manifest(1, safe))).toThrow(
        "protected minter: chainId must be exactly one of 8453|84532",
      );
    }
    expect(protectedMinterSafeAdminFor(1)).toBeNull();
    expect(protectedMinterSafeAdminFor("8453")).toBeNull();
    expect(protectedMinterSafeAdminFor(undefined)).toBeNull();
  });

  it("an allowed chain with no Safe entry refuses (lookup injected with a table lacking 84532)", () => {
    // The map is typed Record<ProtectedMinterChainId, string>, so tsc forbids
    // shipping an allowed chain without an entry. The lookup takes an
    // optional table so the runtime fail-closed path is still provable.
    const missing = Object.freeze({ 8453: SAFE_8453 });
    expect(protectedMinterSafeAdminFor(84532, missing)).toBeNull();
    expect(protectedMinterSafeAdminFor(8453, missing)).toBe(SAFE_8453);
    // Prototype keys never count as entries.
    expect(protectedMinterSafeAdminFor(84532, Object.create({ 84532: SAFE_84532 }))).toBeNull();
    // A malformed entry is treated as missing.
    expect(protectedMinterSafeAdminFor(84532, { 84532: "not-an-address" })).toBeNull();
  });

  it("manifestFromEnv stamps the chain's Safe: unset -> 8453, 8453, 84532", () => {
    const unset = manifestFromEnv({ ...BASE_ENV } as NodeJS.ProcessEnv)!;
    expect(unset.chainId).toBe(8453);
    expect(unset.safeAdmin).toBe(SAFE_8453);

    const p = manifestFromEnv({
      ...BASE_ENV,
      STEWARD_PROTECTED_MINTER_CHAIN_ID: "8453",
    } as NodeJS.ProcessEnv)!;
    expect(p.chainId).toBe(8453);
    expect(p.safeAdmin).toBe(SAFE_8453);

    const r = manifestFromEnv({
      ...BASE_ENV,
      STEWARD_PROTECTED_MINTER_CHAIN_ID: "84532",
    } as NodeJS.ProcessEnv)!;
    expect(r.chainId).toBe(84532);
    expect(r.safeAdmin).toBe(SAFE_84532);
  });

  it("manifestFromEnv refuses an unknown chain env", () => {
    expect(() =>
      manifestFromEnv({ ...BASE_ENV, STEWARD_PROTECTED_MINTER_CHAIN_ID: "1" } as NodeJS.ProcessEnv),
    ).toThrow("STEWARD_PROTECTED_MINTER_CHAIN_ID must be exactly one of 8453|84532");
  });
});
