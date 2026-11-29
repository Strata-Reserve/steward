/**
 * STRATA-1737: 8453 byte-identity oracle.
 *
 * The literals below were captured by running manifestFromEnv /
 * computeManifestDigest / validateManifest on origin/develop @ 656e0a6a
 * (before the per-chain Safe map existed). This file was committed and passed
 * at 656e0a6a first, then kept unchanged on the patched code, so the 8453
 * manifest bytes, digest and reject strings are proven identical.
 */
import { describe, expect, it } from "bun:test";
import {
  computeManifestDigest,
  manifestFromEnv,
  type ProtectedMinterManifest,
  validateManifest,
} from "../services/prod-minter-boundary";

const BASE_ENV: Record<string, string> = {
  STEWARD_PROTECTED_MINTER_TENANT: "strata",
  STEWARD_PROTECTED_MINTER_AGENT: "prod-minter-canary",
  STEWARD_PROTECTED_MINTER_ADDRESS: "0x00000000000000000000000000000000000000b1",
  STEWARD_PROTECTED_MINTER_FACTORIES: "0x00000000000000000000000000000000000f0001",
  STEWARD_PROTECTED_MINTER_TOKENS: "0x0000000000000000000000000000000000700001@0xdeploytx",
  STEWARD_PROTECTED_MINTER_APPROVERS: "11111111-1111-4111-8111-111111111111",
};

// Captured at 656e0a6a.
const BASELINE_JSON =
  '{"tenantId":"strata","agentId":"prod-minter-canary","signerAddress":"0x00000000000000000000000000000000000000b1","chainId":8453,"safeAdmin":"0x3Ea77cDf3eC33603bF4135bb1a36712B5e21d721","factories":["0x00000000000000000000000000000000000f0001"],"verifiedTokens":[{"address":"0x0000000000000000000000000000000000700001","provenance":"0xdeploytx"}],"approvers":["11111111-1111-4111-8111-111111111111"]}';
const BASELINE_DIGEST = "0x01aca6e657f27c6efb4b2f0466c1c5d8f97a18ec2edf700a6dc61ded6bfa4f21";
const BASELINE_WRONG_SAFE = "protected minter: safeAdmin is not the fixed Safe";

function errorOf(m: ProtectedMinterManifest): string {
  try {
    validateManifest(m);
    return "NO THROW";
  } catch (e) {
    return (e as Error).message;
  }
}

describe("STRATA-1737 8453 baseline (captured at 656e0a6a)", () => {
  it("STEWARD_PROTECTED_MINTER_CHAIN_ID unset => identical 8453 manifest + digest", () => {
    const m = manifestFromEnv({ ...BASE_ENV } as NodeJS.ProcessEnv)!;
    expect(JSON.stringify(m)).toBe(BASELINE_JSON);
    expect(computeManifestDigest(m)).toBe(BASELINE_DIGEST);
  });

  it("STEWARD_PROTECTED_MINTER_CHAIN_ID=8453 => identical 8453 manifest + digest", () => {
    const m = manifestFromEnv({
      ...BASE_ENV,
      STEWARD_PROTECTED_MINTER_CHAIN_ID: "8453",
    } as NodeJS.ProcessEnv)!;
    expect(JSON.stringify(m)).toBe(BASELINE_JSON);
    expect(computeManifestDigest(m)).toBe(BASELINE_DIGEST);
  });

  it("8453 reject strings are unchanged", () => {
    const m = manifestFromEnv({ ...BASE_ENV } as NodeJS.ProcessEnv)!;
    expect(errorOf({ ...m, safeAdmin: "0x00000000000000000000000000000000000000aa" })).toBe(
      BASELINE_WRONG_SAFE,
    );
    // safeAdmin == signer: at 656e0a6a the fixed-Safe check fires first.
    expect(errorOf({ ...m, safeAdmin: m.signerAddress })).toBe(BASELINE_WRONG_SAFE);
  });

  it("8453 malformed safeAdmin (null/undefined/number) throws exactly what 656e0a6a throws", () => {
    const m = manifestFromEnv({ ...BASE_ENV } as NodeJS.ProcessEnv)!;
    // Captured at 656e0a6a under Bun 1.3.13 (class + message).
    const cases: Array<[unknown, string]> = [
      [null, "null is not an object (evaluating 'a.toLowerCase')"],
      [undefined, "undefined is not an object (evaluating 'a.toLowerCase')"],
      [0, "a.toLowerCase is not a function. (In 'a.toLowerCase()', 'a.toLowerCase' is undefined)"],
      [
        8453,
        "a.toLowerCase is not a function. (In 'a.toLowerCase()', 'a.toLowerCase' is undefined)",
      ],
    ];
    for (const [safeAdmin, message] of cases) {
      let thrown: unknown;
      try {
        validateManifest({ ...m, safeAdmin } as unknown as ProtectedMinterManifest);
      } catch (e) {
        thrown = e;
      }
      expect(thrown).toBeInstanceOf(TypeError);
      expect((thrown as Error).constructor.name).toBe("TypeError");
      expect((thrown as Error).message).toBe(message);
    }
  });
});
