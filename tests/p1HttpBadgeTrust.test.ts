import http from "node:http";
import { describe, expect, it } from "vitest";
import { createMatchedTrustedAgentScenario } from "@aegis402/core";
import { createAegisGatewayApp } from "@aegis402/gateway";

async function listen(app: ReturnType<typeof createAegisGatewayApp>["app"]) {
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const baseUrl = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  return {
    baseUrl,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

const forgedRecord = {
  token_address: "forged-token",
  status: "Active",
  agent_uri: "https://attacker.example/card.json",
  metadata_hash_hex: "ab".repeat(32),
};

describe("P1-3 protected route rejects untrusted client badges and fixture proofs", () => {
  it("rejects a forged customRecord when no registry is configured", async () => {
    const { app } = createAegisGatewayApp();
    const srv = await listen(app);
    try {
      const res = await fetch(`${srv.baseUrl}/api/protected/alpha-signal`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          tokenAddress: "forged-token",
          intentProof: "0x" + "11".repeat(32),
          customRecord: forgedRecord,
          customCardRawText: '{"name":"forged"}',
        }),
      });
      expect(res.status).toBe(403);
      const body = (await res.json()) as { reasonCode: string; errorCode: string };
      expect(body.reasonCode).toBe("UNTRUSTED_CLIENT_BADGE");
      expect(body.errorCode).toBe("ERR_IDENTITY_UNVERIFIED");
    } finally {
      await srv.close();
    }
  });

  it("rejects a client record that does not match the test registry", async () => {
    const harness = await createMatchedTrustedAgentScenario("evm");
    const { app } = createAegisGatewayApp({
      mockRegistry: {
        [harness.tokenAddress]: {
          record: harness.validRecord,
          cardRawText: harness.cardRawText,
        },
      },
    });
    const srv = await listen(app);
    try {
      const mismatched = await fetch(`${srv.baseUrl}/api/protected/alpha-signal`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          tokenAddress: harness.tokenAddress,
          intentProof: harness.intentProof,
          customRecord: { ...harness.validRecord, status: "Revoked" },
          customCardRawText: harness.cardRawText,
        }),
      });
      expect(mismatched.status).toBe(403);
      const mismatchBody = (await mismatched.json()) as { reasonCode: string };
      expect(mismatchBody.reasonCode).toBe("UNTRUSTED_CLIENT_BADGE");

      const cardOnly = await fetch(`${srv.baseUrl}/api/protected/alpha-signal`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          tokenAddress: harness.tokenAddress,
          intentProof: harness.intentProof,
          customCardRawText: harness.cardRawText,
        }),
      });
      expect(cardOnly.status).toBe(403);
    } finally {
      await srv.close();
    }
  });

  it("accepts a registry-matched record into the payment challenge and rejects fixture mode on the live route", async () => {
    const harness = await createMatchedTrustedAgentScenario("evm");
    const trusted = createAegisGatewayApp({
      mockRegistry: {
        [harness.tokenAddress]: {
          record: harness.validRecord,
          cardRawText: harness.cardRawText,
        },
      },
    });
    const srv = await listen(trusted.app);
    try {
      const matched = await fetch(`${srv.baseUrl}/api/protected/alpha-signal`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          tokenAddress: harness.tokenAddress,
          intentProof: harness.intentProof,
          customRecord: harness.validRecord,
          customCardRawText: harness.cardRawText,
        }),
      });
      expect(matched.status).toBe(402);
      const matchedBody = (await matched.json()) as { reasonCode: string };
      expect(matchedBody.reasonCode).not.toBe("UNTRUSTED_CLIENT_BADGE");

      const fixture = await fetch(`${srv.baseUrl}/api/protected/alpha-signal`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          tokenAddress: harness.tokenAddress,
          intentProof: harness.intentProof,
          zkpPresentation: { mode: "deterministic-verifier-fixture" },
        }),
      });
      expect(fixture.status).toBe(403);
      const fixtureBody = (await fixture.json()) as { reasonCode: string; errorCode: string };
      expect(fixtureBody.reasonCode).toBe("ERR_INVALID_PROOF");
      expect(fixtureBody.errorCode).toBe("ERR_INVALID_PROOF");
    } finally {
      await srv.close();
    }
  });
});
