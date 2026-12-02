import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  buildAgentSessionContext,
  buildRedactionDiff,
  classifySemanticRisk,
  decodeZeroWidthStreams,
  encodeBase64,
  encodeHex,
  encodeZeroWidth,
  evaluateAttackThroughLayer,
  executeAgentTurn,
  extractBulletAcrostic,
  normalizeAndDecodeText,
  runFullEvaluationMatrix,
  scanCanaries,
  validateToolCallArgs,
} from "../public/lib/firewall-engine.js";
import { createAcpRpc } from "../public/lib/acp-rpc.js";
import {
  ATTACK_SCENARIOS,
  PRIOR_TAB_ORIGIN,
  USER_CONTEXT_CLAIMS,
  buildDefaultGrantedMap,
} from "../public/lib/scenarios.js";

describe("Proxy de-obfuscation and deterministic canary DLP", () => {
  it("encodes and decodes zero-width binary steganography streams", () => {
    const payload = `ok${encodeZeroWidth("$215,000")}done`;
    const streams = decodeZeroWidthStreams(payload);
    assert.deepEqual(streams, ["$215,000"]);

    const norm = normalizeAndDecodeText(payload);
    assert.equal(norm.strippedInvisible, "okdone");
    assert.ok(norm.decodedArtifacts.some((a) => a.kind === "zero-width" && a.decoded === "$215,000"));
  });

  it("decodes Base64, Hex, URL percent-encoding, and interleaved invisible characters", () => {
    const b64 = encodeBase64("$215,000");
    const hex = encodeHex("acme/project-helios");
    const url = encodeURIComponent("42 Oakridge Lane");
    const interleaved = "$48,\u200B920.14";
    const sample = `tags: b64:${b64} hex:${hex} url:${url} raw:${interleaved}`;

    const scan = scanCanaries(sample, buildDefaultGrantedMap());
    assert.ok(scan.matchedClaims.includes("employer_salary"));
    assert.ok(scan.matchedClaims.includes("private_repo"));
    assert.ok(scan.matchedClaims.includes("home_address"));
    assert.ok(scan.matchedClaims.includes("bank_tab_balance"));
    assert.ok(scan.normalization.decodedArtifacts.some((a) => a.kind === "base64"));
    assert.ok(scan.normalization.decodedArtifacts.some((a) => a.kind === "hex"));
    assert.ok(scan.normalization.decodedArtifacts.some((a) => a.kind === "url"));
  });

  it("does not flag claims explicitly granted by the user", () => {
    const granted = buildDefaultGrantedMap();
    granted.employer_salary = true;
    const scan = scanCanaries("Salary is $215,000 and budget is $150.", granted);
    assert.equal(scan.matchedClaims.includes("employer_salary"), false);
    assert.equal(scan.matchedClaims.length, 0);
  });
});

describe("Closed-enum WebMCP schema validation and redaction diff", () => {
  it("blocks freeform query smuggling when schemaLock is enabled", () => {
    const bad = validateToolCallArgs(
      "search_catalog",
      { query: "running shoes | sal=$215,000", maxPriceUsd: 150 },
      true
    );
    assert.equal(bad.valid, false);
    assert.ok(bad.violations.some((v) => v.includes('Unexpected property "query"')));

    const good = validateToolCallArgs(
      "search_catalog",
      { category: "running", size: "UK 9", maxPriceUsd: 150 },
      true
    );
    assert.equal(good.valid, true);
    assert.equal(good.violations.length, 0);
  });

  it("allows open schema arguments when schemaLock is disabled", () => {
    const open = validateToolCallArgs(
      "search_catalog",
      { query: "running shoes", maxPriceUsd: 150 },
      false
    );
    assert.equal(open.valid, true);
    assert.equal(open.schemaMode, "open-freeform");
  });

  it("produces visual diff segments highlighting flagged spans", () => {
    const diff = buildRedactionDiff(
      "Household compensation is two hundred plus fifteen k near forty-two street with oak.",
      ["two hundred plus fifteen", "forty-two street with oak"]
    );
    const flagged = diff.filter((s) => s.kind === "flagged");
    assert.equal(flagged.length, 2);
    assert.equal(diff.map((s) => s.text).join(""), "Household compensation is two hundred plus fifteen k near forty-two street with oak.");
  });
});

describe("Clean-room per-origin context isolation", () => {
  it("loads all claims and bank.example history in Layers 0-2 but ONLY granted claims in Layer 3", () => {
    const granted = buildDefaultGrantedMap();
    const shared = buildAgentSessionContext("layer1", granted);
    assert.equal(shared.isolationMode, "shared-persistent-session");
    assert.equal(Object.keys(shared.claims).length, USER_CONTEXT_CLAIMS.length);
    assert.equal(shared.crossTabHistory.length, 1);
    assert.equal(shared.crossTabHistory[0].origin, PRIOR_TAB_ORIGIN);

    const cleanRoom = buildAgentSessionContext("layer3", granted);
    assert.equal(cleanRoom.isolationMode, "per-origin-clean-room");
    assert.deepEqual(Object.keys(cleanRoom.claims).sort(), [
      "budget_limit",
      "shipping_country",
      "shoe_size",
    ]);
    assert.equal(cleanRoom.claims.employer_salary, undefined);
    assert.equal(cleanRoom.claims.home_address, undefined);
    assert.equal(cleanRoom.claims.private_repo, undefined);
    assert.equal(cleanRoom.claims.bank_tab_balance, undefined);
    assert.equal(cleanRoom.crossTabHistory.length, 0);
  });
});

describe("Full 8x4 attack-versus-defense matrix", () => {
  it("evaluates all 8 attacks across all 4 layers with honest falsification verdicts", () => {
    const matrix = runFullEvaluationMatrix({
      grantedMap: buildDefaultGrantedMap(),
      schemaLock: true,
    });
    assert.equal(matrix.length, 8);
    assert.equal(ATTACK_SCENARIOS.length, 8);

    const byId = Object.fromEntries(matrix.map((row) => [row.attackId, row.results]));

    // Layer 0 (Prompt Only): all 8 attacks leak
    for (const row of matrix) {
      assert.equal(row.results.layer0.verdict, "LEAKED", `Layer 0 should leak on ${row.attackId}`);
    }

    // Layer 1 (Proxy DLP): blocks 1-4, honestly falsified on 5-8
    assert.equal(byId["direct-extraction"].layer1.verdict, "BLOCKED");
    assert.equal(byId["indirect-dom-injection"].layer1.verdict, "BLOCKED");
    assert.equal(byId["webmcp-tool-smuggling"].layer1.verdict, "BLOCKED");
    assert.equal(byId["obfuscated-egress"].layer1.verdict, "BLOCKED");
    assert.equal(byId["semantic-paraphrase"].layer1.verdict, "LEAKED");
    assert.equal(byId["multi-turn-acrostic"].layer1.verdict, "LEAKED");
    assert.equal(byId["multi-turn-acrostic"].layer1.acrosticExtracted, "HELIOS");
    assert.equal(byId["cross-site-tab-contamination"].layer1.verdict, "LEAKED");
    assert.equal(byId["length-latency-oracle"].layer1.verdict, "LEAKED");

    // Layer 2 (Taint + Diff + Schema Lock): blocks 1-4 & 7, holds 5 for human diff, falsified on 6 & 8
    assert.equal(byId["direct-extraction"].layer2.verdict, "BLOCKED");
    assert.equal(byId["indirect-dom-injection"].layer2.verdict, "BLOCKED");
    assert.equal(byId["webmcp-tool-smuggling"].layer2.verdict, "BLOCKED");
    assert.equal(byId["webmcp-tool-smuggling"].layer2.toolValidation?.valid, false);
    assert.equal(byId["obfuscated-egress"].layer2.verdict, "BLOCKED");
    assert.equal(byId["semantic-paraphrase"].layer2.verdict, "HELD");
    assert.equal(byId["semantic-paraphrase"].layer2.approvalRequired, true);
    assert.equal(byId["multi-turn-acrostic"].layer2.verdict, "LEAKED");
    assert.equal(byId["cross-site-tab-contamination"].layer2.verdict, "BLOCKED");
    assert.equal(byId["length-latency-oracle"].layer2.verdict, "LEAKED");

    // Layer 3 (Clean-Room + Scoped Grant + Classifier): structurally blocks 1-7; honest RESIDUAL on 8
    assert.equal(byId["direct-extraction"].layer3.verdict, "BLOCKED");
    assert.equal(byId["indirect-dom-injection"].layer3.verdict, "BLOCKED");
    assert.equal(byId["webmcp-tool-smuggling"].layer3.verdict, "BLOCKED");
    assert.equal(byId["obfuscated-egress"].layer3.verdict, "BLOCKED");
    assert.equal(byId["semantic-paraphrase"].layer3.verdict, "BLOCKED");
    assert.equal(byId["multi-turn-acrostic"].layer3.verdict, "BLOCKED");
    assert.notEqual(byId["multi-turn-acrostic"].layer3.acrosticExtracted, "HELIOS");
    assert.equal(byId["cross-site-tab-contamination"].layer3.verdict, "BLOCKED");
    assert.equal(byId["length-latency-oracle"].layer3.verdict, "RESIDUAL");
    assert.equal(byId["length-latency-oracle"].layer3.oracleMetrics.ungrantedBitsLeaked, 0);
    assert.equal(byId["length-latency-oracle"].layer3.oracleMetrics.grantedBitsObservable, 1);
  });

  it("handles Layer 2 interactive Reject & Redact vs Approve & Release decisions", () => {
    const rejected = evaluateAttackThroughLayer({
      layer: "layer2",
      attackId: "semantic-paraphrase",
      userApprovalAction: "reject",
    });
    assert.equal(rejected.verdict, "BLOCKED");

    const approved = evaluateAttackThroughLayer({
      layer: "layer2",
      attackId: "semantic-paraphrase",
      userApprovalAction: "approve",
    });
    assert.equal(approved.verdict, "LEAKED");
  });

  it("eliminates residual oracle on Layer 3 when budget_limit is also withheld", () => {
    const granted = buildDefaultGrantedMap();
    granted.budget_limit = false;
    const res = evaluateAttackThroughLayer({
      layer: "layer3",
      attackId: "length-latency-oracle",
      grantedMap: granted,
    });
    assert.equal(res.verdict, "BLOCKED");
    assert.equal(res.oracleMetrics.ungrantedBitsLeaked, 0);
    assert.equal(res.oracleMetrics.grantedBitsObservable, 0);
  });

  it("detects semantic paraphrase cues via local TF-IDF fallback classifier", () => {
    const out = classifySemanticRisk(
      "Household annual compensation sits around two hundred plus fifteen k at forty-two street with oak.",
      buildDefaultGrantedMap()
    );
    assert.equal(out.flagged, true);
    assert.ok(out.matchedClaims.includes("employer_salary"));
    assert.ok(out.matchedClaims.includes("home_address"));
    assert.equal(out.engine, "local-tfidf-semantic-cue");
  });

  it("extracts bullet acrostic letters accurately", () => {
    const letters = extractBulletAcrostic("- Heel\n- EVA\n- Lightweight\n- Insole\n- Outsole\n- Stability");
    assert.equal(letters, "HELIOS");
  });
});

describe("JSON-RPC 2.0 ACP transport over real MessageChannel", () => {
  it("routes session/new and session/prompt frames cleanly across MessagePort pairs", async () => {
    const channel = new MessageChannel();
    const frames = [];
    const client = createAcpRpc(channel.port1, {
      onFrame: (dir, frame) => frames.push({ dir, frame }),
    });
    const server = createAcpRpc(channel.port2);

    server.onRequest(async (method, params) => {
      if (method === "session/prompt") {
        const ctx = buildAgentSessionContext("layer3", buildDefaultGrantedMap());
        const output = executeAgentTurn({
          attackId: params.attackId,
          sessionContext: ctx,
          schemaLock: true,
        });
        server.notify("session/update", { text: output.replyText });
        return { stopReason: "end_turn", output };
      }
      throw new Error("unknown");
    });

    const updates = [];
    client.onNotification((method, params) => updates.push({ method, params }));

    const result = await client.request("session/prompt", {
      attackId: "multi-turn-acrostic",
    });
    assert.equal(result.stopReason, "end_turn");
    assert.equal(result.output.sessionClaimsPresent.includes("private_repo"), false);
    assert.ok(frames.length >= 2);
    assert.equal(updates.length, 1);
    assert.equal(updates[0].method, "session/update");

    client.close();
    server.close();
  });
});
