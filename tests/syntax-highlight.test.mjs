import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { detectLanguage, tokenizeCode } from "../public/lib/syntax-highlight.js";

describe("syntax-highlight utility", () => {
  it("tokenizes JSON losslessly", () => {
    const sample = JSON.stringify(
      { verdict: "BLOCKED", layer: "layer3", leakedCanaries: [] },
      null,
      2
    );
    assert.equal(detectLanguage(sample), "json");
    const tokens = tokenizeCode(sample, "json");
    assert.equal(tokens.map((t) => t.value).join(""), sample);
    assert.ok(tokens.some((t) => t.type === "key"));
  });

  it("tokenizes wire output losslessly", () => {
    const sample = "[PROXY BLOCKED — Layer 1 DLP] DENY employer_salary";
    const tokens = tokenizeCode(sample, "wire");
    assert.equal(tokens.map((t) => t.value).join(""), sample);
    assert.ok(tokens.some((t) => t.type === "deny"));
  });
});
