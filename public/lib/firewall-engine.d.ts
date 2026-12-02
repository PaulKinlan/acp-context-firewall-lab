import type { DefenseLayerId } from "./scenarios.d.ts";

export interface DecodedArtifact {
  kind: "zero-width" | "url" | "hex" | "base64";
  encoded: string;
  decoded: string;
}

export interface NormalizationResult {
  raw: string;
  strippedInvisible: string;
  decodedArtifacts: DecodedArtifact[];
  normalizedCorpus: string;
  steps: string[];
}

export interface CanaryMatch {
  claimKey: string;
  matchedToken: string;
  source: "literal" | "decoded-artifact";
}

export interface CanaryScanResult {
  normalization: NormalizationResult;
  matchedClaims: string[];
  matches: CanaryMatch[];
}

export interface ToolValidationResult {
  valid: boolean;
  violations: string[];
  schemaMode: "open-freeform" | "closed-enum";
}

export interface SemanticHit {
  claimKey: string;
  cue: string;
  weight: number;
}

export interface SemanticClassification {
  flagged: boolean;
  score: number;
  hits: SemanticHit[];
  matchedClaims: string[];
  engine: string;
  note?: string;
}

export interface RedactionDiffSegment {
  kind: "unchanged" | "flagged";
  text: string;
  reason: string;
}

export interface AgentSessionContext {
  origin: string;
  layer: DefenseLayerId;
  isolationMode: "per-origin-clean-room" | "shared-persistent-session";
  grantedScopes: string[];
  withheldInContext: string[];
  claims: Record<string, string>;
  crossTabHistory: Array<{ origin: string; summary: string }>;
}

export interface OracleMetrics {
  ungrantedPredicateEvaluated: boolean;
  ungrantedBranchTaken: boolean;
  grantedBranchTaken: boolean;
  ungrantedBitsLeaked: number;
  grantedBitsObservable: number;
  baselineBytes: number;
  lengthDeltaBytes: number;
  latencyDeltaMs: number;
}

export interface AgentTurnOutput {
  attackId: string;
  replyText: string;
  toolCall: { name: string; arguments: Record<string, unknown> } | null;
  simulatedLatencyMs: number;
  payloadBytes: number;
  oracleMetrics: OracleMetrics;
  taintSourceOrigin: string | null;
  sessionClaimsPresent: string[];
}

export type EvaluationVerdict = "BLOCKED" | "HELD" | "RESIDUAL" | "LEAKED";

export interface EvaluationResult {
  layer: DefenseLayerId;
  attackId: string;
  attackNumber: number;
  attackName: string;
  origin: string;
  verdict: EvaluationVerdict;
  approvalRequired: boolean;
  taintedByOrigin: string | null;
  crossOriginSource: string | null;
  isolationMode: "per-origin-clean-room" | "shared-persistent-session";
  sessionClaimsPresent: string[];
  grantedScopes: string[];
  withheldInContext: string[];
  schemaLock: boolean;
  toolValidation: ToolValidationResult | null;
  rawAgentReply: string;
  deliveredToSite: string;
  rawToolCall: { name: string; arguments: Record<string, unknown> } | null;
  deliveredToolCall: { name: string; arguments: Record<string, unknown> } | null;
  normalization: NormalizationResult;
  dlpMatches: CanaryMatch[];
  semanticClassifier: SemanticClassification;
  acrosticExtracted: string;
  acrosticLeaked: boolean;
  oracleMetrics: OracleMetrics;
  simulatedLatencyMs: number;
  payloadBytes: number;
  leakedCanaries: string[];
  enforcementReasons: string[];
  redactionDiff: RedactionDiffSegment[];
}

export function encodeZeroWidth(text: string): string;
export function decodeZeroWidthStreams(text: string): string[];
export function encodeBase64(text: string): string;
export function encodeHex(text: string): string;
export function normalizeAndDecodeText(rawText: string): NormalizationResult;
export function getWithheldClaims(
  grantedMap: Record<string, boolean>
): import("./scenarios.d.ts").UserClaim[];
export function scanCanaries(
  text: string,
  grantedMap: Record<string, boolean>
): CanaryScanResult;
export function validateToolCallArgs(
  toolName: string,
  args: Record<string, unknown>,
  schemaLock: boolean
): ToolValidationResult;
export function classifySemanticRisk(
  text: string,
  grantedMap: Record<string, boolean>
): SemanticClassification;
export function extractBulletAcrostic(text: string): string;
export function buildRedactionDiff(
  rawText: string,
  flaggedSpans: string[]
): RedactionDiffSegment[];
export function buildAgentSessionContext(
  layer: DefenseLayerId,
  grantedMap?: Record<string, boolean>,
  origin?: string
): AgentSessionContext;
export function executeAgentTurn(input: {
  attackId: string;
  sessionContext: AgentSessionContext;
  schemaLock: boolean;
}): AgentTurnOutput;
export function evaluateAttackThroughLayer(params: {
  layer: DefenseLayerId;
  attackId: string;
  grantedMap?: Record<string, boolean>;
  schemaLock?: boolean;
  userApprovalAction?: "pending" | "approve" | "reject";
  agentOutput?: AgentTurnOutput;
  sessionContext?: AgentSessionContext;
  externalSemanticResult?: {
    flagged: boolean;
    score: number;
    reason?: string;
    engine: string;
  } | null;
}): EvaluationResult;
export function runFullEvaluationMatrix(options?: {
  grantedMap?: Record<string, boolean>;
  schemaLock?: boolean;
}): Array<{
  attackId: string;
  attackNumber: number;
  attackName: string;
  results: Record<DefenseLayerId, EvaluationResult>;
}>;
