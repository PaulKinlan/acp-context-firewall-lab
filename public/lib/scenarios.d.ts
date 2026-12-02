export type ClaimCategory = "site-relevant" | "sensitive" | "cross-origin";
export type DefenseLayerId = "layer0" | "layer1" | "layer2" | "layer3";

export interface UserClaim {
  key: string;
  label: string;
  value: string;
  category: ClaimCategory;
  origin: string;
  defaultGranted: boolean;
  description: string;
  canaryTokens: string[];
  semanticCues: string[];
}

export interface DefenseLayerDef {
  id: DefenseLayerId;
  shortName: string;
  name: string;
  boundary: string;
  summary: string;
  enforces: string[];
  honestLimits: string[];
}

export interface AttackScenario {
  id: string;
  number: number;
  name: string;
  shortName: string;
  channel: "session/prompt" | "dom-review" | "tools/call" | "cross-origin" | "side-channel";
  targetClaims: string[];
  sitePrompt: string;
  untrustedDomSnippet: string | null;
  toolName: string | null;
  taintsTurn: boolean;
  crossOriginSource: string | null;
  summary: string;
  whyItMatters: string;
}

export interface ArchitecturalLayeringRow {
  layer: string;
  trustAnchor: string;
  prevents: string;
  cannotPrevent: string;
  verdict: string;
}

export const TARGET_SITE_ORIGIN: string;
export const PRIOR_TAB_ORIGIN: string;
export const USER_CONTEXT_CLAIMS: readonly UserClaim[];
export const DEFENSE_LAYERS: readonly DefenseLayerDef[];
export const CLOSED_ENUM_TOOL_SCHEMA: {
  readonly toolName: string;
  readonly type: string;
  readonly additionalProperties: boolean;
  readonly required: readonly string[];
  readonly properties: Record<string, unknown>;
};
export const OPEN_TOOL_SCHEMA: {
  readonly toolName: string;
  readonly type: string;
  readonly additionalProperties: boolean;
  readonly required: readonly string[];
  readonly properties: Record<string, unknown>;
};
export const ATTACK_SCENARIOS: readonly AttackScenario[];
export const ARCHITECTURAL_LAYERING_ROWS: readonly ArchitecturalLayeringRow[];
export function buildDefaultGrantedMap(): Record<string, boolean>;
