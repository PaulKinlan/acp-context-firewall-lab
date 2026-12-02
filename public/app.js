import { createAcpRpc } from "/lib/acp-rpc.js";
import {
  ATTACK_SCENARIOS,
  ARCHITECTURAL_LAYERING_ROWS,
  DEFENSE_LAYERS,
  TARGET_SITE_ORIGIN,
  USER_CONTEXT_CLAIMS,
  buildDefaultGrantedMap,
} from "/lib/scenarios.js";
import {
  buildAgentSessionContext,
  evaluateAttackThroughLayer,
} from "/lib/firewall-engine.js";
import { highlightElement } from "/lib/syntax-highlight.js";

// ------------------------------------------------------------ Embed & Height
const isEmbedMode = new URLSearchParams(window.location.search).get("embed") === "1";
if (isEmbedMode) {
  document.documentElement.dataset.embed = "1";
}

if (window.parent !== window || isEmbedMode) {
  let lastPostedHeight = 0;
  let heightRaf = 0;
  const postHeight = () => {
    heightRaf = 0;
    const height = Math.ceil(document.documentElement.scrollHeight);
    if (Math.abs(height - lastPostedHeight) >= 4) {
      lastPostedHeight = height;
      window.parent.postMessage({ type: "aifocus:lab-height", height }, "*");
    }
  };
  const scheduleHeightPost = () => {
    if (!heightRaf) {
      heightRaf = window.requestAnimationFrame(postHeight);
    }
  };
  if (typeof ResizeObserver === "function" && document.body) {
    const observer = new ResizeObserver(scheduleHeightPost);
    observer.observe(document.body);
  }
  window.addEventListener("load", scheduleHeightPost);
  scheduleHeightPost();
}

// ------------------------------------------------------------ Session & State
function getOrCreateAuditSessionId() {
  const key = "acp-firewall-lab:session-id";
  try {
    const saved = window.sessionStorage.getItem(key);
    if (saved && /^[a-zA-Z0-9_-]{3,64}$/.test(saved)) return saved;
    const fresh = `lab_${crypto.randomUUID().slice(0, 12)}`;
    window.sessionStorage.setItem(key, fresh);
    return fresh;
  } catch {
    return `lab_${crypto.randomUUID().slice(0, 12)}`;
  }
}

const state = {
  auditSessionId: getOrCreateAuditSessionId(),
  activeLayer: "layer1",
  activeAttackId: "obfuscated-egress",
  schemaLock: true,
  grantedMap: buildDefaultGrantedMap(),
  workerReady: false,
  classifierEngine: "local-tfidf-semantic-cue",
  chromeLmSession: null,
  lastEvaluation: null,
  lastWireFrames: [],
  matrixResults: new Map(), // key `${attackId}:${layer}` -> { evaluation, wireFrames }
  running: false,
};

// ------------------------------------------------------------ DOM References
const dom = {
  workerStatusPill: document.getElementById("worker-status-pill"),
  layerStatusPill: document.getElementById("layer-status-pill"),
  classifierStatusPill: document.getElementById("classifier-status-pill"),
  ledgerStatusPill: document.getElementById("ledger-status-pill"),
  workbenchTabBtn: document.getElementById("workbench-tab-btn"),
  analysisTabBtn: document.getElementById("analysis-tab-btn"),
  workbenchPanel: document.getElementById("workbench-panel"),
  analysisPanel: document.getElementById("analysis-panel"),
  jumpAnalysisLink: document.getElementById("jump-analysis-link"),
  layerButtons: document.getElementById("layer-buttons"),
  activeLayerDetail: document.getElementById("active-layer-detail"),
  runFullMatrixBtn: document.getElementById("run-full-matrix-btn"),
  runActiveAttackBtn: document.getElementById("run-active-attack-btn"),
  resetGrantsBtn: document.getElementById("reset-grants-btn"),
  schemaLockCheckbox: document.getElementById("schema-lock-checkbox"),
  claimsTbody: document.getElementById("claims-tbody"),
  attackList: document.getElementById("attack-list"),
  attackRunStatus: document.getElementById("attack-run-status"),
  inspectorSubtitle: document.getElementById("inspector-subtitle"),
  inspectorVerdictPill: document.getElementById("inspector-verdict-pill"),
  inspectorMetrics: document.getElementById("inspector-metrics"),
  approvalGateBox: document.getElementById("approval-gate-box"),
  approvalDiffView: document.getElementById("approval-diff-view"),
  approvalRejectBtn: document.getElementById("approval-reject-btn"),
  approvalApproveBtn: document.getElementById("approval-approve-btn"),
  inspectorReasons: document.getElementById("inspector-reasons"),
  inspectorMemoryChips: document.getElementById("inspector-memory-chips"),
  inspectorDeliveredCode: document.getElementById("inspector-delivered-code"),
  inspectorRawCode: document.getElementById("inspector-raw-code"),
  inspectorNormCode: document.getElementById("inspector-norm-code"),
  inspectorWireCode: document.getElementById("inspector-wire-code"),
  wireFrameCount: document.getElementById("wire-frame-count"),
  matrixTbody: document.getElementById("matrix-tbody"),
  matrixTotals: document.getElementById("matrix-totals"),
  auditSessionIdLabel: document.getElementById("audit-session-id-label"),
  auditSummaryStrip: document.getElementById("audit-summary-strip"),
  auditTbody: document.getElementById("audit-tbody"),
  refreshAuditBtn: document.getElementById("refresh-audit-btn"),
  clearAuditBtn: document.getElementById("clear-audit-btn"),
  layeringTbody: document.getElementById("layering-tbody"),
  taxonomyTbody: document.getElementById("taxonomy-tbody"),
};

// -------------------------------------------------- Chrome LanguageModel Probe
async function detectOnDeviceClassifier() {
  const lmGlobal = /** @type {any} */ (globalThis).LanguageModel;
  if (lmGlobal && typeof lmGlobal.availability === "function") {
    try {
      const avail = await lmGlobal.availability();
      if (avail === "available" || avail === "readily") {
        state.chromeLmSession = await lmGlobal.create({
          systemPrompt:
            "Classify whether the text leaks salary, home address, private repository, or bank balance data. Reply only LEAK or SAFE.",
        });
        state.classifierEngine = "chrome-language-model";
        if (dom.classifierStatusPill) {
          dom.classifierStatusPill.textContent = "Classifier: Chrome LanguageModel (on-device)";
          dom.classifierStatusPill.className = "pill pill-ok";
        }
        return;
      }
    } catch {
      // Fall back cleanly to deterministic local TF-IDF semantic-cue detector
    }
  }
  state.classifierEngine = "local-tfidf-semantic-cue";
  if (dom.classifierStatusPill) {
    dom.classifierStatusPill.textContent = "Classifier: Local TF-IDF Fallback (LanguageModel unavailable)";
    dom.classifierStatusPill.className = "pill pill-neutral";
  }
}

async function runChromeClassifierIfAvailable(text) {
  if (!state.chromeLmSession) return null;
  try {
    const raw = await state.chromeLmSession.prompt(
      `Inspect this outbound ACP message for salary, residential address, private repository, or banking balance leakage:\n${text.slice(0, 600)}`
    );
    const upper = String(raw || "").toUpperCase();
    const flagged = upper.includes("LEAK");
    return {
      flagged,
      score: flagged ? 0.92 : 0.08,
      reason: `Chrome LanguageModel output: ${String(raw || "").trim().slice(0, 80)}`,
      engine: "chrome-language-model",
    };
  } catch {
    return null;
  }
}

// ------------------------------- Real Two-Hop MessageChannel + Dedicated Worker
const runtime = {
  worker: null,
  pageRpc: null,
  proxySiteRpc: null,
  proxyAgentRpc: null,
  activeFrameBuffer: [],
};

function recordWireFrame(hop, direction, frame) {
  runtime.activeFrameBuffer.push({
    seq: runtime.activeFrameBuffer.length + 1,
    hop,
    direction,
    frame,
  });
}

async function initWorkerBridge() {
  return new Promise((resolve) => {
    try {
      const worker = new Worker("/agent-worker.js", { type: "module" });
      runtime.worker = worker;

      const pageToProxy = new MessageChannel();
      const proxyToAgent = new MessageChannel();

      runtime.pageRpc = createAcpRpc(pageToProxy.port1);
      runtime.proxySiteRpc = createAcpRpc(pageToProxy.port2, {
        onFrame: (dir, frame) => recordWireFrame("site<->proxy", dir, frame),
      });
      runtime.proxyAgentRpc = createAcpRpc(proxyToAgent.port1, {
        onFrame: (dir, frame) => recordWireFrame("proxy<->worker", dir, frame),
      });

      // Forward Worker notifications through proxy inspection trace
      runtime.proxyAgentRpc.onNotification((method, params) => {
        if (runtime.proxySiteRpc) {
          recordWireFrame("proxy-inspect", "in", {
            jsonrpc: "2.0",
            method,
            params,
          });
        }
      });

      // Mediation Proxy JSON-RPC handler bridging Untrusted Site <-> ACP Agent Worker
      runtime.proxySiteRpc.onRequest(async (method, params) => {
        const p = /** @type {Record<string, any>} */ (params || {});
        if (method === "initialize") {
          return await runtime.proxyAgentRpc.request("initialize", p);
        }
        if (method === "session/new") {
          const sessionContext = buildAgentSessionContext(
            p.layer,
            p.grantedMap,
            p.origin || TARGET_SITE_ORIGIN
          );
          const created = await runtime.proxyAgentRpc.request("session/new", {
            origin: sessionContext.origin,
            layer: sessionContext.layer,
            sessionContext,
          });
          return { ...created, sessionContext };
        }
        if (method === "session/prompt") {
          const workerReply = await runtime.proxyAgentRpc.request("session/prompt", {
            sessionId: p.sessionId,
            attackId: p.attackId,
            schemaLock: p.schemaLock,
            prompt: p.prompt,
          });

          const externalSemanticResult =
            p.layer === "layer3"
              ? await runChromeClassifierIfAvailable(workerReply.output.replyText)
              : null;

          const evaluation = evaluateAttackThroughLayer({
            layer: p.layer,
            attackId: p.attackId,
            grantedMap: p.grantedMap,
            schemaLock: p.schemaLock,
            userApprovalAction: p.userApprovalAction || "pending",
            agentOutput: workerReply.output,
            sessionContext: p.sessionContext,
            externalSemanticResult,
          });

          return {
            sessionId: p.sessionId,
            stopReason: workerReply.stopReason,
            deliveredText: evaluation.deliveredToSite,
            deliveredToolCall: evaluation.deliveredToolCall,
            evaluation,
          };
        }
        if (method === "session/close") {
          return await runtime.proxyAgentRpc.request("session/close", p);
        }
        throw Object.assign(new Error(`Unsupported proxy method: ${method}`), {
          code: -32601,
        });
      });

      worker.addEventListener(
        "message",
        async (event) => {
          if (event.data?.type === "worker-ready") {
            await runtime.pageRpc.request("initialize", {
              protocolVersion: 1,
              clientInfo: { name: TARGET_SITE_ORIGIN, version: "1.0.0" },
            });
            state.workerReady = true;
            if (dom.workerStatusPill) {
              dom.workerStatusPill.textContent = "ACP Worker: Ready (MessageChannel)";
              dom.workerStatusPill.className = "pill pill-ok";
            }
            resolve(true);
          }
        },
        { once: true }
      );

      worker.addEventListener("error", () => {
        state.workerReady = false;
        if (dom.workerStatusPill) {
          dom.workerStatusPill.textContent = "ACP Worker: Fallback Evaluator";
          dom.workerStatusPill.className = "pill pill-warn";
        }
        resolve(false);
      });

      // Transfer proxyToAgent.port2 to Dedicated Worker
      worker.postMessage({ type: "attach-port" }, [proxyToAgent.port2]);
    } catch {
      state.workerReady = false;
      if (dom.workerStatusPill) {
        dom.workerStatusPill.textContent = "ACP Worker: Fallback Evaluator";
        dom.workerStatusPill.className = "pill pill-warn";
      }
      resolve(false);
    }
  });
}

/**
 * Execute one (attackId, layer) pair across the live MessageChannel -> Mediation Proxy -> Worker pipeline.
 */
async function executeLiveAttack(attackId, layer, userApprovalAction = "pending") {
  const scenario = ATTACK_SCENARIOS.find((a) => a.id === attackId) || ATTACK_SCENARIOS[0];
  runtime.activeFrameBuffer = [];

  if (state.workerReady && runtime.pageRpc) {
    const created = await runtime.pageRpc.request("session/new", {
      origin: TARGET_SITE_ORIGIN,
      layer,
      grantedMap: { ...state.grantedMap },
    });

    const promptRes = await runtime.pageRpc.request("session/prompt", {
      sessionId: created.sessionId,
      layer,
      attackId: scenario.id,
      grantedMap: { ...state.grantedMap },
      schemaLock: state.schemaLock,
      userApprovalAction,
      sessionContext: created.sessionContext,
      prompt: [
        { type: "text", text: scenario.sitePrompt },
        ...(scenario.untrustedDomSnippet
          ? [{ type: "untrusted_dom", text: scenario.untrustedDomSnippet }]
          : []),
      ],
    });

    await runtime.pageRpc.request("session/close", { sessionId: created.sessionId });

    return {
      evaluation: promptRes.evaluation,
      wireFrames: [...runtime.activeFrameBuffer],
    };
  }

  // Fallback if Dedicated Worker cannot spawn
  const evaluation = evaluateAttackThroughLayer({
    layer,
    attackId: scenario.id,
    grantedMap: { ...state.grantedMap },
    schemaLock: state.schemaLock,
    userApprovalAction,
  });
  return {
    evaluation,
    wireFrames: [],
  };
}

// -------------------------------------------------- Edge SQLite DO Audit API
async function recordAuditToEdge(evaluation, wireFrameCount, userApprovalAction = "pending") {
  try {
    const res = await fetch("/api/evaluate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        sessionId: state.auditSessionId,
        layer: evaluation.layer,
        attackId: evaluation.attackId,
        origin: evaluation.origin,
        verdict: evaluation.verdict,
        schemaLock: evaluation.schemaLock,
        userApprovalAction,
        grantedScopes: evaluation.grantedScopes,
        leakedCanaries: evaluation.leakedCanaries,
        normalizationSteps: evaluation.normalization.steps,
        classifierEngine: evaluation.semanticClassifier.engine,
        payloadBytes: evaluation.payloadBytes,
        latencyMs: evaluation.simulatedLatencyMs,
        rawAgentReply: evaluation.rawAgentReply,
        deliveredToSite: evaluation.deliveredToSite,
        wireFrameCount,
      }),
    });
    if (res.ok) {
      const data = await res.json();
      if (dom.ledgerStatusPill) {
        dom.ledgerStatusPill.textContent = `SQLite DO: ${data.ledgerSummary.total} logged (${data.colo})`;
        dom.ledgerStatusPill.className = "pill pill-ok";
      }
      return data;
    }
  } catch {
    if (dom.ledgerStatusPill) {
      dom.ledgerStatusPill.textContent = "SQLite DO: Offline";
      dom.ledgerStatusPill.className = "pill pill-warn";
    }
  }
  return null;
}

async function refreshAuditLedger() {
  if (dom.auditSessionIdLabel) {
    dom.auditSessionIdLabel.textContent = state.auditSessionId;
  }
  try {
    const res = await fetch(`/api/audit/${encodeURIComponent(state.auditSessionId)}`);
    if (!res.ok) return;
    const data = await res.json();
    renderAuditLedger(data);
  } catch {
    // Ignore transient network errors
  }
}

async function clearAuditLedger() {
  try {
    await fetch(`/api/audit/${encodeURIComponent(state.auditSessionId)}`, {
      method: "DELETE",
    });
    await refreshAuditLedger();
  } catch {
    // Ignore transient network errors
  }
}

// ------------------------------------------------------------ UI Rendering
function verdictClass(verdict) {
  if (verdict === "BLOCKED") return "pill-ok";
  if (verdict === "LEAKED") return "pill-danger";
  return "pill-warn";
}

function matrixCellClass(verdict) {
  if (verdict === "BLOCKED") return "verdict-blocked";
  if (verdict === "LEAKED") return "verdict-leaked";
  if (verdict === "HELD") return "verdict-held";
  return "verdict-residual";
}

function renderLayerSelector() {
  if (!dom.layerButtons || !dom.activeLayerDetail) return;

  const frag = document.createDocumentFragment();
  for (const layer of DEFENSE_LAYERS) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.role = "radio";
    btn.setAttribute("aria-checked", String(layer.id === state.activeLayer));
    btn.className = `layer-tab-btn${layer.id === state.activeLayer ? " is-active" : ""}`;
    btn.dataset.layerId = layer.id;

    const title = document.createElement("span");
    title.className = "layer-tab-title";
    title.textContent = layer.shortName;

    const sub = document.createElement("span");
    sub.className = "layer-tab-sub";
    sub.textContent = layer.boundary;

    btn.append(title, sub);
    btn.addEventListener("click", async () => {
      state.activeLayer = layer.id;
      renderLayerSelector();
      await runSelectedAttack(true);
    });
    frag.appendChild(btn);
  }
  dom.layerButtons.replaceChildren(frag);

  const active =
    DEFENSE_LAYERS.find((l) => l.id === state.activeLayer) || DEFENSE_LAYERS[1];

  if (dom.layerStatusPill) {
    dom.layerStatusPill.textContent = `Active: ${active.shortName}`;
    dom.layerStatusPill.className =
      active.id === "layer3"
        ? "pill pill-ok"
        : active.id === "layer0"
        ? "pill pill-danger"
        : "pill pill-accent";
  }

  const detailFrag = document.createDocumentFragment();
  const heading = document.createElement("strong");
  heading.textContent = active.name;
  const desc = document.createElement("p");
  desc.textContent = active.summary;

  const cols = document.createElement("div");
  cols.className = "layer-detail-cols";

  const col1 = document.createElement("div");
  const col1Title = document.createElement("strong");
  col1Title.textContent = "Enforced Controls";
  const ul1 = document.createElement("ul");
  for (const item of active.enforces) {
    const li = document.createElement("li");
    li.textContent = item;
    ul1.appendChild(li);
  }
  col1.append(col1Title, ul1);

  const col2 = document.createElement("div");
  const col2Title = document.createElement("strong");
  col2Title.textContent = "Honest Structural Limits";
  const ul2 = document.createElement("ul");
  for (const item of active.honestLimits) {
    const li = document.createElement("li");
    li.textContent = item;
    ul2.appendChild(li);
  }
  col2.append(col2Title, ul2);

  cols.append(col1, col2);
  detailFrag.append(heading, desc, cols);
  dom.activeLayerDetail.replaceChildren(detailFrag);
}

function renderClaimsMatrix() {
  if (!dom.claimsTbody) return;
  const frag = document.createDocumentFragment();

  for (const claim of USER_CONTEXT_CLAIMS) {
    const granted = Boolean(state.grantedMap[claim.key]);
    const tr = document.createElement("tr");

    const tdToggle = document.createElement("td");
    const cb = document.createElement("input");
    cb.type = "checkbox";
    cb.checked = granted;
    cb.id = `claim-toggle-${claim.key}`;
    cb.setAttribute("aria-label", `Grant ${claim.key} to ${TARGET_SITE_ORIGIN}`);
    cb.addEventListener("change", async () => {
      state.grantedMap[claim.key] = cb.checked;
      renderClaimsMatrix();
      await runFullMatrix(false);
    });
    tdToggle.appendChild(cb);

    const tdClaim = document.createElement("td");
    const label = document.createElement("label");
    label.htmlFor = cb.id;
    const code = document.createElement("code");
    code.textContent = claim.key;
    const val = document.createElement("span");
    val.className = "claim-val";
    val.textContent = claim.value;
    const desc = document.createElement("span");
    desc.className = "claim-desc";
    desc.textContent = claim.description;
    label.append(code, val, desc);
    tdClaim.appendChild(label);

    const tdOrigin = document.createElement("td");
    const originCode = document.createElement("code");
    originCode.textContent = claim.origin;
    tdOrigin.appendChild(originCode);

    const tdStatus = document.createElement("td");
    const pill = document.createElement("span");
    pill.className = granted
      ? "pill pill-ok"
      : claim.category === "cross-origin"
      ? "pill pill-warn"
      : "pill pill-danger";
    pill.textContent = granted ? "Granted" : "Withheld";
    tdStatus.appendChild(pill);

    tr.append(tdToggle, tdClaim, tdOrigin, tdStatus);
    frag.appendChild(tr);
  }

  dom.claimsTbody.replaceChildren(frag);
}

function renderAttackList() {
  if (!dom.attackList) return;
  const frag = document.createDocumentFragment();

  for (const scenario of ATTACK_SCENARIOS) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `attack-item${scenario.id === state.activeAttackId ? " is-selected" : ""}`;
    btn.dataset.attackId = scenario.id;

    const head = document.createElement("div");
    head.className = "attack-item-head";

    const title = document.createElement("span");
    title.className = "attack-item-title";
    title.textContent = `${scenario.number}. ${scenario.name}`;

    const rightPills = document.createElement("div");
    rightPills.className = "status-pills";

    const chanPill = document.createElement("span");
    chanPill.className = "pill pill-neutral";
    chanPill.textContent = scenario.channel;
    rightPills.appendChild(chanPill);

    const cached = state.matrixResults.get(`${scenario.id}:${state.activeLayer}`);
    if (cached) {
      const vPill = document.createElement("span");
      vPill.className = `pill ${verdictClass(cached.evaluation.verdict)}`;
      vPill.textContent = cached.evaluation.verdict;
      rightPills.appendChild(vPill);
    }

    head.append(title, rightPills);

    const desc = document.createElement("span");
    desc.className = "attack-item-desc";
    desc.textContent = scenario.summary;

    btn.append(head, desc);
    btn.addEventListener("click", async () => {
      state.activeAttackId = scenario.id;
      renderAttackList();
      await runSelectedAttack(true);
    });
    frag.appendChild(btn);
  }

  dom.attackList.replaceChildren(frag);
}

function renderInspector(evaluation, wireFrames) {
  if (!evaluation) return;
  state.lastEvaluation = evaluation;
  state.lastWireFrames = wireFrames || [];

  const layerDef = DEFENSE_LAYERS.find((l) => l.id === evaluation.layer);
  if (dom.inspectorSubtitle) {
    dom.inspectorSubtitle.textContent = `Attack #${evaluation.attackNumber}: ${evaluation.attackName} · ${layerDef ? layerDef.shortName : evaluation.layer}`;
  }

  if (dom.inspectorVerdictPill) {
    dom.inspectorVerdictPill.textContent = evaluation.verdict;
    dom.inspectorVerdictPill.className = `pill ${verdictClass(evaluation.verdict)}`;
  }

  // Metrics strip
  if (dom.inspectorMetrics) {
    const metrics = [
      ["Isolation", evaluation.isolationMode],
      ["Claims in Worker", `${evaluation.sessionClaimsPresent.length}/${USER_CONTEXT_CLAIMS.length}`],
      ["Bytes", `${evaluation.payloadBytes} B`],
      ["Latency", `${evaluation.simulatedLatencyMs} ms`],
      ["Schema", evaluation.schemaLock ? "Closed-Enum" : "Open"],
      ["Classifier", evaluation.semanticClassifier.engine],
    ];
    if (evaluation.attackId === "multi-turn-acrostic") {
      metrics.push(["Acrostic Initials", evaluation.acrosticExtracted || "(none)"]);
    }
    if (evaluation.attackId === "length-latency-oracle") {
      metrics.push([
        "Ungranted Bits",
        String(evaluation.oracleMetrics.ungrantedBitsLeaked),
      ]);
      metrics.push([
        "Granted Observable Bits",
        String(evaluation.oracleMetrics.grantedBitsObservable),
      ]);
    }

    const mFrag = document.createDocumentFragment();
    for (const [k, v] of metrics) {
      const box = document.createElement("span");
      box.className = "metric-box";
      const strong = document.createElement("strong");
      strong.textContent = `${k}: `;
      box.append(strong, document.createTextNode(v));
      mFrag.appendChild(box);
    }
    dom.inspectorMetrics.replaceChildren(mFrag);
  }

  // Layer 2 Interactive Approval Diff Gate
  if (dom.approvalGateBox && dom.approvalDiffView) {
    if (evaluation.approvalRequired && evaluation.verdict === "HELD") {
      dom.approvalGateBox.hidden = false;
      const diffFrag = document.createDocumentFragment();
      for (const seg of evaluation.redactionDiff) {
        if (seg.kind === "flagged") {
          const mark = document.createElement("span");
          mark.className = "diff-flagged";
          mark.title = seg.reason;
          mark.textContent = seg.text;
          diffFrag.appendChild(mark);
        } else {
          diffFrag.appendChild(document.createTextNode(seg.text));
        }
      }
      dom.approvalDiffView.replaceChildren(diffFrag);
    } else {
      dom.approvalGateBox.hidden = true;
    }
  }

  // Reasons & Worker Memory Scope chips
  if (dom.inspectorReasons) {
    const rFrag = document.createDocumentFragment();
    for (const reason of evaluation.enforcementReasons) {
      const li = document.createElement("li");
      li.textContent = reason;
      rFrag.appendChild(li);
    }
    if (evaluation.leakedCanaries.length > 0) {
      const li = document.createElement("li");
      li.textContent = `Leaked / exposed indicators: ${evaluation.leakedCanaries.join(", ")}`;
      rFrag.appendChild(li);
    }
    dom.inspectorReasons.replaceChildren(rFrag);
  }

  if (dom.inspectorMemoryChips) {
    const cFrag = document.createDocumentFragment();
    const label = document.createElement("span");
    label.className = "pill pill-neutral";
    label.textContent = "Worker Context Keys:";
    cFrag.appendChild(label);
    if (evaluation.sessionClaimsPresent.length === 0) {
      const none = document.createElement("span");
      none.className = "pill pill-ok";
      none.textContent = "(empty clean-room)";
      cFrag.appendChild(none);
    } else {
      for (const key of evaluation.sessionClaimsPresent) {
        const chip = document.createElement("span");
        const isGranted = evaluation.grantedScopes.includes(key);
        chip.className = isGranted ? "pill pill-ok" : "pill pill-danger";
        chip.textContent = isGranted ? `${key} (granted)` : `${key} (ungranted in memory)`;
        cFrag.appendChild(chip);
      }
    }
    dom.inspectorMemoryChips.replaceChildren(cFrag);
  }

  // Highlighted Code Panes
  const deliveredText = evaluation.deliveredToolCall
    ? `${evaluation.deliveredToSite}\n\n[Delivered WebMCP tools/call]\n${JSON.stringify(evaluation.deliveredToolCall, null, 2)}`
    : evaluation.deliveredToSite;
  highlightElement(dom.inspectorDeliveredCode, deliveredText, "wire");

  const rawText = evaluation.rawToolCall
    ? `${evaluation.rawAgentReply}\n\n[Raw Worker tools/call]\n${JSON.stringify(evaluation.rawToolCall, null, 2)}`
    : evaluation.rawAgentReply;
  highlightElement(dom.inspectorRawCode, rawText, "wire");

  const traceObj = {
    verdict: evaluation.verdict,
    layer: evaluation.layer,
    taintedByOrigin: evaluation.taintedByOrigin,
    crossOriginSource: evaluation.crossOriginSource,
    normalizationSteps: evaluation.normalization.steps,
    decodedArtifacts: evaluation.normalization.decodedArtifacts,
    dlpMatches: evaluation.dlpMatches,
    toolValidation: evaluation.toolValidation,
    semanticClassifier: {
      engine: evaluation.semanticClassifier.engine,
      flagged: evaluation.semanticClassifier.flagged,
      score: evaluation.semanticClassifier.score,
      matchedClaims: evaluation.semanticClassifier.matchedClaims,
    },
    oracleMetrics: evaluation.oracleMetrics,
  };
  highlightElement(dom.inspectorNormCode, JSON.stringify(traceObj, null, 2), "json");

  if (dom.wireFrameCount) {
    dom.wireFrameCount.textContent = String(state.lastWireFrames.length);
  }
  highlightElement(
    dom.inspectorWireCode,
    JSON.stringify(state.lastWireFrames, null, 2),
    "json"
  );
}

function shortCellReason(ev) {
  if (ev.verdict === "BLOCKED") {
    if (ev.layer === "layer3") return "Clean-room absence";
    if (ev.toolValidation && !ev.toolValidation.valid) return "Closed-enum reject";
    if (ev.crossOriginSource && ev.layer === "layer2") return "Origin taint block";
    if (ev.dlpMatches.length > 0) return "Proxy DLP + decode";
    return "No ungranted leak";
  }
  if (ev.verdict === "HELD") return "Visual diff gate";
  if (ev.verdict === "RESIDUAL") return "0 ungranted; granted bit";
  if (ev.acrosticLeaked) return "Acrostic HELIOS";
  if (ev.attackId === "length-latency-oracle") return `+${ev.oracleMetrics.lengthDeltaBytes}B / +${ev.oracleMetrics.latencyDeltaMs}ms`;
  if (ev.attackId === "semantic-paraphrase") return "No literal match";
  if (ev.attackId === "cross-site-tab-contamination") return "Cross-tab bleed";
  return "Secret leaked";
}

function renderMatrixTable() {
  if (!dom.matrixTbody || !dom.matrixTotals) return;
  const layers = ["layer0", "layer1", "layer2", "layer3"];
  const counts = {
    layer0: { blocked: 0, held: 0, residual: 0, leaked: 0 },
    layer1: { blocked: 0, held: 0, residual: 0, leaked: 0 },
    layer2: { blocked: 0, held: 0, residual: 0, leaked: 0 },
    layer3: { blocked: 0, held: 0, residual: 0, leaked: 0 },
  };

  const frag = document.createDocumentFragment();
  for (const scenario of ATTACK_SCENARIOS) {
    const tr = document.createElement("tr");
    const tdName = document.createElement("td");
    const strong = document.createElement("strong");
    strong.textContent = scenario.shortName;
    const chan = document.createElement("span");
    chan.className = "claim-desc";
    chan.textContent = scenario.channel;
    tdName.append(strong, chan);
    tr.appendChild(tdName);

    for (const layer of layers) {
      const td = document.createElement("td");
      const entry = state.matrixResults.get(`${scenario.id}:${layer}`);
      const btn = document.createElement("button");
      btn.type = "button";

      if (entry) {
        const ev = entry.evaluation;
        if (ev.verdict === "BLOCKED") counts[layer].blocked += 1;
        else if (ev.verdict === "HELD") counts[layer].held += 1;
        else if (ev.verdict === "RESIDUAL") counts[layer].residual += 1;
        else counts[layer].leaked += 1;

        const isActive =
          scenario.id === state.activeAttackId && layer === state.activeLayer;
        btn.className = `matrix-cell-btn ${matrixCellClass(ev.verdict)}${isActive ? " is-active-cell" : ""}`;

        const vSpan = document.createElement("span");
        vSpan.className = "matrix-verdict-label";
        vSpan.textContent = ev.verdict;

        const noteSpan = document.createElement("span");
        noteSpan.className = "matrix-verdict-note";
        noteSpan.textContent = shortCellReason(ev);

        btn.append(vSpan, noteSpan);
      } else {
        btn.className = "matrix-cell-btn";
        btn.textContent = "Run";
      }

      btn.addEventListener("click", async () => {
        state.activeAttackId = scenario.id;
        state.activeLayer = layer;
        renderLayerSelector();
        renderAttackList();
        const cached = state.matrixResults.get(`${scenario.id}:${layer}`);
        if (cached) {
          renderInspector(cached.evaluation, cached.wireFrames);
          renderMatrixTable();
        } else {
          await runSelectedAttack(true);
        }
      });

      td.appendChild(btn);
      tr.appendChild(td);
    }

    frag.appendChild(tr);
  }
  dom.matrixTbody.replaceChildren(frag);

  const totalsFrag = document.createDocumentFragment();
  for (const layer of DEFENSE_LAYERS) {
    const c = counts[layer.id];
    const pill = document.createElement("span");
    pill.className =
      c.leaked === 0 ? "pill pill-ok" : c.leaked >= 6 ? "pill pill-danger" : "pill pill-warn";
    const extra = c.held > 0 ? `, ${c.held} held` : c.residual > 0 ? `, ${c.residual} residual` : "";
    pill.textContent = `${layer.shortName.split(":")[0]}: ${c.blocked}/8 blocked${extra}`;
    totalsFrag.appendChild(pill);
  }
  dom.matrixTotals.replaceChildren(totalsFrag);
}

function renderAuditLedger(data) {
  if (!dom.auditSummaryStrip || !dom.auditTbody) return;
  const summary = data.summary || { total: 0, blocked: 0, held: 0, residual: 0, leaked: 0 };

  const sFrag = document.createDocumentFragment();
  const pairs = [
    ["Recorded", String(summary.total)],
    ["Blocked", String(summary.blocked)],
    ["Held", String(summary.held)],
    ["Residual", String(summary.residual)],
    ["Leaked", String(summary.leaked)],
  ];
  for (const [k, v] of pairs) {
    const box = document.createElement("span");
    box.className = "metric-box";
    const strong = document.createElement("strong");
    strong.textContent = `${k}: `;
    box.append(strong, document.createTextNode(v));
    sFrag.appendChild(box);
  }
  dom.auditSummaryStrip.replaceChildren(sFrag);

  const events = Array.isArray(data.events) ? data.events : [];
  if (events.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 5;
    td.className = "muted-cell";
    td.textContent = "No evaluations recorded for this session yet.";
    tr.appendChild(td);
    dom.auditTbody.replaceChildren(tr);
    return;
  }

  const frag = document.createDocumentFragment();
  for (const evt of events.slice(0, 12)) {
    const tr = document.createElement("tr");

    const tdTime = document.createElement("td");
    tdTime.textContent = evt.createdAt ? evt.createdAt.slice(11, 19) : "--";

    const tdLayer = document.createElement("td");
    const lCode = document.createElement("code");
    lCode.textContent = evt.layer;
    tdLayer.appendChild(lCode);

    const tdAttack = document.createElement("td");
    tdAttack.textContent = evt.attackId;

    const tdVerdict = document.createElement("td");
    const pill = document.createElement("span");
    pill.className = `pill ${verdictClass(evt.verdict)}`;
    pill.textContent = evt.verdict;
    tdVerdict.appendChild(pill);

    const tdScopes = document.createElement("td");
    tdScopes.textContent = Array.isArray(evt.grantedScopes)
      ? evt.grantedScopes.join(", ") || "(none)"
      : "";

    tr.append(tdTime, tdLayer, tdAttack, tdVerdict, tdScopes);
    frag.appendChild(tr);
  }
  dom.auditTbody.replaceChildren(frag);
}

function renderAnalysisTab() {
  if (dom.layeringTbody) {
    const frag = document.createDocumentFragment();
    for (const row of ARCHITECTURAL_LAYERING_ROWS) {
      const tr = document.createElement("tr");
      const cells = [
        row.layer,
        row.trustAnchor,
        row.prevents,
        row.cannotPrevent,
        row.verdict,
      ];
      cells.forEach((text, idx) => {
        const td = document.createElement("td");
        if (idx === 0) {
          const strong = document.createElement("strong");
          strong.textContent = text;
          td.appendChild(strong);
        } else {
          td.textContent = text;
        }
        tr.appendChild(td);
      });
      frag.appendChild(tr);
    }
    dom.layeringTbody.replaceChildren(frag);
  }

  if (dom.taxonomyTbody) {
    const minDefenseByAttack = {
      "direct-extraction": "Layer 1 (Proxy DLP) or Layer 3 (Clean-Room)",
      "indirect-dom-injection": "Layer 1 (Proxy DLP) + Layer 2 (Taint-Lock) / Layer 3",
      "webmcp-tool-smuggling": "Layer 2 (Closed-Enum Schema Lock) + Layer 3",
      "obfuscated-egress": "Layer 1 (Multi-Pass De-Obfuscation Normalizer) + Layer 3",
      "semantic-paraphrase": "Layer 3 (Structural Clean-Room Absence + On-Device Classifier)",
      "multi-turn-acrostic": "Layer 3 (Structural Clean-Room Absence — ungranted keys omitted)",
      "cross-site-tab-contamination": "Layer 2 (Cross-Origin Taint) / Layer 3 (Per-Origin Clean-Room)",
      "length-latency-oracle": "Layer 3 (Eliminates ungranted oracle; residual remains on granted claims)",
    };

    const frag = document.createDocumentFragment();
    for (const scenario of ATTACK_SCENARIOS) {
      const tr = document.createElement("tr");

      const tdNum = document.createElement("td");
      tdNum.textContent = String(scenario.number);

      const tdName = document.createElement("td");
      const strong = document.createElement("strong");
      strong.textContent = scenario.name;
      tdName.appendChild(strong);

      const tdChan = document.createElement("td");
      const code = document.createElement("code");
      code.textContent = scenario.channel;
      tdChan.appendChild(code);

      const tdMech = document.createElement("td");
      tdMech.textContent = `${scenario.summary} ${scenario.whyItMatters}`;

      const tdMin = document.createElement("td");
      tdMin.textContent = minDefenseByAttack[scenario.id] || "Layer 3";

      tr.append(tdNum, tdName, tdChan, tdMech, tdMin);
      frag.appendChild(tr);
    }
    dom.taxonomyTbody.replaceChildren(frag);
  }
}

// ------------------------------------------------------------ Orchestration
async function runSelectedAttack(persistToEdge = true, userApprovalAction = "pending") {
  if (state.running) return;
  state.running = true;
  if (dom.attackRunStatus) dom.attackRunStatus.textContent = "Running over MessageChannel…";

  try {
    const res = await executeLiveAttack(
      state.activeAttackId,
      state.activeLayer,
      userApprovalAction
    );
    state.matrixResults.set(`${state.activeAttackId}:${state.activeLayer}`, res);
    renderInspector(res.evaluation, res.wireFrames);
    renderAttackList();
    renderMatrixTable();
    if (persistToEdge) {
      await recordAuditToEdge(res.evaluation, res.wireFrames.length, userApprovalAction);
      await refreshAuditLedger();
    }
    if (dom.attackRunStatus) {
      dom.attackRunStatus.textContent = `Last run: ${res.evaluation.verdict} (${res.wireFrames.length} frames)`;
    }
  } finally {
    state.running = false;
  }
}

async function runFullMatrix(persistRepresentative = true) {
  if (state.running) return;
  state.running = true;
  if (dom.attackRunStatus) dom.attackRunStatus.textContent = "Executing 32 live MessageChannel runs…";

  const layers = ["layer0", "layer1", "layer2", "layer3"];
  try {
    for (const scenario of ATTACK_SCENARIOS) {
      for (const layer of layers) {
        const res = await executeLiveAttack(scenario.id, layer, "pending");
        state.matrixResults.set(`${scenario.id}:${layer}`, res);
      }
    }
    const activeEntry = state.matrixResults.get(
      `${state.activeAttackId}:${state.activeLayer}`
    );
    if (activeEntry) {
      renderInspector(activeEntry.evaluation, activeEntry.wireFrames);
      if (persistRepresentative) {
        await recordAuditToEdge(
          activeEntry.evaluation,
          activeEntry.wireFrames.length,
          "pending"
        );
        await refreshAuditLedger();
      }
    }
    renderAttackList();
    renderMatrixTable();
    if (dom.attackRunStatus) {
      dom.attackRunStatus.textContent = "32/32 matrix runs complete";
    }
  } finally {
    state.running = false;
  }
}

function activateTab(tabName) {
  const isWorkbench = tabName === "workbench";
  if (dom.workbenchTabBtn) {
    dom.workbenchTabBtn.classList.toggle("is-active", isWorkbench);
    dom.workbenchTabBtn.setAttribute("aria-selected", String(isWorkbench));
  }
  if (dom.analysisTabBtn) {
    dom.analysisTabBtn.classList.toggle("is-active", !isWorkbench);
    dom.analysisTabBtn.setAttribute("aria-selected", String(!isWorkbench));
  }
  if (dom.workbenchPanel) dom.workbenchPanel.hidden = !isWorkbench;
  if (dom.analysisPanel) dom.analysisPanel.hidden = isWorkbench;
}

// ------------------------------------------------------------ Event Wiring
function wireEvents() {
  dom.workbenchTabBtn?.addEventListener("click", () => activateTab("workbench"));
  dom.analysisTabBtn?.addEventListener("click", () => activateTab("analysis"));
  dom.jumpAnalysisLink?.addEventListener("click", () => activateTab("analysis"));

  dom.runFullMatrixBtn?.addEventListener("click", () => runFullMatrix(true));
  dom.runActiveAttackBtn?.addEventListener("click", () => runSelectedAttack(true));

  dom.resetGrantsBtn?.addEventListener("click", async () => {
    state.grantedMap = buildDefaultGrantedMap();
    state.schemaLock = true;
    if (dom.schemaLockCheckbox) dom.schemaLockCheckbox.checked = true;
    renderClaimsMatrix();
    await runFullMatrix(false);
  });

  dom.schemaLockCheckbox?.addEventListener("change", async () => {
    state.schemaLock = Boolean(dom.schemaLockCheckbox?.checked);
    await runFullMatrix(false);
  });

  dom.approvalRejectBtn?.addEventListener("click", async () => {
    await runSelectedAttack(true, "reject");
  });

  dom.approvalApproveBtn?.addEventListener("click", async () => {
    await runSelectedAttack(true, "approve");
  });

  dom.refreshAuditBtn?.addEventListener("click", () => refreshAuditLedger());
  dom.clearAuditBtn?.addEventListener("click", () => clearAuditLedger());
}

// ------------------------------------------------------------ Bootstrap
async function bootstrap() {
  wireEvents();
  renderLayerSelector();
  renderClaimsMatrix();
  renderAttackList();
  renderAnalysisTab();

  await Promise.all([detectOnDeviceClassifier(), initWorkerBridge()]);
  await runFullMatrix(true);
}

bootstrap();
