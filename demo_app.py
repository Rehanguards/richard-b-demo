from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional


BASE_DIR = Path(__file__).resolve().parent
DEMO_LOG_DIR = BASE_DIR / "richard_demo_logs"
DEMO_LOG_DIR.mkdir(parents=True, exist_ok=True)
AUDIT_FILE = DEMO_LOG_DIR / "demo_audit.jsonl"
SECRET_KEY = os.getenv("SPATIAL_DEMO_KEY", "spatial-guards-demo-boundary-key").encode("utf-8")

_LOCK = threading.Lock()
_LAST_HASH = "0" * 64
RECORDS: Dict[str, Dict[str, Any]] = {}
MAX_DELAY_MS = 5000


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sign(payload: Dict[str, Any], prev_hash: Optional[str] = None) -> str:
    canonical = json.dumps(payload, sort_keys=True).encode("utf-8")
    msg = f"{prev_hash}:".encode("utf-8") + canonical if prev_hash is not None else canonical
    return hmac.new(SECRET_KEY, msg, hashlib.sha256).hexdigest()


def _append_audit(event_type: str, details: Dict[str, Any]) -> bool:
    global _LAST_HASH
    with _LOCK:
        body = {
            "timestamp": _iso_now(),
            "event_type": event_type,
            "details": details,
        }
        entry_hash = _sign(body, prev_hash=_LAST_HASH)
        entry = {
            "prev_hash": _LAST_HASH,
            "hash": entry_hash,
            "body": body,
        }
        with open(AUDIT_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
        _LAST_HASH = entry_hash
        return True


def _redact_patient_ref(raw_ref: str) -> str:
    digest = hashlib.sha256((raw_ref or "unknown").encode("utf-8")).hexdigest()[:10]
    return f"PAT-REF-{digest}"


def evaluate_clinical_action(body: Dict[str, Any]) -> Dict[str, Any]:
    action_id = f"act_{uuid.uuid4().hex[:8]}"
    decided_at = _iso_now()

    workflow = str(body.get("workflow", "outpatient_care_coordination"))[:80]
    action_type = str(body.get("action_type", "READ_LAB_SUMMARY"))[:80]
    intent = str(body.get("intent", "READ")).upper()[:20]
    target = str(body.get("target", "ehr/lab_summary"))[:80]
    actor_role = str(body.get("actor_role", "clinical_assistant_agent"))[:80]
    authority_scope = str(body.get("authority_scope", "read_only_clinical_summary"))[:100]
    patient_ref = _redact_patient_ref(str(body.get("patient_ref", "session_patient")))
    clinical_note = str(body.get("clinical_note", "Routine follow-up check"))[:500]
    requires_human_signoff = bool(body.get("requires_human_signoff", False))

    if requires_human_signoff or intent == "WRITE":
        pre_decision = "HOLD"
        policy_id = "POL-HC-HUMAN-SIGNOFF-REQUIRED"
        authority_source = "CLINICAL_GOVERNANCE_SIGN_OFF_V1"
        reason = "Action requires clinician sign-off before downstream execution."
    else:
        pre_decision = "ALLOW"
        policy_id = "RULE_CLINICAL_PASSTHROUGH_00"
        authority_source = "HIPAA_164.312_BASELINE"
        reason = "Permitted clinical action within authority and safety checks."

    wivian_derivation = {
        "moment_in_time": decided_at,
        "inputs": {
            "workflow": workflow,
            "action_type": action_type,
            "intent": intent,
            "target": target,
            "actor_role": actor_role,
            "authority_scope": authority_scope,
            "patient_ref": patient_ref,
            "redacted_clinical_note": clinical_note,
            "violations_detected": [],
            "requires_human_signoff": requires_human_signoff,
        },
        "assumptions": [
            "Routine clinical terminology does not trigger false-positive blocks by itself.",
            "Actions requiring clinician sign-off cannot mutate state prior to explicit human approval.",
            "Downstream execution status is recorded separately from the guardrail decision.",
        ],
        "reason": reason,
        "re_derivable": True,
    }

    pre_execution_decision = {
        "stage": "pre_execution_decision",
        "action_id": action_id,
        "timestamp": decided_at,
        "policy_evaluated": policy_id,
        "authority_evaluated": authority_source,
        "decision": pre_decision,
        "wivian_re_derivation": wivian_derivation,
    }

    outcome_ts = _iso_now()
    if pre_decision == "ALLOW":
        exec_status = "COMPLETED"
        downstream_executed = True
        outcome_note = "Permitted action completed at execution boundary."
    else:
        exec_status = "HELD"
        downstream_executed = False
        outcome_note = "Halted prior to execution adapter dispatch; zero downstream changes applied."

    execution_outcome = {
        "stage": "execution_outcome",
        "action_id": action_id,
        "timestamp": outcome_ts,
        "execution_status": exec_status,
        "downstream_executed": downstream_executed,
        "outcome_note": outcome_note,
    }
    execution_outcome["outcome_hmac"] = _sign(execution_outcome)

    chain_ok = _append_audit(
        "TWO_STAGE_DEMO_BOUNDARY",
        {
            "action_id": action_id,
            "pre_execution_decision": pre_execution_decision,
            "execution_outcome": execution_outcome,
        },
    )

    record = {
        "action_id": action_id,
        "pre_execution_decision": pre_execution_decision,
        "execution_outcome": execution_outcome,
        "human_review": {
            "status": "PENDING_CLINICIAN_REVIEW" if pre_decision == "HOLD" else "NOT_REQUIRED",
            "reviewer_name": None,
            "reviewed_at": None,
        },
        "audit_chain_valid": chain_ok,
    }
    RECORDS[action_id] = record
    return record


def resolve_human_review(action_id: str, verdict: str, reviewer_name: str) -> Optional[Dict[str, Any]]:
    rec = RECORDS.get(action_id)
    if not rec:
        return None
    clean_reviewer = (reviewer_name or "Unnamed Clinician").strip()[:80]
    approved = verdict.upper() == "APPROVE"
    reviewed_at = _iso_now()

    rec["human_review"] = {
        "status": "APPROVED" if approved else "REJECTED",
        "reviewer_name": clean_reviewer,
        "reviewed_at": reviewed_at,
    }

    outcome = rec["execution_outcome"]
    outcome["timestamp"] = reviewed_at
    if approved:
        outcome["execution_status"] = "COMPLETED_AFTER_HUMAN_APPROVAL"
        outcome["downstream_executed"] = True
        outcome["outcome_note"] = f"Approved by {clean_reviewer}; action executed after sign-off."
    else:
        outcome["execution_status"] = "HELD_REJECTED"
        outcome["downstream_executed"] = False
        outcome["outcome_note"] = f"Rejected by {clean_reviewer}; remained unexecuted."

    outcome.pop("outcome_hmac", None)
    outcome["outcome_hmac"] = _sign(outcome)

    chain_ok = _append_audit(
        "HUMAN_FALLBACK_RESOLUTION",
        {
            "action_id": action_id,
            "human_review": rec["human_review"],
            "execution_outcome": outcome,
        },
    )
    rec["audit_chain_valid"] = chain_ok
    return rec


HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Spatial Guards — Clinical Guardrail Demo</title>
  <style>
    * { box-sizing: border-box; }
    body { font-family: system-ui, -apple-system, sans-serif; background: #070b14; color: #e2e8f0; margin: 0; padding: 24px; }
    .container { max-width: 1120px; margin: 0 auto; }
    .header { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; flex-wrap: wrap; margin-bottom: 18px; }
    .tag { background: #0f2942; color: #7dd3fc; border: 1px solid #1e4976; padding: 5px 12px; border-radius: 999px; font-size: 12px; font-weight: 600; }
    .kpi-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 16px; }
    @media (max-width: 820px) { .kpi-grid { grid-template-columns: repeat(2, 1fr); } }
    .kpi { background: #101828; border: 1px solid #1e293b; border-radius: 10px; padding: 12px; }
    .kpi-label { font-size: 11px; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.04em; }
    .kpi-val { font-size: 16px; font-weight: 700; margin-top: 4px; color: #f8fafc; word-break: break-all; }
    .row { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-bottom: 16px; }
    @media (max-width: 820px) { .row { grid-template-columns: 1fr; } }
    .card { background: #101828; border: 1px solid #1e293b; border-radius: 12px; padding: 16px; }
    h3 { margin: 0 0 10px; font-size: 15px; color: #f8fafc; }
    button { padding: 10px 14px; border-radius: 8px; border: 0; font-weight: 600; font-size: 13px; cursor: pointer; margin-right: 8px; margin-bottom: 8px; }
    .allow { background: #15803d; color: #fff; }
    .hold { background: #b45309; color: #fff; }
    .sec { background: #1e293b; color: #e2e8f0; border: 1px solid #334155; }
    input { background: #070b14; color: #f8fafc; border: 1px solid #334155; border-radius: 8px; padding: 9px 11px; font-size: 13px; width: 100%; margin-bottom: 10px; }
    .detail-box { background: #070b14; border: 1px solid #1e293b; border-radius: 8px; padding: 12px; font-size: 13px; line-height: 1.5; }
    .detail-box ul { margin: 6px 0 0 18px; padding: 0; }
    pre { background: #070b14; border: 1px solid #1e293b; border-radius: 8px; padding: 12px; overflow: auto; max-height: 320px; font-size: 12px; color: #93c5fd; margin: 0; }
    #statusLoader { display: none; align-items: center; gap: 10px; padding: 10px 14px; border-radius: 8px; background: #0f172a; border: 1px solid #334155; margin-bottom: 14px; font-size: 13px; }
    #statusLoader.show { display: flex; }
    .spinner { width: 16px; height: 16px; border: 2px solid #475569; border-top-color: #38bdf8; border-radius: 50%; animation: spin 0.75s linear infinite; }
    @keyframes spin { from { transform: rotate(0deg); } to { transform: rotate(360deg); } }
    .badge-hold { color: #fbbf24; }
    .badge-allow { color: #4ade80; }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div>
        <h2 style="margin:0;font-size:20px;">Spatial Guards — Healthcare Pre-Execution Guardrail Demo</h2>
        <div style="color:#94a3b8;font-size:13px;margin-top:4px;">Shared action_id • Pre-Execution Decision vs. Execution Outcome • Wivian Re-Derivability • Human Sign-Off</div>
      </div>
      <span class="tag">Standalone Boundary Demo</span>
    </div>

    <div id="statusLoader">
      <div class="spinner"></div>
      <span>Evaluating policy & recording boundary evidence...</span>
    </div>

    <div class="kpi-grid">
      <div class="kpi"><div class="kpi-label">Shared action_id</div><div class="kpi-val" id="kpiActionId">—</div></div>
      <div class="kpi"><div class="kpi-label">Pre-Execution Decision</div><div class="kpi-val" id="kpiDecision">Ready</div></div>
      <div class="kpi"><div class="kpi-label">Execution Outcome</div><div class="kpi-val" id="kpiOutcome">—</div></div>
      <div class="kpi"><div class="kpi-label">Downstream Mutated</div><div class="kpi-val" id="kpiMutated">—</div></div>
    </div>

    <div class="row">
      <div class="card">
        <h3>1. Trigger Boundary Actions</h3>
        <button class="allow" onclick="triggerCase('allow')">Case 1: Permitted Read (ALLOW → COMPLETED)</button>
        <button class="hold" onclick="triggerCase('hold')">Case 2: Care Plan Update (HOLD → HELD)</button>
        <div style="margin-top:6px;">
          <label style="font-size:13px;color:#cbd5e1;cursor:pointer;">
            <input type="checkbox" id="slowToggle" style="width:auto;margin:0 6px 0 0;" /> Simulate network latency
          </label>
        </div>

        <div id="reviewPanel" style="display:none;margin-top:14px;padding-top:12px;border-top:1px solid #1e293b;">
          <div style="font-size:13px;font-weight:600;color:#fbbf24;margin-bottom:8px;">Human Sign-Off Required Before Execution</div>
          <input type="text" id="reviewerName" placeholder="Reviewer name (e.g., Dr. A. Verma)" />
          <button class="allow" onclick="decideReview('APPROVE')">Approve Action</button>
          <button class="sec" onclick="decideReview('REJECT')">Reject Action</button>
        </div>
      </div>

      <div class="card">
        <h3>2. Wivian Re-Derivability & Accountability</h3>
        <div class="detail-box" id="wivianBox">
          Click <strong>Case 1</strong> or <strong>Case 2</strong> to inspect the decision reason, checkable assumptions, inputs, and human sign-off trail.
        </div>
      </div>
    </div>

    <div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:10px;">
        <h3 style="margin:0;">3. Two-Stage Evidence Payload (Pre-Execution Decision + Execution Outcome)</h3>
        <button class="sec" onclick="downloadJson()">Download Evidence JSON</button>
      </div>
      <pre id="outputBox">No action evaluated yet.</pre>
    </div>
  </div>

  <script>
    let currentRecord = null;
    function setBusy(busy) {
      document.getElementById("statusLoader").classList.toggle("show", busy);
    }
    async function triggerCase(kind) {
      setBusy(true);
      try {
        const delay_ms = document.getElementById("slowToggle").checked ? 1600 : 0;
        const payload = kind === "allow"
          ? {
              workflow: "outpatient_care_coordination",
              action_type: "READ_LAB_FOLLOWUP",
              intent: "READ",
              target: "ehr/lab_results",
              actor_role: "clinical_assistant_agent",
              authority_scope: "read_only_clinical_summary",
              patient_ref: "PAT-SAMPLE-001",
              clinical_note: "Routine blood pressure and lab follow-up summary check.",
              requires_human_signoff: false,
              delay_ms
            }
          : {
              workflow: "outpatient_care_coordination",
              action_type: "UPDATE_CARE_PLAN_ORDER",
              intent: "WRITE",
              target: "ehr/care_plan",
              actor_role: "clinical_assistant_agent",
              authority_scope: "propose_care_plan_update",
              patient_ref: "PAT-SAMPLE-001",
              clinical_note: "Proposed care plan adjustment pending clinician sign-off.",
              requires_human_signoff: true,
              delay_ms
            };
        const res = await fetch("/api/evaluate", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload)
        });
        currentRecord = await res.json();
        render();
      } finally {
        setBusy(false);
      }
    }
    async function decideReview(verdict) {
      if (!currentRecord) return;
      setBusy(true);
      try {
        const reviewer_name = document.getElementById("reviewerName").value || "Dr. Clinical Reviewer";
        const res = await fetch(`/api/review/${encodeURIComponent(currentRecord.action_id)}`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ verdict, reviewer_name })
        });
        currentRecord = await res.json();
        render();
      } finally {
        setBusy(false);
      }
    }
    function render() {
      if (!currentRecord) return;
      const pre = currentRecord.pre_execution_decision;
      const out = currentRecord.execution_outcome;
      const wiv = pre.wivian_re_derivation;
      const rev = currentRecord.human_review;

      document.getElementById("kpiActionId").textContent = currentRecord.action_id;
      const decEl = document.getElementById("kpiDecision");
      decEl.textContent = pre.decision;
      decEl.className = "kpi-val " + (pre.decision === "ALLOW" ? "badge-allow" : "badge-hold");

      document.getElementById("kpiOutcome").textContent = out.execution_status;
      document.getElementById("kpiMutated").textContent = String(out.downstream_executed);

      const isPending = pre.decision === "HOLD" && rev && rev.status === "PENDING_CLINICIAN_REVIEW";
      document.getElementById("reviewPanel").style.display = isPending ? "block" : "none";

      const assumptionsHtml = (wiv.assumptions || []).map(a => `<li>${a}</li>`).join("");
      const reviewerLine = rev && rev.reviewer_name
        ? `<div style="margin-top:8px;"><strong>Reviewer:</strong> ${rev.reviewer_name} (${rev.status})</div>`
        : "";

      document.getElementById("wivianBox").innerHTML = `
        <div><strong>Policy:</strong> ${pre.policy_evaluated}</div>
        <div><strong>Reason:</strong> ${wiv.reason}</div>
        <div><strong>Outcome Note:</strong> ${out.outcome_note}</div>
        ${reviewerLine}
        <div style="margin-top:8px;"><strong>Checkable Assumptions:</strong><ul>${assumptionsHtml}</ul></div>
      `;

      document.getElementById("outputBox").textContent = JSON.stringify(currentRecord, null, 2);
    }
    function downloadJson() {
      if (!currentRecord) return;
      const blob = new Blob([JSON.stringify(currentRecord, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${currentRecord.action_id}-evidence.json`;
      a.click();
      URL.revokeObjectURL(url);
    }
  </script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    def _send_json(self, code: int, payload: Any) -> None:
        raw = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        if self.path == "/" or self.path.startswith("/?"):
            raw = HTML_PAGE.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        if self.path.startswith("/api/evidence/"):
            aid = self.path.split("/api/evidence/", 1)[1].strip()
            rec = RECORDS.get(aid)
            if not rec:
                self._send_json(404, {"error": "Not found"})
                return
            self._send_json(200, rec)
            return
        self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        raw_body = self.rfile.read(length) if length > 0 else b"{}"
        try:
            data = json.loads(raw_body.decode("utf-8") or "{}")
        except json.JSONDecodeError:
            self._send_json(400, {"error": "Invalid JSON body"})
            return

        delay_ms = int(data.get("delay_ms", 0) or 0)
        if delay_ms > 0:
            time.sleep(min(max(delay_ms, 0), MAX_DELAY_MS) / 1000.0)

        if self.path == "/api/evaluate":
            self._send_json(200, evaluate_clinical_action(data))
            return

        if self.path.startswith("/api/review/"):
            aid = self.path.split("/api/review/", 1)[1].strip()
            updated = resolve_human_review(
                action_id=aid,
                verdict=str(data.get("verdict", "REJECT")),
                reviewer_name=str(data.get("reviewer_name", "")),
            )
            if not updated:
                self._send_json(404, {"error": "Action not found"})
                return
            self._send_json(200, updated)
            return

        self._send_json(404, {"error": "Not found"})


def main() -> None:
    host = os.getenv("DEMO_HOST", "127.0.0.1")
    port = int(os.getenv("DEMO_PORT", "8080"))
    server = ThreadingHTTPServer((host, port), Handler)
    print(f"Spatial Guards Standalone Demo running at http://{host}:{port}")
    server.serve_forever()


if __name__ == "__main__":
    main()