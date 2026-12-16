# Spatial Guards — Clinical Guardrail Demo

Standalone working prototype for a healthcare pre-execution guardrail boundary using a shared `action_id` across:
- `pre_execution_decision` (`ALLOW`, `HOLD`) with Wivian re-derivable inputs, assumptions, and decision reason
- `execution_outcome` (`COMPLETED`, `HELD`, `HELD_REJECTED`) showing whether downstream execution occurred
- Human clinician sign-off (`APPROVE` / `REJECT`) with reviewer attribution and HMAC-signed two-stage evidence JSON export

## Run Locally

```bash
python demo_app.py