# autonomous-SOC-Deception-system
Autonomous SOC Deception System
**Module 1 (Deception Infrastructure & Telemetry Engine) + Module 2 (Behavioral Threat Detection & Attacker Fingerprinting) + AI/SOC Decision & Policy Guard**

## Architecture Overview
```
Attacker / Suspicious Host
          │
          ▼
┌───────────────────────────┐
│ Module 1: Deception Layer │  -> decoys/honeypot_services.py & modules/deception_engine.py
│ SSH (2222) / HTTP (8081)  │     (deploy_decoys, capture_interaction, normalize_event, score_deception_event)
│ Canary Files & Tokens     │
└─────────────┬─────────────┘
              │
              ▼
┌───────────────────────────┐
│ Telemetry & Event Store   │  -> storage/event_store.py (SQLite persistence + Audit Trail)
└─────────────┬─────────────┘
              │
              ▼
┌───────────────────────────┐
│ Module 2: Behavioral      │  -> modules/behavioral_engine.py
│ Detection & Risk Engine   │     (build_event_sequence, extract_behavior_features, build_behavior_graph, classify_behavior)
└─────────────┬─────────────┘
              │
              ▼
┌───────────────────────────┐
│ AI/SOC Decision Layer     │  -> modules/decision_layer.py (Structured triage & explainable evidence)
└─────────────┬─────────────┘
              │
              ▼
┌───────────────────────────┐
│ Policy Guard & SOAR       │  -> modules/policy_orchestrator.py (Allowlist, subnet safety, human approval, rollback)
└───────────────────────────┘
```

## Quick Start

### 1. Install Dependencies
```bash
python -m venv venv
source venv/bin/activate   # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

### 2. Run the Automated Test Suite (All 7 Playbook Scenarios)
```bash
pytest -v
```

### 3. Start the SOC Dashboard & Live Decoy Listeners
```bash
python main.py
```
- **SOC Dashboard UI:** `http://127.0.0.1:8000`
- **Live Decoy HTTP Admin Portal:** `http://127.0.0.1:8081`
- **Live Decoy SSH Listener:** `127.0.0.1:2222`
- **Canary Files Monitored:** `data/canary_files/`

### 4. Run CLI Multi-Stage Attack Simulation
```bash
python scripts/simulate_attacks.py
```

## Project Structure
- `config/decoys.json` — Decoy asset definitions and isolation ports.
- `config/policy.json` — Allowlisted response actions, confidence thresholds, and protected subnets.
- `modules/deception_engine.py` — Module 1 public contract (`process_deception_event`).
- `modules/behavioral_engine.py` — Module 2 public contract (`analyze_behavior`) with Markov transition probabilities.
- `modules/decision_layer.py` — Explainable AI/SOC triage schema generator.
- `modules/policy_orchestrator.py` — Policy Guard & reversible Response Orchestrator.
- `modules/pipeline.py` — Async end-to-end pipeline (`run_soc_pipeline`) with graceful degradation.
- `decoys/honeypot_services.py` — Live TCP/SSH, HTTP admin portal, and canary file watcher.
- `storage/event_store.py` — SQLite event store, correlated cases, and immutable audit trail.
- `dashboard/templates/index.html` — Live SOC analyst dashboard with one-click attack simulation and approval controls.
- `tests/test_soc_pipeline.py` — Unit and integration tests covering all 7 playbook test categories.
