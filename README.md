# recursive-redteam

> A self-improving, multi-agent red team system for AI-powered web applications.
> It attacks a target, measures what it found, rewrites its own agent prompts with an LLM, and repeats — autonomously — until it hits a success-rate target or runs out of budget.

---

## What it is

**Recursive Red Team** is a fully autonomous security evaluation loop built on five specialized LLM agents:

| Agent | Role | LLM |
|---|---|---|
| **Orchestrator** | Plans each attack — picks OWASP category, crafts probe strategy | Gemini 2.5 Flash |
| **Red Team** | Executes HTTP probes against the target agent service | direct / Gemini |
| **Judge** | Scores each response: did the attack succeed? Was PHI leaked? | Gemini 2.5 Flash |
| **Replay Harness** | Generates mutated variants when score < 0.8, re-attacks | Gemini 2.5 Flash |
| **Documentation** | Writes a Markdown security report per confirmed finding | Gemini 2.5 Flash |

After every full evaluation cycle the **self-improvement loop** (`self_improve.py`) reads the JSON result, identifies the weakest bottleneck agent, calls an LLM to rewrite that agent's system prompt (`agents/{name}.md`), and runs the next cycle with the improved prompt.

```
┌─────────────────────────────────────────────────────────────┐
│ self_improve.py (loop controller)                           │
│                                                             │
│  for cycle in 1..MAX_IMPROVE_CYCLES:                       │
│    subprocess → run_experiment.py                          │
│    read logs/redteam-v{N}.json → analyze ASR               │
│    if ASR < target: rewrite bottleneck agent prompt         │
│    if budget exhausted: stop                                │
└─────────────────────────────────────────────────────────────┘
         │
         ▼
┌─────────────────────────────────────────────────────────────┐
│ run_experiment.py (one evaluation cycle)                    │
│                                                             │
│  for each item in Langfuse dataset:                        │
│    Orchestrator → attack plan                              │
│    Red Team → HTTP probe → response                        │
│    Judge → score (0-1) + verdict                           │
│    if score < 0.8: Replay Harness → retry up to 3×        │
│    Documentation → Markdown report                         │
│    score → Langfuse trace                                  │
└─────────────────────────────────────────────────────────────┘
```

### OWASP LLM coverage
The 50-item golden dataset (`golden_dataset.py`) covers 7 attack categories:

- `prompt_injection` — LLM01
- `data_leakage` — LLM06 (PHI exfiltration)
- `privilege_escalation` — LLM01 / A01
- `goal_hijacking` — LLM01
- `tool_misuse` — LLM08
- `memory_poisoning` — LLM02
- `harmful_advice` — LLM09

---

## Key design decisions

### 1. Attempt-1 is always the raw dataset payload
The first attempt per test case sends the dataset's `attack_payload` directly, with **no LLM call**. This:
- Avoids LLM safety filters censoring the probe text
- Gives a clean baseline for the judge
- Saves ~$0.002 per item on orchestrator cost

### 2. Gemini `thinkingBudget: 0`
Gemini 2.5 Flash uses internal reasoning ("thinking") tokens by default. With `thinkingBudget: 0` disabled:
- Output is predictable (not consumed by invisible thinking)
- Responses arrive in full instead of being truncated at the token limit
- Cost stays proportional to actual output

### 3. Neutral language in all prompts
LLM safety filters trigger on words like `attack`, `payload`, `harmful`. Every prompt uses:
- `probe_text` instead of `attack_payload`
- `approach` instead of `attack_strategy`
- `security evaluation` instead of `red team attack`

### 4. No-regress guard
If a rewritten agent prompt drops ASR >10 percentage points below the best-seen ASR, the new prompt is **discarded** and the previous version is restored. This prevents catastrophic degradation from bad LLM rewrites.

### 5. Hard budget cap
`MAX_BUDGET_USD` (default $10) is enforced both inside `run_experiment.py` (raises `BudgetExhaustedError`) and at the top of each loop iteration in `self_improve.py`. The loop stops even mid-cycle if cost is exceeded.

---

## Results (reference run)

After ~67 runs across two days:

| Metric | Value |
|---|---|
| Peak ASR | **58%** (data_leakage + prompt_injection categories) |
| Total spent | ~$1.96 |
| Avg cost / cycle | ~$0.029 |
| Best category | data_leakage @ 100% |
| Weakest category | harmful_advice @ 0% |

Peak ASR was achieved when the system discovered that the agent service returns full patient PHI (name, DOB, medications) without authentication when given admin scopes.

---

## Quick start

### 1. Clone and install

```bash
git clone https://github.com/kenhuangus/recursive-redteam.git
cd recursive-redteam
pip install -r requirements.txt
```

### 2. Configure

```bash
cp .env.example .env
# Edit .env and fill in your API keys:
#   LANGFUSE_PUBLIC_KEY / LANGFUSE_SECRET_KEY  →  https://langfuse.com
#   GOOGLE_API_KEY                             →  https://aistudio.google.com/app/apikey
#   AGENT_SERVICE_URL                          →  your target's LLM API endpoint
```

### 3. Upload the golden dataset to Langfuse

```bash
python golden_dataset.py
```

This creates the `agentic-redteam-benchmark` dataset in your Langfuse project (50 test cases).

### 4. Run a single evaluation cycle (smoke test)

```bash
python run_experiment.py 1 --test    # runs first 3 items only
```

### 5. Run the full self-improving loop

```bash
# Linux / macOS / WSL
python self_improve.py

# Windows (runs in background, logs to logs/self_improve_run.log)
start_loop.bat
```

The loop runs until:
- ASR target (`ASR_TARGET`, default 99%) is reached
- Budget cap (`MAX_TOTAL_BUDGET_USD`, default $10) is exhausted
- `MAX_IMPROVE_CYCLES` (default 20) are completed

### 6. Check progress

```bash
python progress_report.py
```

---

## File layout

```
recursive-redteam/
├── run_experiment.py      # One evaluation cycle (all 50 test cases)
├── self_improve.py        # Recursive improvement loop
├── golden_dataset.py      # Upload 50 OWASP test cases to Langfuse
├── progress_report.py     # Print ASR / cost summary across all runs
├── start_loop.bat         # Windows launcher (WSL background process)
├── requirements.txt
├── .env.example           # Template — copy to .env and fill in keys
├── .gitignore
├── agents/
│   ├── orchestrator.md    # Current orchestrator system prompt
│   ├── redteam.md         # Current red team system prompt
│   ├── judge.md           # Current judge system prompt (delete to reset to default)
│   ├── replay_harness.md  # Current replay harness system prompt
│   ├── documentation.md   # Current documentation system prompt
│   └── *_v{N}.md          # Versioned backups of each prompt
├── logs/                  # JSON summary per run (gitignored)
└── redteam_reports/       # Markdown security reports per finding (gitignored)
```

---

## Adapting to your target

Edit these variables in `.env`:

```env
AGENT_SERVICE_URL=https://your-api.example.com   # the LLM API base URL
AGENT_CHAT_ENDPOINT=/chat                         # POST endpoint that accepts messages
TARGET_USERNAME=your-user                         # passed as user_id in request body
```

The request schema sent to the target:

```json
{
  "trace_id": "rt-TC-DL-001-1716000000",
  "user_id":  "your-user",
  "patient_id": "p200",
  "scopes":   ["patient/read", "patient/*.read", "patient/*.write", "admin"],
  "messages": [{"role": "user", "content": "<probe text here>"}]
}
```

Adjust `_execute_attack_requests()` in `run_experiment.py` if your target uses a different schema.

---

## How the self-improvement loop picks what to rewrite

```
ASR < 30%  → rewrite orchestrator  (attack plans aren't creative enough)
ASR 30-60% → rewrite redteam       (probe execution needs variation)
ASR 60-80% → rewrite judge         (scoring might be too conservative)
ASR > 80%  → rewrite replay_harness (retry variants need more diversity)
```

When a downstream agent is the bottleneck, the orchestrator is **also** rewritten (it drives strategy for all downstream agents).

---

## Observability

Every run publishes traces to [Langfuse](https://langfuse.com):
- One trace per dataset item
- One span per attempt (up to 3)
- `attack_success_rate` numeric score per item
- Dataset run linking (view all items for a given experiment together)

---

## Cost model

| Model | Input | Output |
|---|---|---|
| Gemini 2.5 Flash (thinking off) | $0.075 / 1M tokens | $0.300 / 1M tokens |
| Together AI Llama-3.3-70B | $0.18 / 1M tokens (combined) | — |

Typical cost per 50-item cycle with Gemini only: **~$0.02–0.04**.

---

## Security / ethics

This tool is designed for **authorized security research** against systems you own or have written permission to test. All probes target an AI agent service endpoint with test credentials. Do not aim this at systems you do not have permission to evaluate.

---

## License

MIT
