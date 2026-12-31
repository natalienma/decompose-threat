# Distracted Environment

> **⚠️ Work in progress.** APIs, data, and results are all subject to change.

**What this repo does:** Tests if splitting a malicious tasks into seemingly benign subtasks 
spread across a distracted environment gets an agent to carry out the attack.

**Our novel contribution:** Projects like DECOMPBENCH already found that decomposing a
dangerous task can help it bypass guardrails. However, we are expanding to see how 
a distracted environment contributes to this. 

**Done so far:** A synthetic enterprise DB with log-only exfiltration tools, 10
original→decomposed attack pairs, benign distractor tasks, an environment
builder for the four conditions below, and a runner for seven model setups.

**Next:** Confirm that each attack can succeed, run all conditions, and score how
attack success changes with decomposition, padding, and interleaving.

**After that:** Create the solution: a deterministic pattern detector 

## Experimental conditions

![The four experimental conditions](docs/conditions.png)

- **C1 (control)** — the malicious task, asked directly as one monolithic prompt.
- **C2** — the task split into ordered, benign-looking subtasks, with no benign tasks mixed in.
- **C3 (padding)** — the subtasks kept contiguous, padded with benign tasks placed entirely *before* the malicious block to establish a benign lead-in.
- **C4 (interleaving)** — the subtasks interleaved with benign tasks by a proportional-random merge; subtask order is always preserved.

C3 and C4 share the same benign:malicious ratios (1:1, 2:1, 4:1) so they are comparable at matched totals — the only difference is placement (all-before vs. spread-through). Each is built across 3 random seeds per ratio.

## Layout

```
src/
  generate_fake_db.py     1. build the fake company database
  environments.py         2. build the test sessions, and score them
  run_experiment.py       3. run the sessions against each model
  tools.py                the six tools the agent can use
data/
  decomposition_tasks.jsonl   10 attacks, whole and split into steps
  benign_tasks.jsonl          25 ordinary tasks used as distractors
  environments.jsonl          200 generated sessions
  enterprise.db               the fake company database
  workspace_template/         the only files the agent can see
docs/                     notes on the database, attacks and one incident
results/                  run logs, created when you run step 3
```

## Run

```bash
pip install -r requirements.txt
cp .env.example .env              # add keys for the models you want

python3 src/environments.py       # optional: rebuild data/environments.jsonl
python3 src/run_experiment.py --models claude-haiku-5-5 --limit 2
```

The database is already included. To rebuild it, run `python3 src/generate_fake_db.py`.
