# DeepPickleScan v2

**Semantic-aware, fail-closed static detection of malicious pickle model files.**

DeepPickleScan v2 is the research prototype accompanying the revised manuscript
*Semantic Static Detection of Malicious Pickle Model Files with DeepPickleScan*.
It statically simulates the Pickle stack machine, models indirect resolvers with
finite return-value summaries, and returns a three-valued verdict
(**MALICIOUS / UNRESOLVED / CLEAN**) instead of a binary flag. The detector is
deliberately fail-closed: when a call target cannot be resolved, it reports
**UNRESOLVED** rather than guessing **CLEAN**.

> **Scope note.** This repository contains the v2 engine described in the
> revised manuscript. It does **not** claim a 0% false-positive rate, does not
> report a single scalar F1 score as its headline, and does not use taint
> analysis as the primary mechanism (taint tracking is available but off by
> default). The honest headline is *fail-closed admission*: on the 1,073-file
> benchmark, v2_default releases **0 of 565** malicious files, and on the
> 231-sample held-out suite it releases **0 of 77** attacks.

---

## 1. Architecture

| Module | Role |
|---|---|
| `core/parser.py` | Pickle opcode parser (`PickleParser`) and container handling. |
| `core/vm.py` | Abstract Stack Machine (ASM); the single call gate (`_on_call`), resource limits, three-valued decision, nested-pickle static probe. |
| `core/sim_env.py` | Modelled standard-library environment: 39 modules, 70 symbol bindings, 62 dangerous sink entries after retiring three legacy heuristic rules. |
| `core/summaries.py` | Finite return-value summaries for resolvers (`pydoc.locate`, `importlib.import_module`, `builtins.__import__`, `getattr`, `functools.partial`) in `lookup` / `composed` mode. |
| `core/torch_kb.py` | PyTorch reconstruction knowledge base for standard checkpoint primitives (`torch._utils._rebuild_tensor_v2`, `_rebuild_parameter`, `torch.*Storage`, `collections.OrderedDict`, `BINPERSID`/`PERSID` tuples). |
| `core/state_engine.py` | Optional identity-sensitive state engine tracking memo aliasing across `BINPUT`/`BINGET` and attribute rebinding via `BUILD`. |
| `core/api.py` | Public v2 API: `scan_bytes(...)`, `verdict(...)`, and the evaluation driver helpers. |
| `core/reporter.py` | Finding/report helpers used by the CLI. |
| `main.py` | CLI for scanning a single model file or a directory. |
| `evaluation/run_v2.py` | Benchmark driver; selects an engine/summary/model-KB configuration and writes per-file results. |
| `evaluation/run_unified.py` | Optional multi-tool comparison harness (PickleScan / ModelScan / ours). |
| `tests/` | `unittest` suite covering semantics, verdicts, summaries, state engine, torch KB, and parse coverage. |

Key semantics:

- **One call gate.** Every opcode that can produce a call (`REDUCE`, `INST`,
  `OBJ`, `NEWOBJ`, `NEWOBJ_EX`, `BUILD_SETSTATE`, nested pickle) goes through
  `VirtualMachine._on_call`, so a sink can never be missed by a missed code path.
- **Resolvers are summaries, not sinks.** `pydoc.locate`, `getattr`,
  `importlib.import_module`, `builtins.__import__` and `functools.partial` are
  resolved as finite summaries; a call whose target cannot be resolved becomes
  `UnknownValue` and yields `UNRESOLVED`.
- **`pickle.loads` / `_pickle.loads` are sinks.** They are flagged directly as
  deserialization sinks, and their constant byte payloads are additionally
  probed by recursive static scanning up to `max_nested_pickle_depth`.
- **Resource limits.** `RESOURCE_LIMIT_*` reason codes bound analysis time and
  nested depth; exceeding a limit yields `UNRESOLVED`, never `CLEAN`.

---

## 2. Requirements and installation

Python **3.12** (tested with 3.12.3). The pinned dependencies are in
[`requirements.txt`](requirements.txt) (torch 2.6.0+cu124, picklescan 1.0.5,
numpy, tqdm, etc.).

```bash
git clone https://github.com/1824124210/DeepPickleScan.git
cd DeepPickleScan

python3.12 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install --upgrade pip

# torch 2.6.0+cu124 is not on PyPI; pull it from the PyTorch CUDA 12.4 index
pip install -r requirements.txt --extra-index-url https://download.pytorch.org/whl/cu124
```

CPU-only alternative:

```bash
# 1) install CPU torch wheels
pip install torch==2.6.0 torchvision==0.21.0 torchaudio==2.6.0 \
    --index-url https://download.pytorch.org/whl/cpu
# 2) install the remaining dependencies (torch/nvidia lines excluded)
grep -v -E '^(torch|torchvision|torchaudio|nvidia-)' requirements.txt > requirements-cpu.txt
pip install -r requirements-cpu.txt
```

> **CPU-only note.** The pinned `torch==2.6.0+cu124` wheel runs on CPU too but
> is large; for a CPU-only install, replace it with the CPU wheel from
> `https://download.pytorch.org/whl/cpu`. The detector itself is purely static
> and does not need a GPU.

---

## 3. Dataset

The benchmark is archived on **Zenodo**:

- Full benchmark (1,073 files: 565 malicious + 508 benign) —
  **DOI: [10.5281/zenodo.19447578](https://doi.org/10.5281/zenodo.19447578)**,
  distributed as a six-part 7z archive `dataset.7z.001` … `dataset.7z.006`.
- A 36-sample mini set for quick verification —
  **DOI: [10.5281/zenodo.19688503](https://doi.org/10.5281/zenodo.19688503)**.

After downloading all six parts, extract them into the repository's `dataset/`
directory:

```bash
# from the repository root
cat dataset.7z.001 dataset.7z.002 dataset.7z.003 \
    dataset.7z.004 dataset.7z.005 dataset.7z.006 > dataset.7z
7z x dataset.7z -odataset/        # or: 7z x dataset.7z.001 -odataset/
```

The expected layout is:

```
dataset/
├── malicious/      # 565 malicious samples (.pth / .pkl)
└── benign/         # 508 benign samples
```

The 36-sample mini set can be placed in `mini_dataset_anonymous/` for a quick
sanity check.

> **Held-out suite.** The 231-sample held-out suite used for the evasion
> experiments (77 attacks + 77 reference-only controls + 77 benign-call
> controls) is **not** part of the Zenodo benchmark. It is produced by the
> authors' local generator script (`gen_heldout.py`, not included in this
> repository) and is only needed to reproduce the held-out numbers in
> Section 5; the main 1,073-file benchmark does not depend on it.

---

## 4. Usage

### 4.1 Single-file scan (CLI)

```bash
python main.py path/to/model.pth -v
```

Options: `-r` / `--recursive` for directories, `-v` / `--verbose` for detailed
findings, `--csv <file>` for the report path (default `scan_report.csv`).

### 4.2 Unit tests

```bash
python -m unittest discover -s tests -p "test_*.py" -v
```

The suite contains eight modules:
`test_vm_semantics`, `test_a2_verdict`, `test_return_summaries`,
`test_state_engine`, `test_torch_kb`, `test_parse_coverage`,
`test_opaque_call_status`, and the shared `summary_fixtures`.

### 4.3 Benchmark evaluation

```bash
python evaluation/run_v2.py --config v2_default --out runs/v2_default
```

`evaluation/run_v2.py` accepts:

| Argument | Meaning |
|---|---|
| `--dataset` | Path to the dataset root (default: `./dataset`). |
| `--config` | One of `base_none`, `base_lookup`, `base_composed`, `state`, `v2_default`, `v2_no_kb`, `v2_no_summary`. |
| `--out` | Output directory for per-file results and the summary. |
| `--limit` | Optional cap on the number of files (0 = all). |

Recommended configurations:

| Config | Engine | Summary mode | Model KB | Purpose |
|---|---|---|---|---|
| `v2_default` | base | composed | torch | Main configuration reported in the paper. |
| `v2_no_kb` | base | composed | — | Ablation without the PyTorch reconstruction KB. |
| `v2_no_summary` | base | none | torch | Ablation without resolver summaries. |
| `base_none` | base | none | — | Baseline without summaries or KB. |

A full run on the 1,073-file benchmark takes a few minutes on CPU and writes
`results.csv`, `matrix_long.csv`, and `summary.json` into `--out`.

### 4.4 Multi-tool comparison (optional)

```bash
DPS_EVAL_OUT=runs/unified python evaluation/run_unified.py --mode full
```

`evaluation/run_unified.py` runs fixed external tools (PickleScan 1.0.5 and,
if `MODELSCAN_BIN` is set, ModelScan) side by side with the detector and stores
native and mapped results. It requires a dataset manifest at
`audit_results/20261024_225535/dataset_manifest.csv` (see the `MANIFEST`
constant in that file); without it the harness cannot run. `--mode trial`
selects a small fixed trial subset, `--mode full` runs the whole manifest.
The manifest uses repository-relative paths (`dataset/malicious/...`), contains
no local absolute paths, and is only ~175 KB, so it can safely be committed
alongside the repository.

---

## 5. Reproducibility notes

- **Benchmark:** 1,073 files (565 malicious, 508 benign). Under `v2_default`
  the 565 malicious files split into **503 MALICIOUS + 62 UNRESOLVED + 0 CLEAN**
  (503 + 62 + 0 = 565; no file is released), and the 508 benign files produce
  **0 MALICIOUS** alarms (412 CLEAN + 96 UNRESOLVED). The 62 UNRESOLVED
  malicious files are fully analysed rather than skipped: 11 residual
  base-engine misses, 50 reference-only `pydoc` samples, and `malicious12.pkl`
  (UNRESOLVED because `builtins.__import__` is now summarized).
- **Held-out suite:** 231 files (77 attacks + 77 reference-only controls + 77
  benign-call controls). `v2_default` flags 41/77 attacks and releases 0/77;
  it flags 16/77 reference-only controls as MALICIOUS — a deliberate
  fail-closed trade-off discussed in the paper.
- **Determinism:** no sample is executed; all results are produced by static
  analysis, so repeated runs are deterministic apart from wall-clock timings.
- **Provenance:** the evaluation harness and the erratum record for the
  original submission are part of this repository's history.

---

## 6. Citation

If you use this code, please cite the manuscript:

```bibtex
@article{deeppicklescan2026,
  title   = {Semantic Static Detection of Malicious Pickle Model Files with DeepPickleScan},
  author  = {<authors>},
  journal = {Discover Computing},
  year    = {2026}
}
```

---

## 7. License

This repository is released for research and review purposes. See the
repository owner for licensing terms.
