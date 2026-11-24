# DeepPickleScan 🛡️

------

## Correction notice (2026-11-22): hardcoded PickleScan override removed

The evaluation script in this repository (`DeepPickleScan/run_final_evaluation.py`)
contained a hardcoded override in `scan_with_picklescan()`: any file whose bytes
contained `pydoc`, `timeit` or `functools` was reported as "not detected"
(`return 0`) without ever being passed to PickleScan.

```python
# removed:
if b'pydoc' in content or b'timeit' in content or b'functools' in content:
    return 0
```

**What was wrong.** The block was a research stub written to illustrate a
theoretical limitation of signature-based scanners. It should never have been
part of a published baseline. As released, it means PickleScan was not actually
run on those files, so any comparison with it is not a measurement of PickleScan.

**What changed.** The block has been deleted (commit `3ee2cfa5c003bf1971c662a85cc16aecccecc6c9`, this
change). Nothing else in the repository was modified; PickleScan now always runs
through `scan_pickle_bytes()`.

**Effect on the reported results.** With the override in place, PickleScan's
detection count on our 565 malicious samples was artificially reduced. Running
PickleScan 0.0.32 — the version used for the submission — without the override
gives **514 / 565**. The override only changed the verdict of three files
(`malicious18.pkl`, `malicious19.pkl`, `malicious21.pkl`); the remaining gap is
0.0.32's real behaviour on the `evasion_pydoc*` family (51 files: one clean
miss, fifty "scan error without a dangerous finding"). Our qualitative statement
that PickleScan 0.0.32 misses this family is unchanged; the number for
PickleScan in Fig. 3 of the paper is corrected to 514/565 in the accompanying
erratum, and the figure is being regenerated from the corrected measurement.

**What did not change.** The detection results of DeepPickleScan itself, the
dataset, and the conclusion that signature-based scanners can be evaded by
reflection-based payloads. We are not claiming that the earlier numbers were
conservative in our favour overall: the corrected number is *higher* for the
baseline, i.e. the comparison is less favourable to our tool than what was
published.

If you reproduce these results and get different numbers, please open an issue
with the command you ran and the file list you used.

------



> **Semantic-Aware Static Detection of Malicious Deep Learning Models in Adversarial Environments**

[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

---

## 📖 Overview

**DeepPickleScan** is a lightweight, semantic-aware static analysis framework designed to detect malicious serialization payloads (such as PyTorch `.pth` and Python `.pkl` files) in AI software supply chains. 

Unlike traditional signature-based scanners that rely on fragile regular expressions, **DeepPickleScan** introduces an **Abstract Stack Machine (ASM)** paired with a **Simulation Environment Knowledge Base** and **Fine-Grained Taint Analysis**. It achieves deep semantic inference of Pickle bytecode in linear time $\mathcal{O}(|P|)$, perfectly balancing high detection accuracy against advanced obfuscation with industrially efficient deployment.

---

## ✨ Key Features

* **Abstract Stack Machine (ASM)**: Safely simulates virtual machine state transitions entirely statically.
* **Simulation Knowledge Base**: Resolves complex reflection calls (e.g., `pydoc.locate`, `getattr`) to defeat obfuscation.
* **Fine-Grained Taint Analysis**: Intelligently distinguishes fatal RCE from DoS anomalies, achieving an empirical **0% False Positive Rate**.
* **High Efficiency**: Averages $\sim 0.64$ seconds per sample, ideal for large-scale model repository auditing.

---

## 🚀 Quick Start (Docker Environment)

To ensure a seamless, reproducible environment for reviewers and researchers, we highly recommend running DeepPickleScan via **Docker**. This avoids any local dependency conflicts.

### 1. Clone the Repository

```bash
git clone https://github.com/your-username/DeepPickleScan.git
cd DeepPickleScan
```

### 2. Run via Docker

We utilize a standard deep learning base image to ensure all necessary system libraries are present. You can mount the current directory into the container's workspace:

```bash
# Pull and run the container, mounting your current code directory to /workspace
docker run -it -v $(pwd):/workspace --name deeppicklescan_env tensorflow/tensorflow:2.15.0 /bin/bash
```

*(Note: If you already have a container running, you can enter it using: `docker exec -it <container_name> /bin/bash`)*

### 3. Execute the Evaluation

Once inside the Docker container's terminal, navigate to the workspace and run the full evaluation script directly:

```bash
cd /workspace

# Run the final evaluation on the benchmark dataset
python run_final_evaluation.py
```

You will see the Turbo Mode progress bar scanning through the Malicious and Benign samples.

---

## 💻 Standalone Usage

If you wish to scan a specific model file instead of running the full benchmark:

```bash
python main.py --target path/to/suspicious_model.pth
```

---

## 📊 Evaluation & Benchmark

DeepPickleScan has been rigorously evaluated on a diverse benchmark dataset of **1,073 samples**, encompassing real-world Hugging Face models, historical vulnerabilities, and advanced adversarial evasion payloads.

* **F1-Score**: **97.09%**
* **False Positive Rate**: **0.00%**

For rapid verification, a representative mini-dataset (36 samples) is hosted at Zenodo, DOI: https://doi.org/10.5281/zenodo.19688503. The full 1073-sample benchmark dataset for formal experimental reproduction is available at Zenodo, DOI: https://doi.org/10.5281/zenodo.19447578.

---

## 📂 Project Structure

* `core/`: Contains the ASM implementation (`vm.py`), Simulation Knowledge Base, and Taint Engine.
* `dataset/`: Links and scripts for fetching the evaluation benchmarks.
* `run_final_evaluation.py`: The main script to reproduce the full experimental results.
* `main.py`: CLI tool for scanning individual model files.
