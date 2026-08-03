# DeepPickleScan 🛡️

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
