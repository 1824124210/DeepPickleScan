import os
import glob
import pickletools
import pandas as pd
from core.vm import VirtualMachine

# 配置路径 - 请根据你的实际目录结构确认
MALICIOUS_DIR = "dataset/malicious"
BENIGN_DIR = "dataset/benign"

def get_ops(data):
    """使用 pickletools 将二进制流转换为指令序列"""
    ops = []
    try:
        for op, arg, pos in pickletools.genops(data):
            ops.append({'name': op.name, 'arg': arg})
    except:
        pass
    return ops

# def evaluate(use_kb, use_taint):
#     # 获取所有样本
#     malicious_files = glob.glob(os.path.join(MALICIOUS_DIR, "*.pkl"))
#     benign_files = glob.glob(os.path.join(BENIGN_DIR, "*.pkl"))
def evaluate(use_kb, use_taint):
    # 获取所有样本 (支持多种后缀)
    malicious_files = []
    benign_files = []
    for ext in ["*.pkl", "*.pth", "*.bin", "*.pt"]:
        malicious_files.extend(glob.glob(os.path.join(MALICIOUS_DIR, ext)))
        benign_files.extend(glob.glob(os.path.join(BENIGN_DIR, ext)))

    
    if not malicious_files:
        print(f"[!] 警告: 在 {MALICIOUS_DIR} 未找到恶意样本")
    
    tp, fp, tn, fn = 0, 0, 0, 0
    
    # 测试恶意样本
    for f in malicious_files:
        with open(f, "rb") as pf:
            data = pf.read()
            ops = get_ops(data)
            vm = VirtualMachine(use_kb=use_kb, use_taint=use_taint)
            res = vm.run(ops)
            if res["is_dangerous"]: tp += 1
            else: fn += 1
            
    # 测试良性样本
    for f in benign_files:
        with open(f, "rb") as pf:
            data = pf.read()
            ops = get_ops(data)
            vm = VirtualMachine(use_kb=use_kb, use_taint=use_taint)
            res = vm.run(ops)
            if res["is_dangerous"]: fp += 1
            else: tn += 1
            
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0
    f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0
    
    return precision * 100, recall * 100, f1 * 100

if __name__ == "__main__":
    print("=== 开始 CCF-B 级消融实验 (Ablation Study) ===")
    data = []
    
    # 1. 完整系统 (Full System)
    p, r, f = evaluate(use_kb=True, use_taint=True)
    data.append(["Full System (Ours)", p, r, f])
    print(f"[+] Full System: Prec={p:.2f}%, Recall={r:.2f}%, F1={f:.2f}%")
    
    # 2. 无知识库 (测试对 pydoc 等反射攻击的识别能力)
    p, r, f = evaluate(use_kb=False, use_taint=True)
    data.append(["w/o KnowledgeBase", p, r, f])
    print(f"[+] w/o KB: Prec={p:.2f}%, Recall={r:.2f}%, F1={f:.2f}%")
    
    # 3. 无污点分析 (测试对良性样本的误报控制能力)
    p, r, f = evaluate(use_kb=True, use_taint=False)
    data.append(["w/o TaintAnalysis", p, r, f])
    print(f"[+] w/o Taint: Prec={p:.2f}%, Recall={r:.2f}%, F1={f:.2f}%")
    
    # 保存结果
    df = pd.DataFrame(data, columns=["Configuration", "Precision", "Recall", "F1-Score"])
    df.to_csv("ablation_study_results.csv", index=False)
    print("\n[✅] 消融实验完成！结果已保存至 ablation_study_results.csv")
