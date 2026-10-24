import os
import random
import shutil

# 1. 初始化配置
random.seed(2026) 
SOURCE_DIR = "./dataset" 
TARGET_DIR = "./mini_dataset_anonymous"

# 定义抽样配额分配
SAMPLING_PLAN = {
    'malicious/generated_samples': ('Malicious/Targeted_RCE', 10, False),
    'malicious': ('Malicious/Adversarial_Evasion', 10, False),
    'benign/real_hf': ('Benign/Real_World_HF', 15, True), # 开启 100MB 限制
    'benign/simulated_samples': ('Benign/Synthetic_Obfuscated', 15, False)
}

def create_mini_dataset():
    if os.path.exists(TARGET_DIR):
        shutil.rmtree(TARGET_DIR)
    os.makedirs(TARGET_DIR)

    print(f"[*] Starting anonymous mini-dataset generation...")

    for src_rel_path, (label, quota, limit_size) in SAMPLING_PLAN.items():
        full_src_path = os.path.join(SOURCE_DIR, src_rel_path)
        dest_path = os.path.join(TARGET_DIR, label)
        os.makedirs(dest_path, exist_ok=True)

        if not os.path.exists(full_src_path):
            continue

        # 仅获取当前目录下的文件，不递归子目录
        all_files = [f for f in os.listdir(full_src_path) if os.path.isfile(os.path.join(full_src_path, f))]
        
        if limit_size:
            # 修改点：将限制放大到 100MB，确保能抽到真实模型
            valid_pool = [f for f in all_files if os.path.getsize(os.path.join(full_src_path, f)) / (1024*1024) < 100]
            all_files = valid_pool

        sample_count = min(len(all_files), quota)
        selected_files = random.sample(all_files, sample_count)

        for f in selected_files:
            shutil.copy2(os.path.join(full_src_path, f), os.path.join(dest_path, f))
        
        print(f"[+] Sampled {sample_count} files for: {label}")

    generate_readme()

def generate_readme():
    readme_content = "README for Reviewers - Mini-dataset for Verification\n\nGenerated via fixed seed 2026 for double-blind review."
    with open(os.path.join(TARGET_DIR, "README_Reviewer.txt"), "w") as f:
        f.write(readme_content)
    print(f"\n[OK] Mini-dataset is ready!")

if __name__ == "__main__":
    create_mini_dataset()
