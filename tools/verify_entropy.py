import os
import math
import matplotlib.pyplot as plt
import seaborn as sns
import numpy as np

# ================= 路径配置 (相对于 tools 目录) =================
# 这里的路径指向上一级的 dataset 目录
BENIGN_FOLDER = "../dataset/benign"
MALICIOUS_FOLDER = "../dataset/malicious"
OUTPUT_IMAGE = "../Figure_Entropy_Verification.png"  # 图片保存在根目录
# =============================================================

def calculate_entropy(file_path):
    """计算文件的香农熵 (Shannon Entropy)"""
    try:
        with open(file_path, 'rb') as f:
            data = f.read()
        
        if not data:
            return 0
            
        # 统计字节频率
        total_len = len(data)
        counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
        
        # 计算熵公式: -sum(p * log2(p))
        entropy = 0
        for count in counts:
            if count > 0:
                p = count / total_len
                entropy -= p * math.log2(p)
                
        return entropy
    except Exception as e:
        # print(f"⚠️ 读取失败: {file_path}") 
        return None

def collect_data(folder_path, label):
    entropies = []
    print(f"🔍 正在扫描 {label} 样本...")
    
    if not os.path.exists(folder_path):
        print(f"❌ 找不到路径: {os.path.abspath(folder_path)}")
        return []

    count = 0
    for root, _, files in os.walk(folder_path):
        for file in files:
            # 扫描目录下所有文件
            full_path = os.path.join(root, file)
            ent = calculate_entropy(full_path)
            if ent is not None:
                entropies.append(ent)
                count += 1
    
    print(f"✅ {label}: 成功计算 {count} 个文件的熵值")
    return entropies

# --- 主程序 ---
if __name__ == "__main__":
    print("=== 开始验证香农熵特征有效性 ===")
    
    # 设置绘图风格
    sns.set_theme(style="whitegrid")
    
    # 采集数据
    benign_data = collect_data(BENIGN_FOLDER, "Benign (良性)")
    malicious_data = collect_data(MALICIOUS_FOLDER, "Malicious (恶意)")

    if not benign_data or not malicious_data:
        print("\n❌ 错误: 数据集为空或路径错误，无法绘图。")
        print(f"请检查目录是否存在: \n  {os.path.abspath(BENIGN_FOLDER)}\n  {os.path.abspath(MALICIOUS_FOLDER)}")
    else:
        # --- 绘图 ---
        plt.figure(figsize=(10, 6))
        
        # 画直方图 + 密度曲线 (KDE)
        # alpha=0.5 让重叠部分可见
        sns.histplot(benign_data, color="green", label="Benign Models", kde=True, stat="density", element="step", alpha=0.5)
        sns.histplot(malicious_data, color="red", label="Malicious Models", kde=True, stat="density", element="step", alpha=0.5)
        
        plt.title("Feature Verification: Shannon Entropy Distribution", fontsize=14, fontweight='bold')
        plt.xlabel("Entropy Value (0 = Orderly, 8 = Random)", fontsize=12)
        plt.ylabel("Density", fontsize=12)
        plt.legend()
        
        # 保存图片
        plt.savefig(OUTPUT_IMAGE, dpi=300, bbox_inches='tight')
        print(f"\n📊 验证图表已生成: {os.path.abspath(OUTPUT_IMAGE)}")
        
        # 简单的统计对比
        b_mean = np.mean(benign_data)
        m_mean = np.mean(malicious_data)
        print("-" * 50)
        print(f"良性样本平均熵值: {b_mean:.4f}")
        print(f"恶意样本平均熵值: {m_mean:.4f}")
        print("-" * 50)
        
        if abs(b_mean - m_mean) < 0.5:
             print("❌ 结论: 两者均值非常接近，特征区分度低 (建议删除)。")
        else:
             print("✅ 结论: 两者有一定差异，请查看图片确认重叠程度。")
