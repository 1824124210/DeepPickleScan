import os
import pickle
import random
import time
import torch # 引入 torch 以支持生成 Tensor

# ================= 配置 =================
# 输出目录：放在良性数据集下的一个独立子目录
OUTPUT_DIR = "dataset/benign/simulated_samples"
# 需要生成的数量
NUM_SAMPLES = 350 
# =======================================

def ensure_dir(directory):
    if not os.path.exists(directory):
        os.makedirs(directory)
    else:
        print(f"[*] 警告: 输出目录已存在 {OUTPUT_DIR}，新文件将追加进去。")

def generate_random_tensor(shape):
    """生成随机的 PyTorch Tensor"""
    return torch.randn(*shape)

def generate_fake_weights_list(size=100):
    """生成一堆随机浮点数列表"""
    return [random.random() for _ in range(size)]

def create_complex_benign_data(index):
    """
    构造一个复杂的、嵌套的字典结构，高度模仿真实的 PyTorch state_dict。
    关键点：包含 Tensor、List、Dict、Tuple 等混合结构，但不含恶意指令。
    """
    archs = ["ResNet50", "BertBase", "YOLOv5", "GPT-2", "ViT-B/16", "EfficientNet"]
    optimizers = ["Adam", "SGD", "AdamW", "RMSprop"]
    
    # 模拟不同类型的键值对
    data = {
        "meta": {
            "epoch": random.randint(1, 200),
            "arch": random.choice(archs),
            "best_acc": random.uniform(0.75, 0.995),
            "timestamp": time.time(),
            "is_best": random.choice([True, False]),
            "tags": ("production", "v2.1", random.randint(100, 999))
        },
        "optimizer_state": {
            "type": random.choice(optimizers),
            "param_groups": [
                {"lr": 0.001, "betas": (0.9, 0.999), "eps": 1e-08, "weight_decay": 0.01},
                {"lr": 0.0001}
            ]
        },
        # 核心：模拟模型权重字典
        "model_state_dict": {},
        # 混入一些其他结构
        "extra_config": [
            "Created for research evaluation",
            {"nested_list": [1, 2, 3.14]},
            generate_fake_weights_list(10) # 混入一个浮点列表
        ]
    }

    # 随机生成一些层，混合 Tensor 和 List 数据
    num_layers = random.randint(5, 15)
    for i in range(num_layers):
        layer_name = f"features.layer_{i}"
        
        # 50% 概率生成 Tensor (模拟真实权重)
        if random.random() > 0.5:
            # 随机生成不同形状的 Tensor (卷积核或全连接层)
            shape = random.choice([
                (64, 128, 3, 3), (128, 256), (512,), (10, 768)
            ])
            data["model_state_dict"][f"{layer_name}.weight"] = generate_random_tensor(shape)
            data["model_state_dict"][f"{layer_name}.bias"] = generate_random_tensor((shape[0],))
        # 50% 概率生成纯 Python 列表 (模拟其他参数)
        else:
            data["model_state_dict"][f"{layer_name}.running_mean"] = generate_fake_weights_list(64)
            data["model_state_dict"][f"{layer_name}.running_var"] = generate_fake_weights_list(64)

    return data

def main():
    print(f"{'='*40}")
    print(f"  DeepPickleScan - 拟态良性样本生成器")
    print(f"{'='*40}")
    ensure_dir(OUTPUT_DIR)
    print(f"[*] 目标目录: {OUTPUT_DIR}")
    print(f"[*] 计划生成: {NUM_SAMPLES} 个复杂结构样本")
    print("-" * 40)

    start_t = time.time()
    
    # 获取当前目录已有的文件数，用于接续编号
    existing_count = len([f for f in os.listdir(OUTPUT_DIR) if f.startswith("fake_benign_")])
    start_index = existing_count + 1
    end_index = start_index + NUM_SAMPLES

    for i in range(start_index, end_index):
        # 使用 fake_benign_ 前缀，与真实样本区分
        filename = f"fake_benign_complex_{i:04d}.pkl"
        filepath = os.path.join(OUTPUT_DIR, filename)
        
        # 1. 构造数据
        data = create_complex_benign_data(i)
        
        # 2. 保存为 Pickle
        # 随机使用不同的协议版本 (2-5)，增加多样性
        protocol = random.randint(2, pickle.HIGHEST_PROTOCOL)
        with open(filepath, "wb") as f:
            pickle.dump(data, f, protocol=protocol)
        
        # 显示进度条
        progress = (i - start_index + 1)
        if progress % 50 == 0 or progress == NUM_SAMPLES:
             print(f"    [+] 已生成 {progress}/{NUM_SAMPLES} ...")

    duration = time.time() - start_t
    print("-" * 40)
    print(f"[*] 完成！成功生成 {NUM_SAMPLES} 个文件。")
    print(f"[*] 总耗时: {duration:.2f} 秒")
    print(f"[*] 输出路径: {OUTPUT_DIR}")
    print(f"[*] 建议下一步：运行 DeepPickleScan 验证这些样本（预期全报 Safe）。")

if __name__ == "__main__":
    main()
