import os
# 依然使用镜像
os.environ["HF_ENDPOINT"] = "https://hf-mirror.com"
from huggingface_hub import hf_hub_download

BENIGN_DIR = "../supply_chain_attack/benign_samples"
os.makedirs(BENIGN_DIR, exist_ok=True)

# 【硬编码列表】这里是 30+ 个真实存在的、不同的、小型的 PyTorch 模型
# 来源覆盖了不同的架构 (BERT, GPT2, T5, RoBERTa) 和不同的上传者
REAL_MODELS = [
    # --- Google / Official ---
    ("google/bert_uncased_L-2_H-128_A-2", "pytorch_model.bin"),
    ("google/bert_uncased_L-4_H-256_A-4", "pytorch_model.bin"),
    ("google/bert_uncased_L-4_H-512_A-4", "pytorch_model.bin"),
    
    # --- Prajjwal (著名的微型 BERT 系列) ---
    ("prajjwal1/bert-tiny", "pytorch_model.bin"),
    ("prajjwal1/bert-mini", "pytorch_model.bin"),
    ("prajjwal1/bert-small", "pytorch_model.bin"),
    ("prajjwal1/bert-medium", "pytorch_model.bin"),
    
    # --- SSHLEIFER (压缩版模型) ---
    ("sshleifer/tiny-gpt2", "pytorch_model.bin"),
    ("sshleifer/tiny-distilbert-base-cased", "pytorch_model.bin"),
    ("sshleifer/tiny-distilbert-base-uncased", "pytorch_model.bin"),
    ("sshleifer/tiny-ctrl", "pytorch_model.bin"),
    ("sshleifer/tiny-mbart", "pytorch_model.bin"),
    
    # --- HF Internal Testing (测试专用极小模型) ---
    ("hf-internal-testing/tiny-random-BertModel", "pytorch_model.bin"),
    ("hf-internal-testing/tiny-random-GPT2Model", "pytorch_model.bin"),
    ("hf-internal-testing/tiny-random-RoFormerModel", "pytorch_model.bin"),
    ("hf-internal-testing/tiny-random-ElectraModel", "pytorch_model.bin"),
    ("hf-internal-testing/tiny-random-ConvBertModel", "pytorch_model.bin"),
    ("hf-internal-testing/tiny-random-DebertaV2Model", "pytorch_model.bin"),
    ("hf-internal-testing/tiny-random-FunnelModel", "pytorch_model.bin"),
    ("hf-internal-testing/tiny-random-LayoutLMModel", "pytorch_model.bin"),
    ("hf-internal-testing/tiny-random-MobileBertModel", "pytorch_model.bin"),
    ("hf-internal-testing/tiny-random-SqueezeBertModel", "pytorch_model.bin"),
    
    # --- 其他社区模型 ---
    ("julien-c/dummy-unknown", "pytorch_model.bin"),
    ("sentence-transformers/all-MiniLM-L6-v2", "pytorch_model.bin"),
    ("sentence-transformers/all-distilroberta-v1", "pytorch_model.bin"),
    ("cross-encoder/ms-marco-TinyBERT-L-2", "pytorch_model.bin"),
    ("cross-encoder/stsb-TinyBERT-L-4", "pytorch_model.bin"),
    ("typeform/distilbert-base-uncased-mnli", "pytorch_model.bin"),
    ("distilbert/distilbert-base-uncased-finetuned-sst-2-english", "pytorch_model.bin"),
    ("albert/albert-base-v2", "pytorch_model.bin"), # 稍大 (40MB左右)
]

def download_real_samples():
    print(f"[*] 启动真实样本下载器 (Hardcoded List)...")
    print(f"[*] 目标：下载 {len(REAL_MODELS)} 个真实唯一的良性模型")
    
    success_count = 0
    
    for i, (repo_id, filename) in enumerate(REAL_MODELS):
        try:
            print(f" -> [{i+1}/{len(REAL_MODELS)}] 下载: {repo_id} ...")
            
            file_path = hf_hub_download(repo_id=repo_id, filename=filename, local_dir=BENIGN_DIR)
            
            # 重命名: 加上索引前缀，保证名字唯一且有序
            new_name = f"real_benign_{i:02d}_{repo_id.replace('/', '_')}.bin"
            new_path = os.path.join(BENIGN_DIR, new_name)
            
            # 如果文件已存在且名字不同，重命名
            if os.path.exists(file_path) and file_path != new_path:
                os.rename(file_path, new_path)
                try: os.rmdir(os.path.dirname(file_path)) 
                except: pass
            
            print(f"    [+] 成功: {new_name}")
            success_count += 1
            
        except Exception as e:
            print(f"    [-] 下载失败 (可能文件不存在或网络问题): {e}")
            
    print(f"\n[+] 任务结束。成功下载 {success_count} 个真实良性样本。")

if __name__ == "__main__":
    download_real_samples()
