import os
import shutil
import pandas as pd
# [新增] 强制在代码里设置镜像，防止翻页时丢失上下文
os.environ["HF_ENDPOINT"] = "https://hf-mirror.com"

from huggingface_hub import HfApi, hf_hub_download
from huggingface_hub.utils import EntryNotFoundError, RepositoryNotFoundError, GatedRepoError

# ================= 配置区域 =================
SAVE_DIR = "dataset/benign/real_hf"
TARGET_COUNT = 100 
MAX_SIZE = 500 * 1024 * 1024  # 500MB
# ===========================================

def crawl_huggingface():
    if not os.path.exists(SAVE_DIR):
        os.makedirs(SAVE_DIR)
    
    api = HfApi()
    print("[*] 正在连接 Hugging Face (镜像站) 获取模型列表...")
    
    try:
        models = api.list_models(
            filter="pytorch",
            sort="downloads",
            direction=-1,
            limit=2000 
        )
    except Exception as e:
        print(f"[!] 连接列表失败，请检查网络或重试: {e}")
        return

    # [新增] 统计目录下已有的文件数量，作为进度参考
    existing_files = [f for f in os.listdir(SAVE_DIR) if f.endswith('.bin') or f.endswith('.pth')]
    downloaded_count = len(existing_files)
    records = []
    
    print(f"[*] 当前已有样本: {downloaded_count} 个")
    print(f"[*] 开始补充下载 (目标总数: {TARGET_COUNT} 个)...")
    print("-" * 50)

    for model in models:
        if downloaded_count >= TARGET_COUNT:
            print(f"[OK] 目标达成！已收集 {downloaded_count} 个样本。")
            break
            
        model_id = model.modelId
        
        # 预先构建文件名，用于检查是否存在
        # 既然我们优先找bin，其次找pth，这里只能做一个模糊预判或者先不判断
        # 为了准确，我们还是得先获取 info，但在获取 info 前，如果能简单判断一下就好了
        # 算了，稳妥起见，还是走流程，但在下载前判断 final_path
        
        target_filename = "pytorch_model.bin" # 默认目标
        
        try:
            # [新增] 快速检查：如果本地已经有这个 ID 开头的文件，直接跳过
            # 这样避免了每次都去请求 api.model_info，大大减少网络请求，防止报错
            safe_prefix = model_id.replace("/", "_")
            is_exist = False
            for f in os.listdir(SAVE_DIR):
                if f.startswith(safe_prefix) and (f.endswith('.bin') or f.endswith('.pth')):
                    # print(f"[跳过] 已存在: {model_id}")
                    is_exist = True
                    break
            
            if is_exist:
                # 虽然跳过了下载，但为了清单完整，还是可以计数（如果需要重新生成csv的话）
                # 这里我们假设只要文件在就行
                continue

            # --- 下面是正常的联网流程 ---
            
            # 1. 获取元数据
            try:
                model_info = api.model_info(model_id, files_metadata=True)
            except Exception:
                continue # 网络报错直接跳下一个

            # 2. 寻找目标文件
            target_file = None
            for sibling in model_info.siblings:
                if sibling.rfilename == target_filename:
                    target_file = sibling
                    break
            
            if not target_file:
                for sibling in model_info.siblings:
                    if sibling.rfilename.endswith(".pth"):
                        target_file = sibling
                        target_filename = sibling.rfilename
                        break
            
            if not target_file: continue
            
            # 3. 检查大小
            file_size = getattr(target_file, 'size', None)
            if file_size is None or file_size > MAX_SIZE: continue

            print(f"[{downloaded_count+1}/{TARGET_COUNT}] 下载中: {model_id} ({file_size/1024/1024:.1f} MB)...")
            
            # 4. 下载
            cached_path = hf_hub_download(
                repo_id=model_id,
                filename=target_filename,
                local_dir=None, 
                resume_download=True # [新增] 支持断点续传
            )
            
            # 5. 移动
            safe_name = model_id.replace("/", "_") + "_" + os.path.basename(target_filename)
            final_path = os.path.join(SAVE_DIR, safe_name)
            shutil.copy(cached_path, final_path)

            downloaded_count += 1
            records.append({"Model_ID": model_id, "Filename": safe_name})
            
        except Exception as e:
            print(f"[!] 暂时跳过 {model_id}: {e}")
            continue

    # 简单的日志追加
    if records:
        df = pd.DataFrame(records)
        log_path = "dataset_real_hf_log.csv"
        # 如果文件存在，追加写入；不存在则新建
        mode = 'a' if os.path.exists(log_path) else 'w'
        header = not os.path.exists(log_path)
        df.to_csv(log_path, mode=mode, header=header, index=False)
        
    print("-" * 50)
    print(f"本次运行结束，当前样本总数: {downloaded_count}")

if __name__ == "__main__":
    crawl_huggingface()
