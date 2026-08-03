import os
import requests
import hashlib

# 1. 在这里填入你刚才获取的 API Key
API_KEY = '8331d602e51ed1a09c9379f394a422380df11ec7e26cda8b24b661366c947a99'

def get_file_sha256(file_path):
    """计算文件的 SHA-256 哈希值"""
    sha256_hash = hashlib.sha256()
    with open(file_path, "rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()

def check_vt(file_hash):
    """通过 API 查询哈希值"""
    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    headers = {
        "accept": "application/json",
        "x-apikey": API_KEY
    }
    
    response = requests.get(url, headers=headers)
    
    if response.status_code == 200:
        result = response.json()
        stats = result['data']['attributes']['last_analysis_stats']
        print(f"查询成功！检测结果：")
        print(f"恶意 (Malicious): {stats['malicious']}")
        print(f"可疑 (Suspicious): {stats['suspicious']}")
        print(f"未检出 (Harmless/Undetected): {stats['harmless'] + stats['undetected']}")
    elif response.status_code == 404:
        print("VT 数据库中没有这个文件的记录（该文件从未被上传过）。")
    else:
        print(f"查询出错，状态码：{response.status_code}")

# 2. 修改这里，指向你电脑里的一个测试样本路径
file_to_check =os.path.expanduser( '~/research/experiments/DeepPickleScan/dataset/malicious/fickling_batch_rce_11.pth')
file_hash = get_file_sha256(file_to_check)
print(f"文件哈希: {file_hash}")
check_vt(file_hash)
