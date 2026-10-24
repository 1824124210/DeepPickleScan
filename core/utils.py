# core/utils.py
import math

def calculate_entropy(data):
    """
    计算二进制数据的信息熵 (Shannon Entropy)
    公式: H(x) = -sum(p(x) * log2(p(x)))
    
    用途：
    - 正常 Pickle 指令通常有规律，熵值较低。
    - 混淆后的 Payload (如 Base64 或 加密数据) 随机性强，熵值较高。
    这是区分“明文攻击”和“混淆攻击”的科学依据。
    """
    if not data:
        return 0
    
    # 统计每个字节出现的频率
    frequency = {}
    for byte in data:
        frequency[byte] = frequency.get(byte, 0) + 1
    
    # 计算熵
    entropy = 0
    total_len = len(data)
    for count in frequency.values():
        p_x = count / total_len
        entropy -= p_x * math.log2(p_x)
        
    return entropy
