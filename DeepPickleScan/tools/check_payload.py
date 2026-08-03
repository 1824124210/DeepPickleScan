import pickletools
import sys

def analyze_pickle(file_path):
    print(f"正在安全反汇编: {file_path}")
    print("-" * 50)
    try:
        # 以二进制只读模式打开文件
        with open(file_path, 'rb') as f:
            data = f.read()
            
            # pickletools.dis 会把字节码翻译成人类可读的指令
            pickletools.dis(data)
            
    except Exception as e:
        print(f"解析出错: {e}")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("用法: python check_payload.py <你的恶意样本文件路径>")
    else:
        analyze_pickle(sys.argv[1])
