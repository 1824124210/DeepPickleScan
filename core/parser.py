import pickletools
import zipfile
import io
import os
from .utils import calculate_entropy

class PickleParser:
    """
    DeepPickleScan 的核心解析引擎。
    兼容模式：支持文件路径 (str) 和 内存文件对象 (io.BytesIO / file-like)。
    """
    def __init__(self, file_or_data):
        # 这里的 file_or_data 可能是路径字符串，也可能是 io.BytesIO
        self.input_source = file_or_data
        self.ops = [] 
        self.entropy = 0.0
        self.parse_status = "unknown"
        self.parse_error = None
        self.stop_offset = None
        self.trailing_len = 0
        self.op_count = 0

    def _read_bytes(self):
        """
        智能读取字节流：
        1. 如果是内存对象 (BytesIO)，直接读取。
        2. 如果是文件路径 (str)，处理 Zip 或普通文件。
        """
        # Case 1: 内存对象 (Run from evaluation script)
        if hasattr(self.input_source, 'read'):
            self.input_source.seek(0) # 确保指针在开头
            return self.input_source.read()

        # Case 2: 文件路径字符串 (Run from main.py)
        file_path = str(self.input_source)
        if not os.path.exists(file_path):
            return None

        try:
            # 尝试作为 Zip 读取 (PyTorch format)
            if zipfile.is_zipfile(file_path):
                with zipfile.ZipFile(file_path, 'r') as z:
                    # 优先找 data.pkl 或 archive/data.pkl
                    # 如果找不到标准名，找任意 .pkl
                    for name in z.namelist():
                        if name.endswith('.pkl') or 'data' in name:
                            return z.read(name)
            
            # 作为普通文件读取
            with open(file_path, 'rb') as f:
                return f.read()
                
        except Exception as e:
            # print(f"[-] 读取文件错误: {e}")
            return None

    def parse(self):
        """
        核心功能：将二进制流转换为指令列表 (Opcode List)
        """
        content = self._read_bytes()
        
        # 如果读取失败（比如空文件），返回 False
        if not content:
            self.parse_status = "invalid"
            self.parse_error = "empty_content"
            return False

        self.entropy = calculate_entropy(content)
        self.ops = []
        
        try:
            # pickletools.genops 解析字节流
            for opcode, arg, pos in pickletools.genops(content):
                self.ops.append({
                    'name': opcode.name,
                    'code': opcode.code,
                    'arg': arg,
                    'pos': pos
                })
            self.op_count = len(self.ops)
            stops = [op['pos'] for op in self.ops if op['name'] == 'STOP']
            if stops:
                self.stop_offset = stops[0]
                self.trailing_len = max(0, len(content) - (self.stop_offset + 1))
                self.parse_status = "ok"
            else:
                self.parse_status = "no_stop"
                self.trailing_len = 0
            return True
        except Exception as e:
            self.parse_status = "invalid"
            self.parse_error = repr(e)
            return False

    def print_ops(self, limit=20):
        try:
            name = self.input_source if isinstance(self.input_source, str) else "MemoryObject"
        except:
            name = "Unknown"
            
        print(f"\n--- [Opcode Dump: {name}] ---")
        for i, op in enumerate(self.ops):
            if i >= limit:
                print(f"... (还有 {len(self.ops) - limit} 条指令，已省略) ...")
                break
            print(f"[{i}] {op['name']} -> {op['arg']}")
        print("--------------------------------------------------\n")
