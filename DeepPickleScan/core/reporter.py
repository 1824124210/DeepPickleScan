"""
[模块名称]: DeepPickleScan 实验报告生成器 (Reporter)
[功能描述]: 
    负责收集扫描过程中的所有关键指标（如检测结果、攻击类型、文件熵值、耗时等），
    并将其标准化输出为 CSV 格式文件。
[科研用途]: 
    这个模块是论文 "Evaluation (实验评估)" 章节的数据来源。
    生成的 CSV 文件可以直接导入 Excel 制作图表，用于证明工具的有效性和效率。
"""

import csv
import time
import os

class Reporter:
    """
    报告生成器类 (V1.3)
    """
    def __init__(self, output_file="scan_report.csv"):
        self.output_file = output_file
        self.records = [] # 内存缓冲区，暂存所有扫描结果
        
        # 【定义表头】这些列对应论文中的关键指标：
        # Timestamp: 实验时间
        # Filename: 样本名称
        # Is_Dangerous: 检测结果 (YES/NO) -> 计算检出率 (Recall)
        # Sink: 触发警报的函数 (如 exec, system) -> 攻击类型分类
        # Risk_Detail: 详细参数 (Payload)
        # Entropy: 信息熵 -> 区分明文攻击与混淆攻击 (Maldet 方法论)
        # Duration(s): 扫描耗时 -> 证明工具的性能 (Performance)
        self.headers = ["Timestamp", "Filename", "Is_Dangerous", "Sink", "Risk_Detail", "Entropy", "Duration(s)"]

    def add_record(self, file_path, is_dangerous, sink_info, detail, duration, entropy):
        """
        添加一条扫描记录到缓冲区
        
        参数:
            file_path: 被扫描文件的路径
            is_dangerous: True/False，是否发现威胁
            sink_info: 危险函数名 (如 'os.system')
            detail: 具体的参数片段 (如 'rm -rf /')
            duration: 扫描该文件消耗的秒数
            entropy: 文件的信息熵值 (Float)
        """
        # 构造字典，确保数据与表头一一对应
        record = {
            "Timestamp": time.strftime("%Y-%m-%d %H:%M:%S"), # 当前时间
            "Filename": os.path.basename(file_path),         # 只保留文件名，去掉冗长路径
            "Is_Dangerous": "YES" if is_dangerous else "NO", # 转为易读字符串
            "Sink": sink_info if sink_info else "N/A",       # 如果安全，Sink 为 N/A
            "Risk_Detail": detail if detail else "Safe",     # 如果安全，详情为 Safe
            "Entropy": f"{entropy:.4f}",                     # 保留4位小数，用于精确对比
            "Duration(s)": f"{duration:.4f}"                 # 保留4位小数，展示微秒级差异
        }
        self.records.append(record)

    def save(self):
        """
        将缓冲区的数据写入硬盘 (CSV文件)
        通常在所有文件扫描结束后调用一次。
        """
        try:
            # 打开文件，模式为 'w' (覆盖写入)，编码 utf-8 防止中文乱码
            with open(self.output_file, 'w', newline='', encoding='utf-8') as f:
                writer = csv.DictWriter(f, fieldnames=self.headers)
                
                # 1. 写入表头 (Header)
                writer.writeheader()
                
                # 2. 写入所有数据行 (Rows)
                writer.writerows(self.records)
                
            print(f"\n[+] 实验数据已保存至: {os.path.abspath(self.output_file)}")
            print("[+] 你可以直接用 Excel 打开该文件进行图表制作。")
            
        except Exception as e:
            print(f"[-] 报告写入失败: {e}")
            print("    请检查文件是否被其他程序占用 (如 Excel)。")
