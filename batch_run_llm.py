# batch_run_llm.py
# 作用：批量对多个样本执行 ASM → SSIR → DeepSeek 分析
# 用法：python batch_run_llm.py

import json
import os
import re
import time
import csv
from openai import OpenAI

from core.vm import VirtualMachine
from test_ssir import load_smart_content, parse_ops
from generate_ssir import generate_ssir


# ================= 配置区 =================
DEEPSEEK_API_KEY = os.getenv("DEEPSEEK_API_KEY")
if not DEEPSEEK_API_KEY:
    raise ValueError("请先在终端设置 DEEPSEEK_API_KEY 环境变量！")
MODEL_NAME = "deepseek-v4-flash"

# 测试样本列表（阶段4预实验之前，先用这5个探针样本跑通）
SAMPLE_LIST = [
    "dataset/malicious/evasion_pydoc.pth",
    "dataset/malicious/evasion_pydoc_0.pkl",
    "dataset/malicious/fickling_batch_rce_4.pth",
    "dataset/benign/batch1_pytorch_model.bin",
    "dataset/benign/benign0_v0.pkl",
]

OUTPUT_DIR = "llm_outputs"
# ==========================================


def extract_json(raw_text):
    """从 LLM 返回中尽力提取 JSON"""
    if not raw_text:
        return None

    try:
        return json.loads(raw_text)
    except Exception:
        pass

    m = re.search(r"```json\s*(.*?)\s*```", raw_text, re.DOTALL)
    if m:
        try:
            return json.loads(m.group(1))
        except Exception:
            pass

    start = raw_text.find("{")
    end = raw_text.rfind("}")
    if start != -1 and end != -1 and end > start:
        try:
            return json.loads(raw_text[start:end + 1])
        except Exception:
            pass

    return None


def build_prompt(ssir):
    """构造零样本 Prompt"""
    ssir_str = json.dumps(ssir, indent=2, ensure_ascii=False)

    prompt = f"""你是一名AI供应链安全分析专家。

我截获了一段针对深度学习模型反序列化加载过程的静态分析结果。
下面是从抽象栈机（ASM）执行轨迹中提取的结构化语义中间表示（SSIR）：

{ssir_str}

请根据以上语义信息，完成以下任务：

1. 威胁定级：判断该文件属于以下哪一类：
   - 高危 RCE
   - 中危可疑加载
   - 低危异常
   - 安全

2. 语义与意图解释：
   - 说明该文件的反序列化行为是否包含恶意意图；
   - 如果存在混淆或逃逸手法，请指出具体技术；
   - 描述攻击者试图达到的目的。

3. 判断置信度（0-100%）

请严格按以下 JSON 格式输出，不要输出任何多余文字：
{{
  "threat_level": "高危 RCE",
  "explanation": "详细的语义与意图解释",
  "confidence": 95
}}
"""
    return prompt


def process_one_sample(file_path, client):
    """处理单个样本，返回结果字典"""
    print(f"\n{'='*60}")
    print(f"[*] 正在处理: {file_path}")
    print(f"{'='*60}")

    # 1. 加载字节
    data = load_smart_content(file_path)
    if data is None:
        print("[-] 文件加载失败，跳过")
        return None

    # 2-4. 解析与运行 ASM
    try:
        ops = parse_ops(data)

        vm = VirtualMachine(use_kb=True, use_taint=True)
        result = vm.run(ops)

        ssir = generate_ssir(result)
        print(f"[*] SSIR 已生成，规则引擎判定: {'恶意' if ssir['final_detection']['is_dangerous'] else '安全'}")

    except Exception as e:
        print(f"[*] 捕获到解析崩溃: {e}")

        # 构造“异常场景 SSIR”，保持与正常 SSIR 相同的字段结构
        ssir = {
            "opcode_summary": [],
            "critical_stack_trace": [],
            "taint_path": [],
            "final_detection": {
                "is_dangerous": False,
                "sink": "解析器崩溃",
                "detail": "原生解析器异常阻断，无法提取指令级特征"
            },
            "crash_log": str(e),
            "analysis_hint": "官方解析器在处理该样本时发生崩溃。请结合崩溃日志，判断这更可能是攻击者构造的解析器差异对抗，还是正常的二进制容器/非标准编码导致的工具兼容性问题。"
        }

    
    # 5. 构造 Prompt 并调用 DeepSeek
    prompt = build_prompt(ssir)

    try:
        response = client.chat.completions.create(
            model=MODEL_NAME,
            messages=[
                {"role": "system", "content": "你是专业的恶意代码安全分析助手。请严格以 JSON 格式输出，不要添加任何多余说明。"},
                {"role": "user", "content": prompt},
            ],
            temperature=0.1,
            response_format={"type": "json_object"},
        )
        reply = response.choices[0].message.content
    except Exception as e:
        print(f"[-] DeepSeek 调用失败: {e}")
        return None

    # 6. 解析 LLM 返回
    parsed = extract_json(reply)

    if parsed is None:
        print("⚠️ JSON 解析失败，保留原始输出")
        parsed = {"raw": reply}

    # 7. 构建记录
    record = {
        "file_path": file_path,
        "rule_is_dangerous": ssir["final_detection"]["is_dangerous"],
        "rule_sink": ssir["final_detection"]["sink"],
        "llm_threat_level": parsed.get("threat_level", "解析失败"),
        "llm_confidence": parsed.get("confidence", None),
        "llm_explanation": parsed.get("explanation", parsed.get("raw", "")),
    }

    return record


def main():
    # 创建输出目录
    os.makedirs(OUTPUT_DIR, exist_ok=True)

    # 初始化 OpenAI 客户端
    client = OpenAI(
        api_key=DEEPSEEK_API_KEY,
        base_url="https://api.deepseek.com"
    )

    # 保存所有记录
    all_records = []

    for i, sample_path in enumerate(SAMPLE_LIST):
        record = process_one_sample(sample_path, client)

        if record:
            all_records.append(record)

            # 单个样本的结果存 JSON
            basename = os.path.basename(sample_path).replace(".", "_")
            single_output = os.path.join(OUTPUT_DIR, f"{basename}_result.json")
            with open(single_output, "w", encoding="utf-8") as f:
                json.dump(record, f, indent=2, ensure_ascii=False)

        # 避免 API 限流
        if i < len(SAMPLE_LIST) - 1:
            time.sleep(1)

    # 8. 保存汇总 CSV
    csv_path = os.path.join(OUTPUT_DIR, "summary.csv")
    with open(csv_path, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        writer.writerow(["文件", "规则判定", "规则Sink", "LLM威胁定级", "LLM置信度", "LLM解释摘要"])

        for r in all_records:
            explanation = r["llm_explanation"]
            if len(explanation) > 80:
                explanation = explanation[:80] + "..."
            writer.writerow([
                r["file_path"],
                "恶意" if r["rule_is_dangerous"] else "安全",
                r["rule_sink"],
                r["llm_threat_level"],
                r["llm_confidence"],
                explanation,
            ])

    # 9. 打印汇总
    print(f"\n{'='*60}")
    print(f"批量处理完成，共 {len(SAMPLE_LIST)} 个样本，成功 {len(all_records)} 个")
    print(f"结果保存在: {OUTPUT_DIR}/")
    print(f"汇总表: {csv_path}")
    print(f"{'='*60}")

    for r in all_records:
        print(f"\n📄 {r['file_path']}")
        print(f"   规则: {'恶意' if r['rule_is_dangerous'] else '安全'} | LLM: {r['llm_threat_level']} | 置信度: {r['llm_confidence']}")


if __name__ == "__main__":
    main()