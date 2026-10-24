# run_llm.py
# 作用：将 SSIR 发送给 DeepSeek 进行语义分析与威胁定级
# 用法：python run_llm.py

import json
import os
import re
from openai import OpenAI

from core.vm import VirtualMachine
from test_ssir import load_smart_content, parse_ops
from generate_ssir import generate_ssir


# ================= 配置区 =================
DEEPSEEK_API_KEY = os.getenv("DEEPSEEK_API_KEY")
if not DEEPSEEK_API_KEY:
    raise ValueError("请先在终端设置 DEEPSEEK_API_KEY 环境变量！")
SAMPLE_PATH = "dataset/malicious/evasion_pydoc_0.pkl"
MODEL_NAME = "deepseek-v4-flash"
# ==========================================


def extract_json(raw_text):
    """从 LLM 返回中尽力提取 JSON，兼容各种格式漂移"""
    if not raw_text:
        return None

    # 先尝试直接解析
    try:
        return json.loads(raw_text)
    except Exception:
        pass

    # 尝试提取 ```json ... ``` 代码块
    m = re.search(r"```json\s*(.*?)\s*```", raw_text, re.DOTALL)
    if m:
        try:
            return json.loads(m.group(1))
        except Exception:
            pass

    # 尝试提取第一个 { 到最后一个 } 之间的内容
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


def main():
    # 1. 加载并解析样本
    print(f"[*] 正在处理: {SAMPLE_PATH}")
    data = load_smart_content(SAMPLE_PATH)
    if data is None:
        print("[-] 文件加载失败")
        return

    ops = parse_ops(data)

    # 2. 运行 ASM
    vm = VirtualMachine(use_kb=True, use_taint=True)
    result = vm.run(ops)

    # 3. 生成 SSIR
    ssir = generate_ssir(result)
    print("[*] SSIR 已生成")

    # 4. 构造 Prompt
    prompt = build_prompt(ssir)

    # 5. 调用 DeepSeek
    client = OpenAI(
        api_key=DEEPSEEK_API_KEY,
        base_url="https://api.deepseek.com"
    )

    print("[*] 正在调用 DeepSeek...")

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
        return

    # 6. 保存原始返回
    raw_output_path = "llm_raw_result.txt"
    with open(raw_output_path, "w", encoding="utf-8") as f:
        f.write(reply)
    print(f"[*] 原始返回已保存至 {raw_output_path}")

    # 7. 解析 JSON
    parsed = extract_json(reply)

    if parsed:
        print("\n=== DeepSeek 返回结果（已解析）===\n")
        print(json.dumps(parsed, indent=2, ensure_ascii=False))

        parsed_output_path = "llm_result.json"
        with open(parsed_output_path, "w", encoding="utf-8") as f:
            json.dump(parsed, f, indent=2, ensure_ascii=False)
        print(f"\n[*] 解析结果已保存至 {parsed_output_path}")
    else:
        print("\n⚠️ JSON 解析失败，保留原始输出：\n")
        print(reply)


if __name__ == "__main__":
    main()