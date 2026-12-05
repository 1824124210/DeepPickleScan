# REVISION LOG

- 项目：DeepPickleScan
- 记录日期：2026-10-24
- 说明：本文件只记录修改历史，不参与运行，也不进入提交给审稿人的代码包（保持 untracked，未纳入任何 commit）。
- 代码注释原则：源码注释只描述代码行为，不写修改动机或修改历史；修改历史统一记录在本文件。

## 版本基线

| 项 | 值 |
|---|---|
| baseline commit | `46e23234d6e27f6f018ed3dc4e21322c5e2e41de` |
| commit message | `baseline: current confirmed state (with reason_code diagnostics)` |
| 基线内容 | 当前已确认状态（已包含 Stage 2 的 reason_code 诊断记录） |
| 未入库目录 | `.venv/`、`dataset/`、`mini_dataset_anonymous/`、`__pycache__/`、`*.bak`、`*:Zone.Identifier`（见 `.gitignore`） |
| 改前源码备份 | `/tmp/vm.py.orig`、`/tmp/run_final_evaluation.py.orig` |
| 改前 tree | `0ef27409b99c3b82daca10e3985679edf042f880`（仅用于生成 Stage 2 patch） |
| Stage 2 patch | `/home/guiyun/research/experiments/diff_stage2_reason_codes.patch` |

## Stage 2：增加 reason_code 记录与逐样本落盘字段

范围：`core/vm.py`（75 insertions / 3 deletions）、`run_final_evaluation.py`（37 insertions / 7 deletions），合计 112 insertions / 10 deletions。

原则：只增加诊断记录与输出字段，不改变任何判定分支的条件、返回值与控制流。

### core/vm.py

| 文件 | 函数 | 行号 | 改动内容 | 是否影响判定逻辑 |
|---|---|---|---|---|
| core/vm.py | `VirtualMachine.__init__` | 34-35 | `scan_result` 增加 `reason_code`、`unsupported_module`、`unsupported_op` 三个键，初值 `None` | 否 |
| core/vm.py | `VirtualMachine.__init__` | 40-44 | 新增诊断容器 `reason_events`、`unsupported_modules`、`unsupported_opcodes`、`sink_object_pushed` | 否 |
| core/vm.py | `VirtualMachine.run` | 88-91 | `dispatch_table` 未命中时记录 opcode 名称，并记 `UNSUPPORTED_OPCODE` 事件；原 `if handler:` 分支不变，新增的是独立判断 | 否 |
| core/vm.py | `VirtualMachine.run` | 92-96 | 原 `except: pass` 改为 `except:` 内记录 `EXCEPTION`；异常仍被完全吞掉，控制流不变 | 否 |
| core/vm.py | `VirtualMachine.run` | 113 | 循环结束后调用 `_finalize_reason()`，把事件归并为最终 `reason_code` | 否 |
| core/vm.py | `VirtualMachine.handle_stack_global` | 156-159 | KB 命中且属性为 `MockObject` 时，若 `is_dangerous` 则置 `sink_object_pushed` | 否 |
| core/vm.py | `VirtualMachine.handle_stack_global` | 161 | KB 未命中时记录模块名到 `unsupported_modules` | 否 |
| core/vm.py | `VirtualMachine.handle_global` | 178-181 | 同上，GLOBAL 路径的 `sink_object_pushed` 标记 | 否 |
| core/vm.py | `VirtualMachine.handle_global` | 183-184 | 同上，GLOBAL 路径记录未命中模块名 | 否 |
| core/vm.py | `VirtualMachine.handle_reduce` | 190-192 | 栈不足 2 个元素时，在原有 `return` 之前记录 `STACK_UNDERFLOW`；判断条件与 `return` 原样保留 | 否 |
| core/vm.py | `VirtualMachine.handle_reduce` | 231-232 | 命中 sink 但被污点条件拦截时记录 `TAINT_BLOCKED`（新增独立判断，不改变原分支） | 否 |
| core/vm.py | `VirtualMachine.handle_reduce` | 234-235 | 未命中 sink 时记录 `REDUCE_NON_SINK`（新增独立判断） | 否 |
| core/vm.py | 新增方法 | 261-302 | `_VALUE_PRODUCING_OPS`、`_record_reason`、`_record_kb_miss`、`_first_unsupported_op`、`_finalize_reason` | 否 |

`_finalize_reason()` 的归并优先级：`SINK_HIT` > `EXCEPTION` > `STACK_UNDERFLOW` > `REDUCE_NON_SINK` > `TAINT_BLOCKED` > `KB_MISS` > `UNSUPPORTED_OPCODE`。

### run_final_evaluation.py

| 文件 | 函数 | 行号 | 改动内容 | 是否影响判定逻辑 |
|---|---|---|---|---|
| run_final_evaluation.py | 模块级配置 | 29 | 新增 `PER_SAMPLE_CSV = "per_sample_results.csv"` | 否 |
| run_final_evaluation.py | `scan_with_ours` | 36 | 新增 `meta` 字典，缓存三个输出字段 | 否 |
| run_final_evaluation.py | `scan_with_ours.check_bytes` | 41-46 | 保留 `vm.run()` 的完整返回值并取三个字段；返回值仍是 `result["is_dangerous"]` | 否 |
| run_final_evaluation.py | `scan_with_ours.check_bytes` | 47-48 | `parser.parse()` 失败时记录 `PARSE_FAIL`，仍 `return False` | 否 |
| run_final_evaluation.py | `scan_with_ours.check_bytes` | 49-51 | 异常时记录 `EXCEPTION`，仍 `return False` | 否 |
| run_final_evaluation.py | `scan_with_ours` | 56、61、64-65 | zip 分支新增 `scanned_pkl` 标记；没有 `.pkl` 成员时记录 `ZIP_NO_PKL`；仍 `return 0` | 否 |
| run_final_evaluation.py | `scan_with_ours` | 63、66、69、70 | 返回值由 `int` 改为 `(int, meta)`，判定值不变 | 否 |
| run_final_evaluation.py | `scan_with_ours` | 71-73 | 外层异常记录 `EXCEPTION`，仍 `return 0` | 否 |
| run_final_evaluation.py | `main` | 158 | 新增 `results_full` 列表 | 否 |
| run_final_evaluation.py | `main` | 163 | 解包 `(res_ours, meta_ours)` | 否 |
| run_final_evaluation.py | `main` | 176-182 | `results_full` 追加 `ours_reason_code`、`unsupported_module`、`unsupported_op`；原 `results` 五列不变 | 否 |
| run_final_evaluation.py | `main` | 204-211 | 写出 `per_sample_results.csv`（8 列） | 否 |

### 未改动项

| 项 | 说明 |
|---|---|
| `core/parser.py`、`core/sim_env.py`、`analysis/rules.py`、`core/reporter.py`、`main.py` | 未修改（md5 与改前一致） |
| `VirtualMachine.dispatch_table` | 未新增任何 opcode |
| `handle_reduce` 栈下溢 `return` | 条件与 `return` 均保留，仅在 `return` 前插入一行记录 |
| PickleScan 压制逻辑 | 代码内容未改动；位置由原 `:84` 下移到 `:97`（因新增行导致），行为不变 |

### 字段语义

| 字段 | 取值规则 |
|---|---|
| `ours_reason_code` | 最近端决定性事件，按上述优先级归并；无任何事件时为 `None` |
| `unsupported_module` | 第一个 KB 未命中的模块名（模块不存在或属性不存在） |
| `unsupported_op` | 第一个“值产生型”未注册 opcode；若没有，则取第一个未注册 opcode（因此部分样本为 `PROTO`，该 opcode 本身不压栈） |

### 验证记录

| 检查项 | 结果 |
|---|---|
| 全量样本数 | 1073（恶意 565 / 良性 508） |
| 判定不变性 | 新旧 `final_comparison_report.csv` 逐样本比对，`Ours`、`PickleScan`、`Keyword` 三列 0 处差异 |
| 指标 | Acc 97.02% / Prec 100% / Recall 94.34% / F1 97.09%（与改动前一致） |
| FN / TP / FP | 32 / 533 / 0 |
| `per_sample_results.csv` | 1073 行，`ours_reason_code` 空值 0 行 |
| patch 可复现性 | 将 patch 应用到改前文件，逐字节还原当前 `core/vm.py` 与 `run_final_evaluation.py` |

## Stage 3：修复 dispatch_table 与移除 Baseline 硬编码（2026-10-24）

范围：`core/vm.py`（+197 行）、`run_final_evaluation.py`（-6 行）。
原则：补全 Pickle 协议的栈语义，让 `REDUCE` 能看到真实的调用对象与参数；本轮首次改变判定结果。

### core/vm.py

| 文件 | 函数 | 行号 | 改动内容 | 是否影响判定逻辑 |
|---|---|---|---|---|
| core/vm.py | `VirtualMachine.dispatch_table` | 46-95 | 新增 23 个 opcode 注册：`EMPTY_DICT`、`EMPTY_LIST`、`EMPTY_TUPLE`、`NEWTRUE`、`NEWFALSE`、`BINBYTES`、`SHORT_BINBYTES`、`NEWOBJ`、`BUILD`、`SETITEM`、`SETITEMS`、`APPEND`、`APPENDS`、`INST`、`GET`（指定补齐），以及 `PUT`、`BINFLOAT`、`FLOAT`、`LONG1`、`LONG4`、`LONG_BINPUT`、`LONG_BINGET`、`BINPERSID`（审计补漏） | 是 |
| core/vm.py | `VirtualMachine._pop_mark_items` | 285-292 | 统一弹出 MARK 之前的元素，供 TUPLE/SETITEMS/APPENDS/INST 复用 | 是 |
| core/vm.py | `handle_empty_dict` / `handle_empty_list` / `handle_empty_tuple` | 294-301 | 分别压入 `{}`、`[]`、`()` | 是 |
| core/vm.py | `handle_newtrue` / `handle_newfalse` | 303-307 | 压入 `True` / `False` | 是 |
| core/vm.py | `handle_tainted_bytes` | 309-310 | `BINBYTES` / `SHORT_BINBYTES` 作为污点输入压栈 | 是 |
| core/vm.py | `handle_long1` | 312-317 | `LONG1` / `LONG4`，兼容 arg 为 bytes 或 int 两种情况 | 是 |
| core/vm.py | `handle_float` | 319-320 | `BINFLOAT` / `FLOAT` | 是 |
| core/vm.py | `handle_long_binput` / `handle_long_binget` | 322-331 | 4 字节索引的 memo 读写 | 是 |
| core/vm.py | `handle_binpersid` | 333-336 | 弹出 pid，压入 `PersistentStorage` 占位对象（污点标记） | 是 |
| core/vm.py | `handle_put` / `handle_get` | 338-347 | 协议 0/1 的 memo 读写 | 是 |
| core/vm.py | `handle_append` / `handle_appends` | 349-367 | list 的追加与批量扩展，容器保留在栈上 | 是 |
| core/vm.py | `handle_setitem` / `handle_setitems` | 369-393 | dict 赋值/批量赋值，容器保留在栈上 | 是 |
| core/vm.py | `handle_newobj` | 395-409 | 弹出 args 与 cls，构造 `MockObject` 实例并保留 `is_dangerous` | 是 |
| core/vm.py | `_apply_state` | 411-423 | 把 BUILD 的 state dict 写入 `MockObject.attributes` 或普通 dict | 是 |
| core/vm.py | `handle_build` | 425-432 | 弹出 state 并作用于栈顶对象，对象仍留在栈上 | 是 |
| core/vm.py | `handle_inst` | 434-458 | 弹出 MARK 之前参数，解析 module/name；命中 sink 则 `trigger_alarm`，否则压入 `Result(...)` | 是 |

### run_final_evaluation.py

| 文件 | 函数 | 行号 | 改动内容 | 是否影响判定逻辑 |
|---|---|---|---|---|
| run_final_evaluation.py | `scan_with_picklescan` | 原 94-98（已删除） | 删除 `if b'pydoc' in content or b'timeit' in content or b'functools' in content: return 0` 及其三行注释 | 是（Baseline A 恢复真实结果） |

### 指定列表之外的补漏说明

| opcode | 补漏原因 |
|---|---|
| `PUT` | `GET` 的协议配对；只实现 `GET` 而不实现 `PUT` 时 memo 永远为空，`malicious11`、`malicious-invalid-bytes` 仍无法修复 |
| `BINFLOAT` | 原表只登记了 `BININT/BININT1/BININT2/INT/LONG`，漏掉浮点；缺失导致 `SETITEM/SETITEMS` 的键值错位，350 个良性样本抛 `TypeError: unhashable type: 'dict'` |
| `LONG_BINPUT` / `LONG_BINGET` / `BINPERSID` | PyTorch 大文件序列化高频使用（全量统计分别为 245,153 / 23,937 / 28,884 次），缺失会让 memo 与 storage 引用错位 |
| `LONG1` / `LONG4` | 27 个文件使用；`pickletools` 给出的 arg 可能是 int（`LONG1`）或 bytes（`LONG4`） |

未注册 `FRAME`、`PROTO`：二者是协议标记，不压栈、不改变栈，故 `unsupported_op` 列仍会显示 `PROTO`。

### 验证

| 检查项 | 结果 |
|---|---|
| 32 个历史 FN | 22 个转为 TP；剩余 10 个：9 个 `REDUCE_NON_SINK`，1 个 `malicious6`（文件内只有字符串列表，无可执行构造，`UNSUPPORTED_OPCODE` 仅因 PROTO/FRAME） |
| Ours 混淆矩阵 | TP=555、FP=0、FN=10、TN=508；Acc 99.07%、Prec 100.00%、Recall 98.23%、F1 99.11% |
| PickleScan 混淆矩阵 | TP=565、FP=0、FN=0、TN=508；Acc/Prec/Recall/F1 均为 100.00% |
| 良性样本误报 | 0 个 FP |
| 栈下溢 | `STACK_UNDERFLOW` 0 行 |
| 未捕获异常 | `EXCEPTION` 0 行 |
| 空 reason_code | 1 行（`benign0_v0.pkl`，无任何判定事件） |

## Stage 3 结论更正（2026-10-24，独立审计发现）

- 此前 Stage 3 记录中“`malicious6.pkl` 文件内只有字符串列表、无可执行构造”的判断**不正确**，不重写上述历史记录，在此更正。
- 证据：该文件为两段连续 pickle；第一个 STOP 位于偏移 27，其后 60 字节是一条合法的第二段 pickle：
  `PROTO 4 / FRAME 49 / SHORT_BINUNICODE 'requests.api' / SHORT_BINUNICODE 'get' / STACK_GLOBAL / SHORT_BINUNICODE 'https://github.com' / TUPLE1 / REDUCE / STOP`。
- `core/parser.py` 使用 `pickletools.genops`，在第一个 STOP 停止，因此只分析了第一段（`['a','b','c']`）。这是**解析器盲区**，不是标签错误。
- 原始标签保持不变；逐样本证据见 `audit_results/20261024_225535/remaining_10_audit.csv` 与 `raw_outputs/remaining_10/malicious6.pkl.json`。

## Stage 4：语义状态化修复（2026-10-24，分支 semantics-v3）

- 目标：让失败可见、让未知显式，不追求漏报归零。
- 变更：`core/vm.py` 状态模型（findings / analysis_status / reason_codes / unknowns / timeout）、原子栈操作、UnknownValue、BINPERSID 保留 pid、LIST 语义、OrderedDict 等构造器、PROTO/FRAME 显式 no-op；`core/parser.py` 记录 STOP 偏移与尾随字节；`run_final_evaluation.py` 输出状态、原因、findings、耗时与逐文件 JSON。
- 结果：二分类判定与 Stage 3 逐样本一致（TP 555 / FP 0 / FN 10 / TN 508）；新增 626 条 incomplete、0 invalid/error/timeout；准入策略未实现。
- 详见 `audit_results/20261024_2330/SEMANTICS_FIX_REPORT.md` 与 `AUDIT_CORRECTIONS.md`。
