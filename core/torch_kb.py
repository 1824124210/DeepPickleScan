"""torch 重建符号的知识库（任务 09 / A4）。

用法：``VirtualMachine(model_kb="torch")``（默认 ``None``，完全不影响旧配置）。

设计原则
========
1. **只读建模**：这里列出的符号，其调用在 CPython 里只会构造对象或搬运字节，
   不会执行任意代码。依据一律是 torch 源码（见 ``torch_kb.md``），
   **不使用恶意样本的标签来挑选符号**。
2. **形状敏感**：只有实参形状符合预期才算"已建模的良性调用"；形状不符一律
   回到 UNRESOLVED（fail-closed）。
3. ``torch.storage._load_from_bytes`` **不直接放行**：它的参数是另一个 pickle，
   必须递归静态扫描，结果 CLEAN 才放行。

BINPERSID 的 pid 形状
=====================
torch 的 ``persistent_id``（``torch/serialization.py`` 的
``_legacy_save``/``_save``）对 storage 返回
``('storage', storage_type, key, location, numel)``；新版本是
``('storage', typed_storage, key, location, numel, view_metadata)``（6 元）。
两种形状都接受，其它形状不放行。
"""

# 重建函数 -> 期望的实参个数（torch 源码里的签名就是这么多）
REBUILD_CALLS = {
    "torch._utils._rebuild_tensor_v2": 6,        # (storage, offset, size, stride, requires_grad, hooks)
    "torch._utils._rebuild_tensor": 5,           # (storage, offset, size, stride, requires_grad)
    "torch._utils._rebuild_parameter": 3,        # (data, requires_grad, backward_hooks)
    "torch._utils._rebuild_parameter_with_state": 4,
    "torch._utils._rebuild_qtensor": 7,
    "torch._utils._rebuild_sparse_tensor": 2,
    "torch._utils._rebuild_device_tensor_from_numpy": 2,
    "torch._utils._rebuild_meta_tensor_no_storage": 4,
    "torch._utils._rebuild_wrapper_subclass": 8,
    "torch._tensor._rebuild_from_type_v2": 4,    # (func, new_type, args, state)
    "torch._utils._rebuild_byte_storage": 0,
}

# 纯构造型（0 或 1 个实参的尺寸/类型对象）
CTOR_CALLS = {
    "torch.Size": (0, 1),
    "torch.storage.TypedStorage": (0, 1),
    "torch.storage.UntypedStorage": (0, 1),
}

# storage 类型（既是 GLOBAL 也是 pid 里的第二项）
STORAGE_TYPES = {
    "torch.FloatStorage", "torch.DoubleStorage", "torch.HalfStorage", "torch.BFloat16Storage",
    "torch.LongStorage", "torch.IntStorage", "torch.ShortStorage", "torch.CharStorage",
    "torch.ByteStorage", "torch.BoolStorage", "torch.ComplexFloatStorage",
    "torch.ComplexDoubleStorage", "torch.UntypedStorage", "torch.storage.TypedStorage",
    "torch.storage.UntypedStorage",
}

# 需要在嵌套 pickle 上递归扫描的符号
NESTED_PICKLE_CALLS = {"torch.storage._load_from_bytes": 1}

# 其它"拿到就算良性"的 torch/相关全局（只在 model_kb="torch" 时生效）
BENIGN_GLOBALS = STORAGE_TYPES | {
    "torch.Tensor", "torch.nn.parameter.Parameter", "torch.Size",
    "torch._utils._rebuild_tensor_v2", "torch._utils._rebuild_tensor",
    "torch._utils._rebuild_parameter", "torch._utils._rebuild_parameter_with_state",
    "torch._utils._rebuild_qtensor", "torch._utils._rebuild_sparse_tensor",
    "torch._utils._rebuild_device_tensor_from_numpy",
    "torch._utils._rebuild_meta_tensor_no_storage",
    "torch._utils._rebuild_wrapper_subclass", "torch._tensor._rebuild_from_type_v2",
    "torch.storage._load_from_bytes", "torch.storage.TypedStorage",
    "torch.storage.UntypedStorage", "torch.serialization._open_file_like",
    "collections.OrderedDict", "collections.defaultdict",
    "numpy.core.multiarray._reconstruct", "numpy.ndarray", "numpy.dtype",
    "numpy.core.multiarray.scalar",
}


# 已知的 torch 重建入口（形状不符时要判 UNRESOLVED，而不是"当成普通调用放过去"）
KNOWN_CALLS = set(REBUILD_CALLS) | set(CTOR_CALLS) | set(NESTED_PICKLE_CALLS)


def is_known_call(dotted):
    return dotted in KNOWN_CALLS


def is_benign_global(dotted):
    return dotted in BENIGN_GLOBALS


def rebuild_arity_ok(dotted, n_args):
    """重建函数的实参个数是否与 torch 源码签名一致。"""
    if dotted in REBUILD_CALLS:
        return n_args == REBUILD_CALLS[dotted]
    if dotted in CTOR_CALLS:
        lo, hi = CTOR_CALLS[dotted]
        return lo <= n_args <= hi
    return False


def pid_ok(pid):
    """BINPERSID 的 pid 是否是 torch 的 storage 形状。"""
    if not isinstance(pid, tuple) or len(pid) not in (5, 6):
        return False
    if pid[0] != "storage":
        return False
    storage_type = pid[1]
    name = getattr(storage_type, "name", storage_type)
    if not isinstance(name, str):
        return False
    if not (name in STORAGE_TYPES or name.endswith("Storage")):
        return False
    key, location, numel = pid[2], pid[3], pid[4]
    if not isinstance(key, str) or location not in ("cpu", "cuda", "meta") and not isinstance(location, str):
        return False
    return isinstance(numel, int) and numel >= 0


def is_nested_pickle_call(dotted, n_args):
    want = NESTED_PICKLE_CALLS.get(dotted)
    return want is not None and n_args == want
