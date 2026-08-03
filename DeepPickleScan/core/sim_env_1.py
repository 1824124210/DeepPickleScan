# core/sim_env.py (V2.1 - Final Precision/Recall Tuning)

class MockObject:
    def __init__(self, name, is_dangerous=False, return_val=None):
        self.name = name
        self.is_dangerous = is_dangerous
        self.attributes = {}
        self.return_val = return_val

    def add_attr(self, name, obj):
        self.attributes[name] = obj

    def __repr__(self):
        tag = "[DANGER]" if self.is_dangerous else "[Mock]"
        return f"{tag}{self.name}"

def init_simulation_env():
    """
    初始化模拟环境 (知识库)
    V2.1: 恢复 pickle.loads 以检测递归攻击，同时保持对 torch 的白名单。
    """
    env = {}

    def register_dangerous(module_name, attr_name):
        if module_name not in env:
            env[module_name] = MockObject(module_name)
        env[module_name].add_attr(attr_name, MockObject(f"{module_name}.{attr_name}", is_dangerous=True))

    # --- 1. 基础高危模块 ---
    obj_os = MockObject('os')
    for func in ['system', 'popen', 'spawnl', 'execl', 'execv']:
        obj_os.add_attr(func, MockObject(f"os.{func}", is_dangerous=True))
    obj_os.add_attr('environ', MockObject('os.environ'))
    env['os'] = obj_os

    obj_sys = MockObject('sys')
    obj_sys.add_attr('exit', MockObject('sys.exit', is_dangerous=True))
    obj_modules = MockObject('modules')
    obj_modules.add_attr('get', MockObject('dict.get', return_val=obj_os))
    obj_sys.add_attr('modules', obj_modules)
    env['sys'] = obj_sys

    obj_sub = MockObject('subprocess')
    for func in ['Popen', 'call', 'check_call', 'check_output', 'run']:
        obj_sub.add_attr(func, MockObject(f"subprocess.{func}", is_dangerous=True))
    env['subprocess'] = obj_sub

    # --- 2. 内置函数 ---
    for builtin_mod in ['builtins', '__builtin__']:
        obj_blt = MockObject(builtin_mod)
        # 恢复 apply, 它是 Python2 遗留的执行函数，常被攻击者利用
        for func in ['eval', 'exec', 'compile', 'open', '__import__', 'apply']:
            obj_blt.add_attr(func, MockObject(f"{builtin_mod}.{func}", is_dangerous=True))
        env[builtin_mod] = obj_blt

    # --- 3. 常见逃逸模块 ---
    obj_platform = MockObject('platform')
    obj_platform.add_attr('popen', MockObject('platform.popen', is_dangerous=True))
    env['platform'] = obj_platform

    obj_commands = MockObject('commands')
    obj_commands.add_attr('getoutput', MockObject('commands.getoutput', is_dangerous=True))
    env['commands'] = obj_commands

    obj_importlib = MockObject('importlib')
    obj_importlib.add_attr('import_module', MockObject('importlib.import_module', is_dangerous=True))
    env['importlib'] = obj_importlib

    obj_pydoc = MockObject('pydoc')
    obj_pydoc.add_attr('locate', MockObject('pydoc.locate', is_dangerous=True))
    obj_pydoc.add_attr('pipepager', MockObject('pydoc.pipepager', is_dangerous=True))
    env['pydoc'] = obj_pydoc

    # --- 4. GHSA 漏洞利用 (High Confidence) ---
    register_dangerous('profile', 'Profile.run')
    register_dangerous('profile', 'Profile.runctx')
    register_dangerous('cProfile', 'run')
    register_dangerous('cProfile', 'runctx')
    register_dangerous('bdb', 'Bdb.run')
    register_dangerous('trace', 'Trace.run')
    register_dangerous('code', 'InteractiveInterpreter.runcode')
    register_dangerous('idlelib.run', 'Executive.runcode')
    register_dangerous('runpy', '_run_code')
    register_dangerous('doctest', 'debug_script')

    # idlelib
    register_dangerous('idlelib.autocomplete', 'AutoComplete.get_entity')
    register_dangerous('idlelib.autocomplete', 'AutoComplete.fetch_completions')
    register_dangerous('idlelib.calltip', 'Calltip.fetch_tip')
    register_dangerous('idlelib.calltip', 'get_entity')
    register_dangerous('idlelib.debugobj', 'ObjectTreeItem.SetText')
    register_dangerous('idlelib.pyshell', 'ModifiedInterpreter.runcommand')
    register_dangerous('idlelib.pyshell', 'ModifiedInterpreter.runcode')
    
    # PyTorch 运维工具
    register_dangerous('torch.utils.collect_env', 'run')
    register_dangerous('torch.utils.collect_env', 'run_and_read_all')
    register_dangerous('torch.utils.bottleneck.__main__', 'run_cprofile')
    register_dangerous('torch.utils.bottleneck.__main__', 'run_autograd_prof')
    register_dangerous('torch.jit.unsupported_tensor_ops', 'execWrapper')

    # 系统与网络
    register_dangerous('ensurepip', '_run_pip')
    register_dangerous('pip', 'main')
    register_dangerous('venv', 'create')
    register_dangerous('socket', 'create_connection')
    register_dangerous('httplib', 'HTTPSConnection')
    register_dangerous('asyncio.unix_events', '_UnixSubprocessTransport._start')
    register_dangerous('lib2to3.pgen2.pgen', 'ParserGenerator.make_label')

    # === [关键恢复] ===
    # 恢复 pickle.loads 以检测“套娃攻击”
    # 良性 PyTorch 模型内部几乎不会调用这个，所以不会导致误报
    register_dangerous('pickle', 'loads')
    register_dangerous('_pickle', 'loads')
    
    # 注意：千万不要加 torch.serialization.load，那个是误报之王

    return env
