# analysis/rules.py

class SecurityPolicy:
    """
    安全策略库 (V1.3 Full Ruleset)
    整合了 PickleScan, Fickling 及常见 Webshell 的高危函数列表。
    """
    
    # 1. 绝对黑名单 (Critical Sinks) - 主要是命令执行和代码执行
    CRITICAL_SINKS = {
        # --- 代码执行 ---
        'eval',
        'exec',
        'execfile',
        'compile',
        'codecs.decode', # 虽常用，但在 pickle 里常用于混淆
        
        # --- 系统命令执行 ---
        'os.system',
        'os.popen',
        'os.popen2',
        'os.popen3',
        'os.popen4',
        'os.spawnl',
        'os.spawnle',
        'os.spawnlp',
        'os.spawnlpe',
        'os.spawnv',
        'os.spawnve',
        'os.spawnvp',
        'os.spawnvpe',
        'os.startfile',
        'os.execl',
        'os.execle',
        'os.execlp',
        'os.execlpe',
        'os.execv',
        'os.execve',
        'os.execvp',
        'os.execvpe',
        
        # --- Subprocess ---
        'subprocess.Popen',
        'subprocess.call',
        'subprocess.check_call',
        'subprocess.check_output',
        'subprocess.run',
        
        # --- 其他库 ---
        'commands.getoutput',
        'commands.getstatusoutput',
        'platform.popen',
        'popen2.popen2',
        'popen2.popen3',
        'popen2.popen4',
        'timeit.timeit',  # 【补上了！】之前漏报的 timeit
        'timeit.repeat',
        
        # --- 针对 Fickling 等工具的底层函数 ---
        'system',  # C 库函数
        'apply',   # Python 2 legacy
    }

    # 2. 敏感函数 (Sensitive Functions) - 网络和文件操作
    # 在严格模式下可以报警，但在普通模式下主要用于审计
    SENSITIVE_FUNCS = {
        # --- 网络 ---
        'socket.socket',
        'urllib.request.urlopen',
        'urllib.urlopen',
        'requests.get',
        'requests.post',
        'requests.request',
        'httplib.HTTPConnection',
        'http.client.HTTPConnection',
        
        # --- 文件 ---
        'builtins.open',
        'io.FileIO',
        'tarfile.open',
        'zipfile.ZipFile',
        'shutil.copy',
        'shutil.copy2',
        'shutil.move'
    }

    @staticmethod
    def is_sink(func_name):
        """
        判断函数名是否在黑名单中
        策略：
        1. 精确匹配
        2. 末尾匹配 (如 'nt.system' 匹配 'system')
        """
        # 统一转小写比较，防止大小写绕过
        name = func_name.lower()
        
        # 检查绝对黑名单
        for sink in SecurityPolicy.CRITICAL_SINKS:
            sink = sink.lower()
            # 如果全名匹配，或者是以 .sink 结尾 (比如 posix.system 匹配 system)
            if name == sink or name.endswith("." + sink):
                return True
                
        return False
    
    @staticmethod
    def is_sensitive(func_name):
        """判断是否是敏感函数 (用于 future work 或详细日志)"""
        name = func_name.lower()
        for sens in SecurityPolicy.SENSITIVE_FUNCS:
            sens = sens.lower()
            if name == sens or name.endswith("." + sens):
                return True
        return False
