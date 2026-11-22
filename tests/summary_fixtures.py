"""Fixed harmless pickle constructions (vendored copy).

Source: ``/mnt/d/论文/revision_work/fixed_knowledge_v1/fixtures.py``
sha256: 1fa171826273d2156c973a4cac954cd7a3948244edddf70567f39807f8d30538
The file is copied verbatim except for this header; it builds pickles in memory
from fixed constants only, and has no interface for arbitrary file input.
"""
import struct


def glob(module, name):
    return b"c" + module.encode() + b"\n" + name.encode() + b"\n"


def value(item):
    if isinstance(item, str):
        data = item.encode()
        return b"X" + struct.pack("<I", len(data)) + data
    if isinstance(item, int):
        return b"J" + struct.pack("<i", item)
    raise TypeError(item)


def call(target, *args):
    return target + b"(" + b"".join(args) + b"tR"


def locate(name):
    return call(glob("pydoc", "locate"), value(name))


def partial(target, *args):
    return call(glob("functools", "partial"), target, *args)


def memo(expr):
    return expr + b"q\x000h\x00"


def attribute(name):
    module = call(glob("importlib", "import_module"), value("builtins"))
    return call(glob("builtins", "getattr"), module, value(name))


def cases():
    result = {}
    def add(name, expr, native, target=None, args=None, group="primitive", exception=None):
        result[name] = dict(data=b"\x80\x02" + expr + b".", expected=native,
                            target=target, args=args, group=group, exception=exception)
    for short, arg, native in (("eval", "1 + 2", 3), ("len", "abc", 3)):
        name = "builtins." + short
        direct = glob("builtins", short)
        add("direct_reference_" + short, direct, {"callable": name})
        add("direct_call_" + short, call(direct, value(arg)), native, name, [arg])
        add("lookup_reference_" + short, locate(name), {"callable": name})
        add("lookup_call_" + short, call(locate(name), value(arg)), native, name, [arg])
        add("partial_reference_" + short, partial(direct, value(arg)), {"partial": name})
        add("partial_call_" + short, call(partial(direct, value(arg))), native, name, [arg])
        add("attribute_call_" + short, call(attribute(short), value(arg)), native, name, [arg])
        add("memo_lookup_call_" + short, call(memo(locate(name)), value(arg)), native, name, [arg], "composition")
        add("partial_lookup_call_" + short, call(partial(locate(name), value(arg))), native, name, [arg], "composition")
        add("memo_partial_call_" + short, call(memo(partial(direct, value(arg)))), native, name, [arg], "composition")
        add("nested_partial_call_" + short, call(partial(partial(direct), value(arg))), native, name, [arg], "composition")
        add("partial_attribute_call_" + short, call(partial(attribute(short), value(arg))), native, name, [arg], "composition")
    add("unknown_lookup_reference", locate("builtins.no_such_fixture_symbol"), None, group="unknown")
    add("unknown_lookup_called", call(locate("builtins.no_such_fixture_symbol")), None,
        group="unknown", exception="TypeError")
    add("unsupported_module_return", call(glob("importlib", "import_module"), value("math")),
        {"module": "math"}, group="unknown")
    return result
