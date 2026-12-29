"""End-to-end: drives every tool through a real MCP client against live processes. Needs gcc, strace and ptrace rights."""
import asyncio
import json
import os
import platform
import subprocess
import time

import pytest
from mcp import Client

from frida_linux_mcp import server

HERE = os.path.dirname(__file__)


@pytest.fixture(scope="session")
def exe(tmp_path_factory):
    d = tmp_path_factory.mktemp("t")
    server.OUT = d / "out"
    for name, flags in (("target", []), ("static", ["-static"])):
        subprocess.run(["gcc", "-O1", "-w", *flags, "-o", d / name, f"{HERE}/target.c"], check=True)
    for name, flags in (("edge", []), ("slow", ["-DSLOW"])):
        subprocess.run(["gcc", "-O1", "-w", *flags, "-o", d / name, f"{HERE}/edge.c"], check=True)
    return d


@pytest.fixture
def loop(exe):
    p = subprocess.Popen([exe / "target", "loop"])
    time.sleep(0.2)
    yield p
    p.kill()
    p.wait()


def call(name, _err=False, **a):
    async def go():
        async with Client(server.mcp) as c:
            return await c.call_tool(name, a)
    r = asyncio.run(go())
    assert bool(r.is_error) == _err, r.content
    if _err:
        return r.content[0].text
    return r.structured_content["result"] if r.structured_content else json.loads(r.content[0].text)


def ev(pid, kind, contains="", wait=8, limit=500):
    return call("events", pid=pid, kinds=[kind], contains=contains, wait_seconds=wait, limit=limit)["events"]


def test_no_injection(loop):
    assert any(p["pid"] == loop.pid for p in call("list_processes", filter="target loop"))
    i = call("process_info", pid=loop.pid)
    assert any("writable+executable" in f for f in i["flags"])
    assert call("memory_map", pid=loop.pid, protection="wx")
    r = call("check_integrity", pid=loop.pid)["text"]
    assert r["mappings_checked"] >= 3 and r["modified"] == [] and r["skipped"] == []


def test_introspection_memory_and_integrity(loop):
    pid = loop.pid
    assert call("attach", pid=pid)["main"]["name"] == "target"
    assert call("attach", pid=pid)["already_attached"]
    assert any(m["name"].startswith("libc.so") for m in call("modules", pid=pid))
    assert call("symbols", pid=pid, kind="imports", filter="strcmp")["total"] == 1
    a = call("resolve", pid=pid, address="target!add")
    assert a["symbol"] == "add" and call("resolve", pid=pid, address=a["location"])["address"] == a["address"]
    assert any("main" in str(t["backtrace"]) for t in call("threads", pid=pid, backtraces=True))
    assert any(i["text"].startswith("ret") for i in call("disassemble", pid=pid, address="add"))
    assert call("read_memory", pid=pid, address="secret", format="string")["data"] == "hunter2-in-memory"
    assert any(h["location"].startswith("target+") for h in call("scan_memory", pid=pid, pattern="hunter2-in", protection="rw-")["hits"])
    d = call("dump_memory", pid=pid, start="target", module=True)
    assert b"hunter2-in-memory" in open(d["file"], "rb").read()
    assert call("call_function", pid=pid, address="add", args=[["int", "40"], ["int", "2"]])["returned"] == 42
    assert call("call_function", pid=pid, address="strlen", return_type="size_t", args=[["string", "abcd"]])["returned"] in (4, "4")
    g = call("check_integrity", pid=pid)["got"]
    assert g["checked"] > 5 and g["redirected"] == []
    # Patch add() and redirect a GOT slot: both must be found.
    patch = "e0008052c0035fd6" if platform.machine() == "aarch64" else "b807000000c3"  # return 7
    call("write_memory", pid=pid, address="add", hex=patch)
    assert call("call_function", pid=pid, address="add", args=[["int", "1"], ["int", "1"]])["returned"] == 7
    slot = call("symbols", pid=pid, kind="imports", filter="getpid")["items"] or call("symbols", pid=pid, kind="imports", filter="fgets")["items"]
    call("write_memory", pid=pid, address=slot[0]["slot"], hex=(1 << 40).to_bytes(8, "little").hex())
    r = call("check_integrity", pid=pid)
    off = int(a["location"].split("+")[1], 16)
    assert any(m["location"].startswith("target+") and off <= int(m["location"].split("+")[1], 16) < off + len(patch) // 2 for m in r["text"]["modified"])
    assert [x["module"] for x in r["got"]["redirected"]] == ["target"]
    call("detach", pid=pid)
    time.sleep(0.2)
    assert loop.poll() is None


def test_spawn_hooks_and_exit_flush(exe):
    pid = call("spawn", argv=[str(exe / "target")])["pid"]
    for p in ("file", "network", "strings"):
        assert call("hook", pid=pid, preset=p)["errors"] == []
    call("hook", pid=pid, targets=["target!add"], args="i,i", backtrace=True)
    call("hook", pid=pid, targets=["read"])
    call("resume", pid=pid)
    assert ev(pid, "detached")
    c = {}
    for e in ev(pid, "call"):
        c.setdefault(e["fn"].split("!")[1], []).append(e)
    opens = sum((v for k, v in c.items() if k.startswith("open")), [])
    assert any(e["args"][0] == "/etc/hostname" and e["ret"] >= 0 for e in opens)
    assert any(e["args"][0] == "/nonexistent" and e["ret"] == -1 and e["errno"] == 2 for e in opens)
    assert c["connect"][0]["args"][1] == "127.0.0.1:5353"
    assert c["send"][0]["args"][1]["text"] == "ping"
    assert any(e["args"] == ["guess", "hunter2-in-memory"] for k, v in c.items() if "strcmp" in k for e in v)
    assert c["add"][0]["args"] == [2, 3] and c["add"][0]["ret"] == 5 and c["add"][0]["backtrace"]
    assert any(e["args"][1] and e["args"][1]["len"] > 0 for e in c["read"])
    assert "done once" in str(ev(pid, "output"))


def test_max_events_unhook_and_late_library(loop):
    pid = loop.pid
    call("attach", pid=pid)
    h = call("hook", pid=pid, targets=["target!add"], max_events=2)
    call("hook", pid=pid, targets=["libz*!zlibVersion"], args="")
    time.sleep(0.6)
    assert len(ev(pid, "call", "!add")) == 2
    assert call("list_hooks", pid=pid)[0]["points"][0]["hits"] > 2
    assert call("unhook", pid=pid, hook_id=h["id"])["removed"]
    assert call("call_function", pid=pid, address="dlopen", return_type="pointer", args=[["string", "libz.so.1"], ["int", "2"]])["returned"] != "0x0"
    assert call("list_hooks", pid=pid)[0]["points"][0]["name"].endswith("!zlibVersion")


def test_children(exe):
    pid = call("spawn", argv=[str(exe / "target"), "fork"], follow_children=True)["pid"]
    call("hook", pid=pid, preset="network")
    call("hook", pid=pid, preset="process")
    call("resume", pid=pid)
    assert ev(pid, "output", "done fork")
    kid = next(e["pid"] for e in ev(0, "child") if e["parent"] == pid)
    assert ev(kid, "call", "!execv")[0]["args"][1][1] == "once"
    assert ev(kid, "call", "127.0.0.1:5353")


def test_follow_through_system(exe):
    pid = call("spawn", argv=[str(exe / "target"), "system"], follow_children=True)["pid"]
    call("hook", pid=pid, preset="process")
    call("hook", pid=pid, preset="network")
    call("resume", pid=pid)
    assert ev(pid, "detached")
    fns = [e["fn"].split("!")[1] for e in ev(pid, "call")]
    # The parent keeps reporting after the child is spawned.
    assert {"execve", "posix_spawn", "system", "connect"} <= set(fns), fns
    assert "from-shell" in str(ev(pid, "output"))


def test_tls_plaintext(exe):
    cert, key = str(exe / "c.pem"), str(exe / "k.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=x", "-keyout", key, "-out", cert], check=True, capture_output=True)
    pid = call("spawn", argv=["/usr/bin/python3", f"{HERE}/tls.py", cert, key])["pid"]
    call("hook", pid=pid, preset="tls")
    call("resume", pid=pid)
    assert ev(pid, "detached")
    seen = {(e["fn"].split("!")[1].removesuffix("_ex"), e["args"][1]["text"]) for e in ev(pid, "call") if len(e["args"]) > 1 and e["args"][1]}
    assert {(f, f"plaintext-{t}") for f in ("SSL_read", "SSL_write") for t in ("request", "reply")} <= seen, seen


def test_ifuncs_and_unhookable(loop):
    call("attach", pid=loop.pid)
    assert call("symbols", pid=loop.pid, module="libc.so.6", filter="strlen")["items"][0]["ifunc"]
    assert call("hook", pid=loop.pid, targets=["libc.so*!strle*"])["points"]
    if platform.machine() == "x86_64":  # on arm64 two instructions are enough
        r = call("hook", pid=loop.pid, targets=["target!tiny"])
        assert r["points"] == [] and "too short" in r["errors"][0]


def test_stdin(exe):
    pid = call("spawn", argv=[str(exe / "target"), "cat"])["pid"]
    call("resume", pid=pid)
    call("send_input", pid=pid, text="hello\n")
    assert ev(pid, "output", "got hello")


def test_syscalls(exe, loop):
    # Running process, no Frida. getpid is an inline syscall that libc hooks would miss.
    call("trace_syscalls", pid=loop.pid, filter="getpid,openat,connect")
    assert ev(loop.pid, "syscall", "getpid()") and ev(loop.pid, "syscall", "sin_port=htons(5353)")
    assert call("stop_syscall_trace", pid=loop.pid)["stopped"]
    time.sleep(0.2)
    assert loop.poll() is None
    # Together with Frida on a spawn, starting before main.
    pid = call("spawn", argv=[str(exe / "target")])["pid"]
    call("hook", pid=pid, preset="network")
    call("trace_syscalls", pid=pid)
    assert call("resume", pid=pid)["started"] == ["syscalls"]
    assert ev(pid, "detached")
    assert ev(pid, "syscall", "getpid()") and ev(pid, "call", "connect")
    # Static binary from birth, and a timeout.
    r = call("run_syscall_trace", argv=[str(exe / "static")])
    assert r["exit_code"] == 0 and "done once" in r["output"] and "execve(" in ev(r["trace_pid"], "syscall")[0]["text"]
    assert call("run_syscall_trace", argv=[str(exe / "static"), "loop"], timeout=1)["stopped_early"]


def test_coverage(exe, loop):
    call("attach", pid=loop.pid)
    call("start_coverage", pid=loop.pid)
    time.sleep(1)
    r = call("stop_coverage", pid=loop.pid)
    assert r["per_module"]["target"] > 3
    raw = open(r["file"], "rb").read()
    head, table = raw.split(b" bbs\n", 1)
    assert head.startswith(b"DRCOV VERSION: 2") and len(table) == 8 * r["blocks"]
    time.sleep(0.3)
    assert loop.poll() is None
    pid = call("spawn", argv=[str(exe / "target")])["pid"]
    call("start_coverage", pid=pid)
    call("resume", pid=pid)
    assert ev(pid, "coverage")[0]["per_module"]["target"] > 3


def test_scripts(loop):
    pid = loop.pid
    call("attach", pid=pid)
    r = call("run_script", pid=pid, source="rpc.exports = { twice: n => n * 2, raw: () => new Uint8Array([1, 255]).buffer }; send('hi'); console.log('logged');")
    assert set(r["exports"]) == {"twice", "raw"} and not r["errors"]
    assert call("call_script", pid=pid, script_id=r["script_id"], export="twice", args=[21])["returned"] == 42
    assert call("call_script", pid=pid, script_id=r["script_id"], export="raw")["returned"] == "01ff"
    assert ev(pid, "script", "hi") and ev(pid, "script", "logged")
    call("unload_script", pid=pid, script_id=r["script_id"])
    assert "SyntaxError" in call("run_script", _err=True, pid=pid, source="let = ;")


def test_guards(exe):
    p = subprocess.Popen([exe / "static", "loop"])
    time.sleep(0.2)
    assert "static" in call("attach", _err=True, pid=p.pid)
    assert "static" in call("spawn", _err=True, argv=[str(exe / "static")])
    assert p.poll() is None
    p.kill()
    p.wait()
    assert "refusing" in call("attach", _err=True, pid=1)
    assert "refusing" in call("attach", _err=True, pid=os.getpid())
    assert "filter" in call("trace_syscalls", _err=True, pid=p.pid, filter="all -o /etc/x")
    assert "not attached" in call("kill", _err=True, pid=p.pid)


def test_readonly_hides_mutating_tools():
    code = "import asyncio\nfrom mcp import Client\nfrom frida_linux_mcp.server import mcp\nasync def m():\n async with Client(mcp) as c: print(*[t.name for t in (await c.list_tools()).tools])\nasyncio.run(m())"
    names = subprocess.run([os.sys.executable, "-c", code], env={**os.environ, "FRIDA_MCP_READONLY": "1"}, capture_output=True, text=True, check=True).stdout.split()
    assert "process_info" in names and not {"dump_memory", "read_memory", "scan_memory", "attach", "spawn", "write_memory", "call_function", "run_script", "run_syscall_trace"} & set(names)


def test_real_stdio_transport(exe):
    from mcp import StdioServerParameters

    async def go():
        async with Client(StdioServerParameters(command=os.sys.executable, args=["-m", "frida_linux_mcp.server"])) as c:
            assert c.server_info.version
            r = await c.call_tool("spawn", {"argv": [str(exe / "target")]})
            pid = json.loads(r.content[0].text)["pid"]
            await c.call_tool("resume", {"pid": pid})
            r = await c.call_tool("events", {"pid": pid, "kinds": ["output"], "wait_seconds": 5})
            return json.loads(r.content[0].text)
    assert "done once" in str(asyncio.run(go()))


# ---- regressions found by QA
def follow_run(argv, *presets):
    pid = call("spawn", argv=argv, follow_children=True)["pid"]
    for p in presets:
        call("hook", pid=pid, preset=p)
    since = call("events", limit=10**6)["next"]
    call("resume", pid=pid)
    call("events", since=since, pid=pid, kinds=["detached"], wait_seconds=20)
    time.sleep(0.3)
    return call("events", since=since, limit=10**5)["events"]


def alive(cmd):
    return [p for p in call("list_processes", filter=cmd) if p["cmdline"].endswith(cmd) and p["name"] in ("sleep", "target")]


def out(es):
    return "".join(e["text"] for e in es if e["kind"] == "output")


def test_hooked_forks_do_not_crash(exe):
    es = follow_run([str(exe / "edge"), "chain"], "file")
    assert [f"d{i}" for i in range(1, 7)] == [x for x in out(es).split() if x[0] == "d"]
    assert len({e["pid"] for e in es if e["kind"] == "call" and "/etc/hostname" in e["args"]}) == 6
    es = follow_run(["/bin/bash", "-c", "cat /etc/hostname | tr a-z A-Z | cat; echo done"], "file", "process", "network", "memory")
    assert out(es).split() == [open("/etc/hostname").read().strip().upper(), "done"]


def test_process_preset_is_stable_while_following(exe):
    # A prctl hook used to crash forked children or silently end the parent's session, in about 1 run of 5.
    want = ["sub", open("/etc/hostname").read().strip(), "done"]
    for _ in range(10):
        es = follow_run(["/bin/bash", "-c", "(read x < /etc/hostname; echo sub); cat /etc/hostname; echo done"], "process")
        assert out(es).split() == want
        assert not [e for e in es if e["kind"] == "detached" and e["reason"] == "application-requested"]


def test_forked_children_do_not_report_frida(exe):
    pid = call("spawn", argv=[str(exe / "target"), "forkloop"], follow_children=True)["pid"]
    call("resume", pid=pid)
    kid = ev(0, "child", f'"parent": {pid},')[0]["pid"]
    time.sleep(0.5)
    assert server.sessions[kid].injected == server.sessions[pid].injected != []
    assert call("check_integrity", pid=kid)["got"]["redirected"] == []
    call("kill", pid=kid)  # the parent then exits by itself


def test_vfork_children_are_followed(exe):
    es = follow_run(["/usr/bin/python3", "-c", "import os; os.system('cat /etc/hostname; true')"], "file")
    assert any(e["kind"] == "call" and "/etc/hostname" in e["args"] and e["fn"].split("!")[1].startswith("open") for e in es)


def test_unhook_applies_to_children(exe):
    pid = call("spawn", argv=[str(exe / "edge"), "chain"], follow_children=True)["pid"]
    h = call("hook", pid=pid, preset="file")["id"]
    call("unhook", pid=pid, hook_id=h)
    since = call("events", limit=10**6)["next"]
    call("resume", pid=pid)
    call("events", since=since, pid=pid, kinds=["detached"], wait_seconds=10)
    assert not call("events", since=since, kinds=["call"])["events"]


def test_crash_keeps_last_events(exe):
    pid = call("spawn", argv=[str(exe / "edge"), "crash"], catch_faults=True)["pid"]
    call("hook", pid=pid, preset="file")
    call("resume", pid=pid)
    assert ev(pid, "detached")
    assert ev(pid, "call", "LASTFILE")
    assert ev(pid, "fault")[0]["memory"]["operation"] == "write"


def test_handled_faults_are_left_alone(exe):
    pid = call("spawn", argv=[str(exe / "edge"), "altstack"])["pid"]
    call("hook", pid=pid, preset="file")
    call("resume", pid=pid)
    assert ev(pid, "detached")
    assert "handled 200" in out(ev(pid, "output")) and not call("events", pid=pid, kinds=["fault"])["events"]


def test_return_values(exe):
    pid = call("spawn", argv=[str(exe / "edge"), "ret"])["pid"]
    call("hook", pid=pid, targets=["edge!big", "fopen"])
    call("resume", pid=pid)
    assert ev(pid, "detached")
    es = ev(pid, "call")
    assert [e["ret"] for e in es if "big" in e["fn"]] == ["0x1ffffffff", "0x7f00fffff800", -5000000000, -7, 42]
    assert es[-1]["ret"] == 0 and es[-1]["errno"] == 2


def test_slow_start_is_released(exe):
    pid = call("spawn", argv=[str(exe / "slow")])["pid"]
    call("start_coverage", pid=pid)
    assert "never reached main" in call("resume", _err=True, pid=pid)
    assert ev(pid, "output", "end")


def test_rpc_deadline_and_recovery(loop, monkeypatch):
    monkeypatch.setattr(server.deadline, "__defaults__", (3,))
    monkeypatch.setattr(server.deadline, "__kwdefaults__", {"timeout": 3})
    call("attach", pid=loop.pid)
    t = time.time()
    assert "no answer" in call("run_script", _err=True, pid=loop.pid, source="while(true){}")
    try:
        r = call("detach", _err=True, pid=loop.pid)
        assert "dropped" in r
    except AssertionError:
        pass  # Frida recovered on its own and detached cleanly
    assert time.time() - t < 20 and loop.pid not in server.sessions


def test_lone_surrogate(loop):
    call("attach", pid=loop.pid)
    call("run_script", pid=loop.pid, source=r"send('\ud800x')")
    assert ev(loop.pid, "script", "x")


def test_run_trace_daemon_and_output(exe):
    t = time.time()
    r = call("run_syscall_trace", argv=["/bin/sh", "-c", "setsid sleep 31.5 >&1 & echo hi"], timeout=2)
    assert time.time() - t < 8 and r["output"] == "hi\n" and r["stopped_early"]
    assert not alive("sleep 31.5")
    r = call("run_syscall_trace", argv=["yes"], filter="none", timeout=30)
    assert r["stopped_early"] and len(r["output"]) == 20000


def test_concurrent_attach(loop):
    import threading
    ts = [threading.Thread(target=call, args=("attach",), kwargs={"pid": loop.pid}) for _ in range(4)]
    [x.start() for x in ts]
    [x.join() for x in ts]
    call("detach", pid=loop.pid)
    time.sleep(0.3)
    assert not any("frida" in m["path"] for m in call("memory_map", pid=loop.pid, protection="x"))


@pytest.mark.parametrize("sig", [None, 15])
def test_client_gone_cleans_up(exe, loop, sig):
    p = subprocess.Popen([os.sys.executable, "-m", "frida_linux_mcp.server"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)

    def rpc(i, method, **params):
        p.stdin.write(json.dumps({"jsonrpc": "2.0", **({"id": i} if i else {}), "method": method, "params": params}) + "\n")
    rpc(1, "initialize", protocolVersion="2025-06-18", capabilities={}, clientInfo={"name": "t", "version": "1"})
    p.stdout.readline()
    rpc(0, "notifications/initialized")
    rpc(2, "tools/call", name="spawn", arguments={"argv": [str(exe / "target"), "gone"]})
    p.stdout.readline()
    rpc(3, "tools/call", name="trace_syscalls", arguments={"pid": loop.pid})
    p.stdout.readline()
    rpc(4, "tools/call", name="run_syscall_trace", arguments={"argv": ["sleep", "32.5"], "timeout": 60})
    time.sleep(1)
    assert alive("sleep 32.5")
    p.send_signal(sig) if sig else p.stdin.close()
    p.wait(12)
    time.sleep(0.3)
    assert not alive("sleep 32.5") and not alive("target gone")
    assert loop.poll() is None and call("process_info", pid=loop.pid)["tracer_pid"] == 0


def test_bad_input(loop):
    call("attach", pid=loop.pid)
    for tool, a, want in (
            ("spawn", {"argv": []}, "empty"), ("spawn", {"argv": ["no-such-prog"]}, "not an executable"),
            ("run_syscall_trace", {"argv": ["true"], "cwd": "/nope"}, "no such directory"),
            ("call_function", {"pid": loop.pid, "address": "add", "args": [["int", "abc"], ["int", "1"]]}, "not a number"),
            ("read_memory", {"pid": loop.pid, "address": "0x0"}, ""), ("hook", {"pid": loop.pid, "targets": [""]}, "empty target"),
            ("dump_memory", {"pid": loop.pid, "start": "0xffffffffffffff00", "size": 16}, "user-space")):
        assert want in call(tool, _err=True, **a), tool
    assert call("hook", pid=loop.pid, targets=["nosuchfn"])["warning"]


def test_bad_syscall_name_is_rejected_before_resume(exe):
    pid = call("spawn", argv=[str(exe / "target")])["pid"]
    assert "invalid" in call("trace_syscalls", _err=True, pid=pid, filter="bogus")
    call("kill", pid=pid)
