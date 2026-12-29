# frida-linux-mcp

Dynamic analysis of Linux processes for AI agents: Frida hooks, `/proc` triage, syscall traces, tamper checks and coverage through one MCP server.

Built for Linux and Frida 17. There are no Android or iOS features.

```
You:    Run /bin/ls -l /etc/apt. Which files does it open, and how does it sort?

Agent:  spawn → hook file preset, opendir, readdir, strcoll → resume → events

        fopen    "/etc/nsswitch.conf"              → 0xaaaad889d2a0  from libc.so.6+0x10f024
        fopen    "/usr/share/locale/locale.alias"  → 0, errno 2      from libc.so.6+0x39604
        opendir                                    → 0xaaaad88a50c0  from ls+0xfc94
        strcoll  "apt.conf.d", "preferences.d"     → -120            from ls+0x7d30
        output   "total 28\ndrwxr-xr-x 2 root root 4096 Dec 14 17:07 apt.conf.d\n..."
```

## What it does

| Area | Tools |
|---|---|
| Triage, no injection | `list_processes` `process_info` `memory_map` `check_integrity` |
| Lifecycle | `attach` `spawn` `resume` `detach` `kill` `send_input` |
| Code | `modules` `symbols` `resolve` `threads` `disassemble` |
| Memory | `read_memory` `scan_memory` `dump_memory` `write_memory` `call_function` |
| Function tracing | `hook` `list_hooks` `unhook` `events` |
| Syscalls | `trace_syscalls` `stop_syscall_trace` `run_syscall_trace` |
| Coverage (drcov) | `start_coverage` `stop_coverage` |
| Custom Frida JS | `run_script` `call_script` `unload_script` |

Hook presets: `file` `network` `process` `memory` `loader` `tls` `strings`.

- **Tamper checks.** `check_integrity` compares executable memory with the files on disk and looks for GOT slots that point somewhere unexpected.
- **Two tracing layers.** libc hooks give decoded arguments, buffers and callers. strace sees the inline syscalls those hooks miss, and works on static binaries.
- **Follows children.** `follow_children` carries your hooks across fork and exec.
- **Crashes.** With `catch_faults`, signals such as SIGSEGV arrive as `fault` events with a backtrace.
- **Late libraries.** Hooks apply to libraries loaded after you set them.

## Install

Needs Linux with glibc, on x86-64 or arm64, Python 3.11+ and `strace` (for the syscall tools). On Ubuntu:

```bash
sudo apt install git python3-venv strace
python3 -m venv ~/frida-mcp
~/frida-mcp/bin/pip install git+https://github.com/curvefive/frida-linux-mcp
claude mcp add frida-linux -- ~/frida-mcp/bin/frida-linux-mcp
```

The server analyses the machine it runs on. **Run untrusted samples in a disposable VM**: install it there the same way, and connect over SSH. SSH must log in without a password prompt, and the path is relative to the home directory on the VM:

```bash
claude mcp add frida-lab -- ssh analyst@lab-vm frida-mcp/bin/frida-linux-mcp
```

For other MCP clients:

```json
{"mcpServers": {"frida-linux": {"command": "/home/you/frida-mcp/bin/frida-linux-mcp"}}}
```

### Permissions

When `kernel.yama.ptrace_scope` is 1 (the default on Ubuntu), `attach` and `trace_syscalls` need root or `CAP_SYS_PTRACE`, even for your own processes. `spawn` with hooks and coverage, and `run_syscall_trace`, work as a normal user.

In Docker, start the container with `--cap-add SYS_PTRACE`. The server must run as root there to use `attach` and `trace_syscalls`.

## Try it

> Spawn `/usr/bin/curl https://example.com`, show me what it sends before encryption and every file it opens.

> Is anything in pid 4242 hooked or patched? Check its RWX memory and open sockets.

> Trace the network syscalls of this static binary for 20 seconds.

## Settings

| Variable | Effect |
|---|---|
| `FRIDA_MCP_READONLY=1` | Offers only `/proc` triage and syscall tracing of running processes. No tool that injects, starts, changes or dumps a process is offered. Tracing still uses ptrace. |
| `FRIDA_MCP_OUT` | Where dumps and coverage are saved. Default `~/.frida-linux-mcp`. |

## Security

- This server gives an agent the power to run programs and change processes as your user. Keep your client's approval prompts on, or use read-only mode.
- Text from a target can try to instruct the agent. The server tells the model to treat it as data, but that is not a guarantee.
- The `tls` and `strings` presets, memory reads and dumps can capture passwords and keys. Everything captured goes to your model provider.
- Only analyse software and systems you are allowed to.

## Limits

- **Go programs make syscalls directly**, so libc hooks and most presets see little. Use the syscall tools.
- **Static binaries** can't be attached to; Frida's loader crashes them. The server refuses and points to `run_syscall_trace`.
- **`tls` needs exported symbols**: OpenSSL or GnuTLS as shared libraries. Go, rustls and statically linked TLS are not covered.
- **Very short functions** can't be hooked by Frida. `hook` reports them in `errors`. `vfork` is never hooked.
- **C++:** use mangled names. Frida may break exceptions thrown through a hooked function.
- **Traces on a spawned program start just before `main()`.** Use `run_syscall_trace` to see everything from the first instruction.
- **Detectable.** Targets can notice both Frida and strace. Nothing here tries to hide.
- **Syscall traces of an attached process include Frida's own calls**, such as `eventfd` writes. `run_syscall_trace` shows the program alone.
- **`follow_children` and syscall tracing** can't be combined, since both need ptrace.
- **`fork` and `prctl` are not hooked with `follow_children`**, because Frida uses both itself around each fork. The `child` events show the forks.
- **Coverage with a `strcmp` hook** (the `strings` preset has one) is very slow: about 50 ms per `strcmp` call in our test on arm64. Use one at a time.
- **`follow_children` can stall some programs**, Python's `subprocess` among them. This comes from Frida's child gating. If it happens, use `run_syscall_trace`.
- **`catch_faults` is off by default** because it can corrupt programs that handle signals on an alternate stack, such as Go, JVM and Rust programs. Without it, the last events before a crash can be lost. Only the first 20 faults are reported, handled ones included.
- **Hooks run JavaScript.** On our test VM a hook cost about 50 µs per recorded call, and 8 µs once `max_events` was reached. Hooking a hot function such as `malloc` can slow a program to a crawl, even after `max_events`. `unhook` restores full speed.
- **Tested on Ubuntu 24.04 with glibc, on x86-64 and arm64.** musl systems such as Alpine are not supported: Frida publishes no Python package for them.

## Develop

The tests start and trace real processes. They need Linux, gcc, strace and openssl, and root when `ptrace_scope` is 1.

```bash
git clone https://github.com/curvefive/frida-linux-mcp && cd frida-linux-mcp
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
sudo .venv/bin/pytest
```

## License

[MIT](LICENSE)
