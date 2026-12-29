"""/proc inspection. Nothing here injects into or stops the target."""
import os
import re
import socket
import struct
from pathlib import Path

CAPS = ("chown dac_override dac_read_search fowner fsetid kill setgid setuid setpcap linux_immutable net_bind_service "
        "net_broadcast net_admin net_raw ipc_lock ipc_owner sys_module sys_rawio sys_chroot sys_ptrace sys_pacct sys_admin "
        "sys_boot sys_nice sys_resource sys_time sys_tty_config mknod lease audit_write audit_control setfcap mac_override "
        "mac_admin syslog wake_alarm block_suspend audit_read perfmon bpf checkpoint_restore").split()
MAPS = re.compile(r"^([0-9a-f]+)-([0-9a-f]+) (\S{4}) ([0-9a-f]+) \S+ (\d+)\s*(.*)$")


def maps(pid):
    out = []
    for line in Path(f"/proc/{pid}/maps").read_text(errors="replace").splitlines():
        if m := MAPS.match(line):
            s, e, prot, off, ino, path = m.groups()
            out.append({"start": int(s, 16), "end": int(e, 16), "prot": prot, "offset": int(off, 16), "inode": int(ino), "path": path})
    return out


def _addr(h):
    ip, port = h.split(":")
    raw = b"".join(struct.pack("=I", int(ip[i:i + 8], 16)) for i in range(0, len(ip), 8))
    return f"{socket.inet_ntop(socket.AF_INET if len(raw) == 4 else socket.AF_INET6, raw)}:{int(port, 16)}"


def sockets(pid):
    states = {"01": "ESTABLISHED", "02": "SYN_SENT", "08": "CLOSE_WAIT", "0A": "LISTEN"}
    out = {}
    for proto in ("tcp", "tcp6", "udp", "udp6"):
        try:
            for line in Path(f"/proc/{pid}/net/{proto}").read_text().splitlines()[1:]:
                f = line.split()
                out[f[9]] = f"{proto} {_addr(f[1])} -> {_addr(f[2])} {states.get(f[3], f[3]) if 'tcp' in proto else ''}".strip()
        except OSError:
            pass
    try:
        for line in Path(f"/proc/{pid}/net/unix").read_text().splitlines()[1:]:
            f = line.split()
            out[f[6]] = f"unix {f[7] if len(f) > 7 else '(unnamed)'}"
    except OSError:
        pass
    return out


def info(pid):
    base = Path(f"/proc/{pid}")
    st = dict(l.split(":\t", 1) for l in (base / "status").read_text().splitlines() if ":\t" in l)
    r = {"pid": pid, "name": st["Name"], "state": st["State"], "ppid": int(st["PPid"]), "uid": st["Uid"].split(), "tracer_pid": int(st["TracerPid"]),
         "threads": int(st["Threads"]), "no_new_privs": st.get("NoNewPrivs"), "seccomp": {"0": "off", "1": "strict", "2": "filter"}.get(st.get("Seccomp", "0")),
         "cap_eff": [c for i, c in enumerate(CAPS) if int(st["CapEff"], 16) >> i & 1],
         "cmdline": (base / "cmdline").read_bytes().decode(errors="replace").split("\0")[:-1]}
    try:
        r["exe"], r["cwd"] = os.readlink(base / "exe"), os.readlink(base / "cwd")
        r["namespaces_differ"] = [n.name for n in (base / "ns").iterdir() if os.readlink(n) != os.readlink(f"/proc/self/ns/{n.name}")]
        socks, r["fds"] = sockets(pid), {}
        for fd in sorted((base / "fd").iterdir(), key=lambda p: int(p.name))[:300]:
            try:
                t = os.readlink(fd)
            except OSError:
                continue
            r["fds"][fd.name] = socks.get(t[8:-1], t) if t.startswith("socket:[") else t
        # Only loader variables: a full environment often holds secrets.
        env = (base / "environ").read_bytes().decode(errors="replace").split("\0")
        r["ld_env"] = [e for e in env if e.startswith("LD_")]
        mm = maps(pid)
        flags = []
        if r["exe"].endswith(" (deleted)"):
            flags.append("executable deleted from disk")
        if r["exe"].startswith("/memfd:"):
            flags.append("running from memfd (fileless)")
        if r["tracer_pid"]:
            flags.append(f"being ptraced by pid {r['tracer_pid']}")
        if any(e.startswith(("LD_PRELOAD=", "LD_AUDIT=")) for e in r["ld_env"]) or os.path.exists(base / "root/etc/ld.so.preload"):
            flags.append("library preloading configured")
        for m in mm:
            if "x" in m["prot"] and m["path"] not in ("[vdso]", "[vsyscall]"):
                why = [w for w, c in (("writable+executable", "w" in m["prot"]), ("anonymous executable", not m["path"]), ("memfd executable", "memfd:" in m["path"]),
                                      ("deleted executable mapping", m["path"].endswith("(deleted)"))) if c]
                if why:
                    flags.append(f"{', '.join(why)}: {m['start']:#x}-{m['end']:#x} {m['path']}".strip())
        r["flags"] = flags[:50]
    except PermissionError as e:
        r["partial"] = f"{e}; run as root or the target's user for full detail"
    return r


def ppid(pid):
    return int(Path(f"/proc/{pid}/stat").read_text(errors="replace").rpartition(")")[2].split()[1])


def is_static(pid):
    """True if the ELF has no PT_INTERP and no mapped loader. Injecting into one kills it."""
    try:
        with open(f"/proc/{pid}/exe", "rb") as f:
            h = f.read(64)
            if h[:5] != b"\x7fELF\x02":
                return False
            phoff, = struct.unpack_from("<Q", h, 32)
            size, n = struct.unpack_from("<HH", h, 54)
            f.seek(phoff)
            ph = f.read(size * n)
        return not any(struct.unpack_from("<I", ph, i * size)[0] == 3 for i in range(n))
    except OSError:
        return False


def text_diff(pid, limit=50):
    """Compare every file-backed executable mapping with its file: finds inline hooks and patched code."""
    diffs, skipped, checked = [], [], 0
    mm = maps(pid)
    bases = {}
    for m in mm:
        bases.setdefault(m["path"], m["start"] - m["offset"])
    with open(f"/proc/{pid}/mem", "rb", 0) as mem:
        for m in mm:
            if "x" not in m["prot"] or not m["path"].startswith("/"):
                continue
            path = f"/proc/{pid}/root{m['path']}"
            try:
                if os.stat(path).st_ino != m["inode"]:
                    raise OSError("file on disk was replaced since it was mapped")
                with open(path, "rb") as f:
                    f.seek(m["offset"])
                    disk = f.read(m["end"] - m["start"])
                mem.seek(m["start"])
                live = mem.read(len(disk))
            except OSError as e:
                skipped.append({"path": m["path"], "why": str(e)})
                continue
            checked += 1
            if disk == live:
                continue
            i, n = 0, min(len(disk), len(live))
            while i < n and len(diffs) < limit:
                if disk[i:i + 4096] == live[i:i + 4096]:
                    i += 4096
                    continue
                while disk[i] == live[i]:
                    i += 1
                j = i  # extend until 8 equal bytes, so one patch is one entry
                while j < n and disk[j:j + 8] != live[j:j + 8]:
                    j += 1
                a = m["start"] + i
                diffs.append({"address": hex(a), "location": f"{os.path.basename(m['path'])}+{a - bases[m['path']]:#x}", "length": j - i,
                              "disk": disk[i:min(j, i + 32)].hex(), "memory": live[i:min(j, i + 32)].hex()})
                i = j
    return {"mappings_checked": checked, "modified": diffs, "skipped": skipped, "truncated": len(diffs) >= limit}
