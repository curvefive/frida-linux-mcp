'use strict';
// In-process agent. All exports are called by server.py over Frida RPC.

const BUF_MAX = 1024;
const modules = new ModuleMap();

// ---- signatures: s=string i=int u=unsigned x=hex/ptr o=octal P=PROT_ flags a=sockaddr
//      v=argv b<N>=input buffer sized by arg N  B=output buffer sized by return value
//      R<N>=output buffer sized by the size_t that arg N points to  _=skip
const SIGS = {
  open: 's,x,o', openat: 'i,s,x,o', fopen: 's,s', creat: 's,o', unlink: 's', unlinkat: 'i,s,x', rename: 's,s',
  renameat: 'i,s,i,s', chmod: 's,o', chown: 's,i,i', mkdir: 's,o', symlink: 's,s', readlink: 's,_,u', access: 's,x',
  read: 'i,B,u', write: 'i,b2,u',
  socket: 'i,x,i', connect: 'i,a,u', bind: 'i,a,u', listen: 'i,i', accept: 'i,x', accept4: 'i,x', send: 'i,b2,u,x', sendto: 'i,b2,u,x,a',
  recv: 'i,B,u,x', recvfrom: 'i,B,u,x', getaddrinfo: 's,s',
  execve: 's,v', execvp: 's,v', execv: 's,v', posix_spawn: 'x,s,x,x,v', posix_spawnp: 'x,s,x,x,v', system: 's', popen: 's,s',
  fork: '', kill: 'i,i', setuid: 'i', setgid: 'i', setresuid: 'i,i,i', ptrace: 'i,i,x,x', prctl: 'i,x,x', unshare: 'x', setns: 'i,x',
  mmap: 'x,u,P,x,i,x', mprotect: 'x,u,P', memfd_create: 's,x', mremap: 'x,u,u,x',
  dlopen: 's,x', dlmopen: 'x,s,x', dlsym: 'x,s',
  SSL_read: 'x,B,i', SSL_write: 'x,b2,i', SSL_read_ex: 'x,R3,u,_', SSL_write_ex: 'x,b2,u,_', SSL_connect: 'x', gnutls_record_send: 'x,b2,u', gnutls_record_recv: 'x,B,u',
  getenv: 's', strcmp: 's,s', strncmp: 's,s,u', strstr: 's,s', memcmp: 'b2,_,u',
};
const PRESETS = {
  file: ['open', 'open64', 'openat', 'openat64', 'fopen', 'fopen64', 'creat', 'unlink', 'unlinkat', 'rename', 'renameat', 'chmod', 'chown', 'mkdir', 'symlink'],
  network: ['socket', 'connect', 'bind', 'listen', 'accept', 'accept4', 'send', 'sendto', 'recv', 'recvfrom', 'getaddrinfo'],
  // vfork is omitted on purpose: the child shares the parent's stack.
  process: ['execve', 'execvp', 'execv', 'posix_spawn', 'posix_spawnp', 'system', 'popen', 'fork', 'kill', 'setuid', 'setgid', 'setresuid', 'ptrace', 'prctl', 'unshare', 'setns'],
  memory: ['mmap', 'mmap64', 'mprotect', 'memfd_create', 'mremap'],
  loader: ['dlopen', 'dlmopen', 'dlsym'],
  tls: ['SSL_connect', 'SSL_read', 'SSL_write', 'SSL_read_ex', 'SSL_write_ex', 'gnutls_record_send', 'gnutls_record_recv'],
  strings: ['strcmp', 'strncmp', 'strstr', 'getenv'],
};

// ---- events. Sent one by one on purpose: a batching timer does not survive fork() and crashed forked children.
let cov = null;
let own = []; // executable ranges of Frida's agent, so its own calls are not reported
function emit(e) { e.ts = Date.now() / 1000; send({ t: 'event', e }); }
// send() is asynchronous. Wait for the server's reply before anything that destroys the process.
function sync() { const op = recv('ack', () => {}); send({ t: 'sync' }); op.wait(); }

// Report signals such as SIGSEGV, then let the program handle them as usual. Opt-in: this runs JavaScript on the
// signal stack, which overflows a small sigaltstack() and corrupts the program. Capped: some runtimes fault routinely.
let faults = 0;
function catchFaults() { Process.setExceptionHandler(d => {
  if (faults++ < 20) {
    const e = { kind: 'fault', type: d.type, tid: Process.getCurrentThreadId(), at: where(d.address), memory: d.memory };
    try { e.backtrace = Thread.backtrace(d.context, Backtracer.FUZZY).slice(0, 16).map(where); } catch (_) {}
    emit(e); sync();
  }
  return false;
}); }

// ---- helpers
function glob(p) { return new RegExp('^' + p.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$'); }
function where(p) {
  let m = modules.find(p);
  if (m === null) { modules.update(); m = modules.find(p); }
  return m === null ? p.toString() : m.name + '+0x' + p.sub(m.base).toString(16);
}
function sym(p) {
  const s = DebugSymbol.fromAddress(p);
  return { address: p.toString(), location: where(p), symbol: s.name, file: s.fileName ? s.fileName + ':' + s.lineNumber : undefined };
}
function resolve(e) {
  e = String(e).trim();
  if (/^0x[0-9a-f]+$/i.test(e)) return ptr(e);
  let m = e.match(/^(.+)\+(0x[0-9a-f]+)$/i);
  if (m) return Process.getModuleByName(m[1]).base.add(ptr(m[2]));
  m = e.match(/^(.+)!(.+)$/);
  if (m) {
    const mod = Process.getModuleByName(m[1]);
    const a = mod.findExportByName(m[2]) || mod.findSymbolByName(m[2]);
    if (a) return a;
  } else {
    const a = Process.mainModule.findSymbolByName(e) || Module.findGlobalExportByName(e);
    if (a) return a;
  }
  throw new Error('cannot resolve "' + e + '"; use 0xADDR, module+0xOFF, module!symbol or symbol');
}
// readCString(n) reads n bytes whatever they are, so bound it with strnlen.
const strnlen = new NativeFunction(Module.getGlobalExportByName('strnlen'), 'size_t', ['pointer', 'size_t']);
function cstr(p) {
  if (p.isNull()) return null;
  const n = Number(strnlen(p, BUF_MAX));
  return n === 0 ? '' : p.readCString(n);
}
function readBuf(p, n) {
  if (p.isNull() || n <= 0) return null;
  const k = Math.min(n, BUF_MAX), b = new Uint8Array(p.readByteArray(k));
  let ok = 0;
  for (const c of b) if ((c >= 32 && c < 127) || c === 9 || c === 10 || c === 13) ok++;
  const text = ok >= b.length * 0.85;
  let s = '';
  for (const c of b) s += text ? ((c >= 32 && c < 127) || (c >= 9 && c <= 13) ? String.fromCharCode(c) : '\\x' + c.toString(16).padStart(2, '0')) : c.toString(16).padStart(2, '0');
  return { len: n, [text ? 'text' : 'hex']: s, truncated: n > k || undefined };
}
function sockaddr(p) {
  if (p.isNull()) return null;
  const f = p.readU16(), port = () => (p.add(2).readU8() << 8) | p.add(3).readU8();
  if (f === 2) return [4, 5, 6, 7].map(i => p.add(i).readU8()).join('.') + ':' + port();
  if (f === 10) {
    const g = [];
    for (let i = 8; i < 24; i += 2) g.push(((p.add(i).readU8() << 8) | p.add(i + 1).readU8()).toString(16));
    return '[' + g.join(':') + ']:' + port();
  }
  if (f === 1) return p.add(2).readU8() === 0 ? 'unix:@' + cstr(p.add(3)) : 'unix:' + cstr(p.add(2));
  return 'family=' + f;
}
function fmt(c, a, i) {
  try {
    const p = a[i];
    switch (c[0]) {
      case 's': return cstr(p);
      case 'i': return p.toInt32();
      case 'u': return p.toString(10);
      case 'o': return '0' + (p.toInt32() & 0o7777).toString(8);
      case 'P': { const v = p.toInt32(); return (v & 1 ? 'r' : '-') + (v & 2 ? 'w' : '-') + (v & 4 ? 'x' : '-'); }
      case 'a': return sockaddr(p);
      case 'v': { const r = []; for (let k = 0; k < 64 && !p.isNull(); k++) { const q = p.add(k * Process.pointerSize).readPointer(); if (q.isNull()) break; r.push(cstr(q)); } return r; }
      case 'b': return readBuf(p, a[parseInt(c.slice(1))].toInt32());
      default: return p.toString();
    }
  } catch (e) { return '<unreadable ' + a[i] + '>'; }
}

// ---- hooks. A spec stays live, so libraries loaded later are hooked too.
const hooks = new Map(); // id -> {spec, points: Map(addr -> {name, listener, hits})}
let nextHook = 1;
// The C return type is unknown: show small and negative values as numbers and the rest as hex.
function retval(p) {
  const hi = p.shr(32).toUInt32(), r = p.toInt32();
  if (hi === 0) return r >= 0 && r <= 0xffff || r < 0 && r > -4096 ? r : p.toString(); // a negative int leaves the top half zero
  if (hi >= 0x80000000) { const n = BigInt.asIntN(64, BigInt(p.toString())); return n >= BigInt(Number.MIN_SAFE_INTEGER) ? Number(n) : n.toString(); }
  return p.toString();
}
function attachPoint(h, name, addr) {
  const key = addr.toString();
  if (h.points.has(key)) return;
  if (h.points.size >= 500) { h.capped = true; return; }
  const fn = name.split('!').pop();
  if (/^_*(libc_)?vfork$/.test(fn)) { h.errors.push(name + ': not hooked, the child shares its parent\'s stack'); return; }
  // Frida's child gating hooks fork itself, and names its threads with prctl as it restarts them around each fork.
  // Any hook there, even an empty one, sometimes crashes the children or detaches the parent.
  if (h.spec.following && /^_*(libc_)?(fork|prctl)$/i.test(fn)) { h.skipped = 'fork and prctl are not hooked while following children; child events report the forks'; return; }
  const sig = h.spec.args !== null ? h.spec.args : (SIGS[fn] !== undefined ? SIGS[fn] : SIGS[fn.replace(/64$/, '')]);
  const codes = sig === undefined ? ['x', 'x', 'x', 'x'] : sig.split(',').filter(x => x);
  const outs = codes.map((c, i) => /^[BR]/.test(c) ? { i, len: c[0] === 'R' ? parseInt(c.slice(1)) : -1 } : null).filter(x => x);
  const pt = { name, hits: 0 };
  const { backtrace, max_events } = h.spec, id = h.id;
  try {
    pt.listener = Interceptor.attach(addr, {
      onEnter(args) {
        const ra = this.returnAddress;
        if (own.some(([b, e]) => ra.compare(b) >= 0 && ra.compare(e) < 0)) { this.skip = true; return; }
        if (++pt.hits > max_events) { this.skip = true; return; }
        const n = [];
        for (let i = 0; i < codes.length; i++) n.push(/^[_BR]/.test(codes[i]) ? null : fmt(codes[i], args, i));
        this.out = outs.map(o => [args[o.i], o.len < 0 ? null : args[o.len]]);
        this.e = { kind: 'call', hook: id, fn: name, tid: this.threadId, args: n, caller: where(this.returnAddress) };
        if (backtrace) this.e.backtrace = Thread.backtrace(this.context, Backtracer.ACCURATE).slice(0, 24).map(p => { const s = DebugSymbol.fromAddress(p); return where(p) + (s.name ? ' ' + s.name : ''); });
        // These may never return, so report on entry.
        if (/^(execv|execve|execvp|_exit|exit|abort)$/.test(fn)) { emit(this.e); sync(); this.skip = true; }
      },
      onLeave(ret) {
        if (this.skip || !this.e) return;
        const e = this.e, r = retval(ret);
        e.ret = r;
        if (r === -1 || (r === 0 && /^(fopen|popen)/.test(fn))) e.errno = this.errno;
        const n = ret.toInt32();
        if (n > 0) outs.forEach((o, k) => { const [buf, len] = this.out[k]; try { e.args[o.i] = readBuf(buf, len === null ? n : Number(len.readULong())); } catch (_) {} });
        emit(e);
      },
    });
    h.points.set(key, pt);
  } catch (err) { h.errors.push(name + ': ' + (/unable to intercept/.test(err.message) ? 'too short or unusual for Frida to hook' : err.message)); }
}
// enumerateExports() leaves out IFUNCs (strcmp, memcpy, ...), so add them back, resolved to the variant in use.
function exportsOf(m) {
  const l = m.enumerateExports(), seen = new Set(l.map(x => x.name));
  for (const x of m.enumerateSymbols()) {
    if (x.type !== 'unknown' || !x.isGlobal || seen.has(x.name) || !x.section || x.section.protection[2] !== 'x') continue;
    const a = m.findExportByName(x.name);
    if (a !== null) { seen.add(x.name); l.push({ type: 'function', name: x.name, address: a, ifunc: true }); }
  }
  return l;
}
function applySpec(h, mod) {
  for (const t of h.spec.targets) {
    const m = t.match(/^(.+)!(.+)$/);
    const mg = m ? m[1] : '*', fg = m ? m[2] : t;
    if (mg !== '*' && !glob(mg).test(mod.name)) continue;
    if (!/[*?]/.test(fg)) {
      const a = mod.findExportByName(fg) || (m || mod.base.equals(Process.mainModule.base) ? mod.findSymbolByName(fg) : null);
      if (a !== null && !a.isNull() && executable(a)) attachPoint(h, mod.name + '!' + fg, a);
    } else {
      const re = glob(fg);
      let list = exportsOf(mod);
      if (m) list = list.concat(mod.enumerateSymbols());
      for (const x of list) if (x.type === 'function' && !x.address.isNull() && re.test(x.name)) attachPoint(h, mod.name + '!' + x.name, x.address);
    }
  }
}
function executable(a) { const r = Process.findRangeByAddress(a); return r !== null && r.protection[2] === 'x'; }
function hookInfo(h) {
  return { id: h.id, spec: h.spec, points: [...h.points.values()].map(p => ({ name: p.name, hits: p.hits })), errors: h.errors, capped: h.capped, skipped: h.skipped,
    warning: h.points.size || h.errors.length ? undefined : 'nothing matches yet; a library loaded later may' };
}
Process.attachModuleObserver({
  onAdded(m) {
    if (cov !== null && !cov.index.has(m.base.toString())) { cov.map.update(); cov.index.set(m.base.toString(), cov.mods.length); cov.mods.push(m); }
    modules.update();
    for (const h of hooks.values()) applySpec(h, m);
  },
  onRemoved(m) {
    modules.update();
    const end = m.base.add(m.size);
    for (const h of hooks.values()) for (const k of h.points.keys()) { const p = ptr(k); if (p.compare(m.base) >= 0 && p.compare(end) < 0) h.points.delete(k); }
  },
});

// ---- coverage
Process.attachThreadObserver({ onAdded(t) { if (cov !== null && cov.live) covFollow(t.id); } });
function covFollow(tid) {
  Stalker.follow(tid, {
    events: { compile: true },
    onReceive(ev) {
      if (cov === null) return;
      for (const [s, e] of Stalker.parse(ev, { annotate: false, stringify: false })) {
        const m = cov.map.find(s);
        if (m !== null) cov.blocks.set(s.toString(), [cov.index.get(m.base.toString()), s.sub(m.base).toUInt32(), e.sub(s).toInt32()]);
      }
    },
  });
}

function number(v) { const n = Number(v); if (v === '' || Number.isNaN(n)) throw new Error('not a number: "' + v + '"'); return n; }
let gate = null;
rpc.exports = {
  dispose() { if (cov !== null) { Stalker.flush(); send({ t: 'coverage', data: covData() }); } },
  // Block the main thread just before main(), once ptrace is free, so tracers can attach.
  gate() {
    const a = Process.mainModule.findSymbolByName('main') || Module.findGlobalExportByName('_setjmp');
    if (a === null) return false;
    gate = Interceptor.attach(a, () => {
      if (gate === null) return;
      gate.detach(); gate = null;
      let go;
      const op = recv('go', m => { go = m; });
      send({ t: 'gate' });
      op.wait();
      // Follow from here, not from the callback: that may run on Frida's own thread.
      if (go.coverage) { covFollow(Process.getCurrentThreadId()); cov.live = true; }
    });
    Interceptor.flush();
    return true;
  },
  catchFaults,
  ignore(ranges) { own = ranges.map(([b, e]) => [ptr(b), ptr(e)]); },
  info() { const m = Process.mainModule; return { arch: Process.arch, main: { name: m.name, base: m.base, size: m.size, path: m.path }, frida: Frida.version }; },
  modules(f) { const re = glob(f); return Process.enumerateModules().filter(m => re.test(m.name) || re.test(m.path)).map(m => ({ name: m.name, base: m.base, size: m.size, path: m.path })); },
  symbols(mod, kind, f, limit) {
    const m = mod ? Process.getModuleByName(mod) : Process.mainModule, re = glob(f);
    const l = (kind === 'exports' ? exportsOf(m) : m['enumerate' + kind[0].toUpperCase() + kind.slice(1)]()).filter(x => re.test(x.name));
    return { module: m.name, total: l.length, items: l.slice(0, limit) };
  },
  resolve(e) { return sym(resolve(e)); },
  threads(bt) {
    return Process.enumerateThreads().map(t => {
      const r = { id: t.id, name: t.name, state: t.state };
      if (t.context) { r.pc = where(t.context.pc); if (bt) r.backtrace = Thread.backtrace(t.context, Backtracer.ACCURATE).slice(0, 24).map(sym); }
      return r;
    });
  },
  read(e, n) { const a = resolve(e); return [a.toString(), a.readByteArray(n)]; },
  write(e, hex) {
    const a = resolve(e), b = hex.match(/../g).map(x => parseInt(x, 16)), old = Process.findRangeByAddress(a);
    if (old === null) throw new Error('unmapped address');
    if (old.protection[2] === 'x') Memory.patchCode(a, b.length, p => p.writeByteArray(b));
    else {
      if (old.protection[1] !== 'w' && !Memory.protect(a, b.length, 'rw-')) throw new Error('cannot make page writable');
      a.writeByteArray(b);
      if (old.protection[1] !== 'w') Memory.protect(a, b.length, old.protection);
    }
    return a.toString();
  },
  scan(pattern, prot, mod, limit) {
    const out = [], ranges = mod ? Process.getModuleByName(mod).enumerateRanges(prot) : Process.enumerateRanges(prot);
    let skipped = 0;
    for (const r of ranges) {
      try {
        for (const h of Memory.scanSync(r.base, r.size, pattern)) {
          out.push({ address: h.address, location: where(h.address), protection: r.protection, file: r.file ? r.file.path : undefined });
          if (out.length >= limit) return { hits: out, truncated: true, skipped };
        }
      } catch (e) { skipped++; }
    }
    return { hits: out, truncated: false, skipped };
  },
  disassemble(e, n) {
    let a = resolve(e); const out = [];
    for (let i = 0; i < n; i++) {
      let ins; try { ins = Instruction.parse(a); } catch (err) { out.push({ at: where(a), error: err.message }); break; }
      const imm = (ins.operands || []).find(o => o.type === 'imm');
      let target;
      if (imm && ins.groups.some(g => g === 'call' || g === 'jump')) { const p = ptr(imm.value.toString()); const s = DebugSymbol.fromAddress(p); target = where(p) + (s.name ? ' ' + s.name : ''); }
      out.push({ at: where(a), address: a, text: ins.toString(), target });
      a = ins.next;
    }
    return out;
  },
  call(e, ret, args) {
    const keep = [], vals = args.map(([t, v]) => { if (t === 'string') { const p = Memory.allocUtf8String(String(v)); keep.push(p); return p; } if (t === 'pointer') return resolve(v); return /64|size|long/.test(t) ? (t[0] === 'u' || t === 'size_t' ? uint64(v) : int64(v)) : number(v); });
    const r = new NativeFunction(resolve(e), ret === 'string' ? 'pointer' : ret, args.map(([t]) => t === 'string' ? 'pointer' : t))(...vals);
    if (ret === 'string') return cstr(r);
    return r === undefined ? null : typeof r === 'number' ? r : r.toString();
  },
  hook(spec) {
    if (spec.preset) { if (!PRESETS[spec.preset]) throw new Error('presets: ' + Object.keys(PRESETS).join(', ')); spec.targets = PRESETS[spec.preset]; }
    const h = { id: nextHook++, spec, points: new Map(), errors: [], capped: false };
    for (const t of spec.targets) if (/^0x|\+0x/i.test(t)) attachPoint(h, t, resolve(t));
    for (const m of Process.enumerateModules()) applySpec(h, m);
    hooks.set(h.id, h);
    Interceptor.flush();
    return hookInfo(h);
  },
  unhook(id) { const h = hooks.get(id); if (!h) return false; for (const p of h.points.values()) p.listener.detach(); hooks.delete(id); Interceptor.flush(); return true; },
  hooks() { return [...hooks.values()].map(hookInfo); },
  // Frida derives an import's address from the slot itself, so judge the slot by where it points: a module that
  // exports the name, or the importer's own PLT (lazy binding). LD_PRELOAD interposers export the name and pass.
  got(ignore) {
    modules.update();
    const bad = []; let checked = 0;
    for (const m of Process.enumerateModules()) {
      if (ignore.includes(m.name)) continue;
      for (const i of m.enumerateImports()) {
        if (i.type !== 'function' || !i.slot) continue;
        const cur = i.slot.readPointer();
        if (cur.isNull()) continue; // unresolved weak import
        checked++;
        const t = modules.find(cur);
        if (t !== null && (t.base.equals(m.base) || t.findExportByName(i.name) !== null)) continue;
        bad.push({ module: m.name, import: i.name, slot: where(i.slot), points_to: where(cur) });
      }
    }
    return { checked, redirected: bad };
  },
  coverageStart(gated) {
    if (cov !== null) throw new Error('coverage already running');
    const mods = Process.enumerateModules();
    cov = { mods, map: new ModuleMap(), index: new Map(mods.map((m, i) => [m.base.toString(), i])), blocks: new Map() };
    if (gated) return 0; // started from gate()
    const me = Process.getCurrentThreadId(), first = Process.enumerateThreads().filter(t => t.id !== me);
    for (const t of first) covFollow(t.id);
    cov.live = true;
    return first.length;
  },
  coverageStop() {
    if (cov === null) return null;
    for (const t of Process.enumerateThreads()) Stalker.unfollow(t.id);
    Stalker.flush(); Stalker.garbageCollect();
    const d = covData(); cov = null; return d;
  },
};
function covData() { return { modules: cov.mods.map(m => ({ name: m.name, path: m.path, base: m.base, size: m.size })), blocks: [...cov.blocks.values()] }; }
