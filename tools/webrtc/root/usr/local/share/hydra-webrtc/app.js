// Hydra web remote desktop: the page (wave 31, group 31-R; docs/webrtc-stream.md).
// Log in (the desktop user's password), get the server's offer, answer it (no trickle: the
// candidates travel in the SDP), show the stream and send keys, mouse and wheel over the
// data channel "input", in order. No STUN/TURN server: the local network only.
"use strict";
(function () {
  const $ = (id) => document.getElementById(id);
  const video = $("v"), stage = $("stage"), bar = $("bar"), state = $("state");
  let pc = null, ch = null, vid = null, pinger = null;
  const hydra = (window.hydra = { frames: 0, state: "idle" });

  async function post(path, body) {
    const r = await fetch(path, {
      method: "POST", credentials: "same-origin", cache: "no-store",
      headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}),
    });
    let j = {};
    try { j = await r.json(); } catch (e) { /* empty */ }
    return { status: r.status, body: j };
  }

  function say(text) { $("msg").textContent = text; }
  function setState(s) { state.textContent = s; hydra.state = s; }

  function gathered(p, ms) {
    return new Promise((res) => {
      if (p.iceGatheringState === "complete") return res();
      const t = setTimeout(res, ms);
      p.addEventListener("icegatheringstatechange", () => {
        if (p.iceGatheringState === "complete") { clearTimeout(t); res(); }
      });
    });
  }

  async function connect() {
    setState("connecting");
    const o = await post("/offer");
    if (o.status !== 200) { setState(o.body.error || "refused (" + o.status + ")"); return false; }
    vid = o.body.id;
    hydra.offer = o.body.sdp;
    pc = new RTCPeerConnection({ iceServers: [], bundlePolicy: "max-bundle" });
    hydra.pc = pc;
    pc.ontrack = (e) => {
      video.srcObject = e.streams[0] || new MediaStream([e.track]);
      if (video.requestVideoFrameCallback) {
        const tick = (now, meta) => { hydra.frames = meta.presentedFrames; hydra.lastFrame = now; video.requestVideoFrameCallback(tick); };
        video.requestVideoFrameCallback(tick);
      }
    };
    pc.ondatachannel = (e) => {
      ch = e.channel; hydra.channel = ch;
      ch.onmessage = (m) => {
        let j; try { j = JSON.parse(m.data); } catch (x) { return; }
        if (j.t === "again") {  // the server saw no picture go out: a new connection
          hydra.again = (hydra.again || 0) + 1;
          setTimeout(async () => {
            if (pc) pc.close();
            let ok = false;
            try { ok = await connect(); } catch (err) { hydra.error = String(err); setState("failed: " + err.message); }
            if (!ok) { $("login").hidden = false; say(state.textContent); }
          }, 500);
          return;
        }
        if (j.t === "clip" && typeof j.s === "string") {
          $("clip").value = j.s; hydra.clip = j.s;
          if (navigator.clipboard && document.hasFocus()) navigator.clipboard.writeText(j.s).catch(() => {});
        }
      };
      ch.onopen = () => { pinger = setInterval(() => send({ t: "p" }), 5000); };
      ch.onclose = () => { clearInterval(pinger); };
    };
    pc.onconnectionstatechange = () => {
      setState(pc.connectionState === "connected" ? "connected" : pc.connectionState);
      if (pc.connectionState === "connected") video.focus();
    };
    await pc.setRemoteDescription({ type: "offer", sdp: o.body.sdp });
    const ans = await pc.createAnswer();
    await pc.setLocalDescription(ans);
    await gathered(pc, 3000);
    const a = await post("/answer", { id: vid, sdp: pc.localDescription.sdp });
    if (a.status !== 200) { setState("the answer was refused"); return false; }
    return true;
  }

  function send(m) {
    if (ch && ch.readyState === "open") { ch.send(JSON.stringify(m)); hydra.sent = (hydra.sent || 0) + 1; }
    else hydra.unsent = (hydra.unsent || 0) + 1;
  }
  hydra.send = send;

  // -- keyboard: physical keys (KeyboardEvent.code); the desktop's layout makes the characters
  const down = new Set();
  function onKey(e, d) {
    if (stage.hidden || document.activeElement === $("clip")) return;
    e.preventDefault();
    if (d && e.repeat) return;           // the desktop repeats a held key itself
    if (d) down.add(e.code); else if (!down.delete(e.code)) return;
    send({ t: "k", c: e.code, d: d ? 1 : 0 });
  }
  document.addEventListener("keydown", (e) => onKey(e, true));
  document.addEventListener("keyup", (e) => onKey(e, false));
  window.addEventListener("blur", () => { down.clear(); send({ t: "r" }); });

  // -- pointer: positions in the picture (0..1), letterboxing left out
  function where(e) {
    const r = video.getBoundingClientRect(), vw = video.videoWidth, vh = video.videoHeight;
    if (!vw || !vh) return null;
    const s = Math.min(r.width / vw, r.height / vh), w = vw * s, h = vh * s;
    const x = (e.clientX - r.left - (r.width - w) / 2) / w, y = (e.clientY - r.top - (r.height - h) / 2) / h;
    if (x < 0 || x > 1 || y < 0 || y > 1) return null;
    return { x, y };
  }
  video.addEventListener("pointermove", (e) => { const p = where(e); if (p) send({ t: "m", x: p.x, y: p.y }); });
  video.addEventListener("pointerdown", (e) => {
    const p = where(e); if (!p) return;
    e.preventDefault(); video.focus(); video.setPointerCapture(e.pointerId);
    send({ t: "m", x: p.x, y: p.y }); send({ t: "b", b: e.button, d: 1 });
  });
  video.addEventListener("pointerup", (e) => { e.preventDefault(); send({ t: "b", b: e.button, d: 0 }); });
  video.addEventListener("contextmenu", (e) => e.preventDefault());
  let acc = { x: 0, y: 0 };
  video.addEventListener("wheel", (e) => {
    e.preventDefault();
    const u = e.deltaMode === 0 ? 100 : e.deltaMode === 1 ? 3 : 1;
    acc.x += e.deltaX / u; acc.y += e.deltaY / u;
    const sx = Math.trunc(acc.x), sy = Math.trunc(acc.y);
    if (sx || sy) {
      acc.x -= sx; acc.y -= sy;
      const p = where(e); if (p) send({ t: "m", x: p.x, y: p.y });  // (the wheel acts where the pointer is)
      send({ t: "w", x: sx, y: sy });
    }
  }, { passive: false });

  // -- the bar
  $("full").onclick = () => { stage.requestFullscreen && stage.requestFullscreen(); video.focus(); };
  $("clipsend").onclick = () => { send({ t: "clip", s: $("clip").value }); video.focus(); };
  $("quit").onclick = async () => {
    if (vid) await post("/bye", { id: vid });
    if (pc) pc.close();
    await post("/logout");
    location.reload();
  };
  window.addEventListener("pagehide", () => {
    if (vid) fetch("/bye", { method: "POST", keepalive: true, credentials: "same-origin",
      headers: { "Content-Type": "application/json" }, body: JSON.stringify({ id: vid }) });
  });

  $("login").addEventListener("submit", async (e) => {
    e.preventDefault();
    say("");
    $("go").disabled = true;
    const r = await post("/login", { password: $("pw").value });
    $("pw").value = "";
    $("go").disabled = false;
    if (r.status !== 200) { say(r.body.error || "refused (" + r.status + ")"); hydra.state = "login " + r.status; return; }
    $("login").hidden = true; bar.hidden = false; stage.hidden = false;
    let ok = false;
    try { ok = await connect(); } catch (err) { hydra.error = String(err); setState("failed: " + err.message); }
    if (!ok) { $("login").hidden = false; say(state.textContent); }
  });
})();
