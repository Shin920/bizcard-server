// 메일캐리어(IMAP) 연결과 메일 서명 추출 — 외부 패키지 없음
// 받은메일함은 EXAMINE + BODY.PEEK 으로만 읽어 '읽음' 표시를 바꾸지 않습니다.
import net from "node:net";
import tls from "node:tls";

const mailErr = (code, message) => Object.assign(new Error(message || code), { code });

/* ---------- IMAP ---------- */
export class Imap {
  constructor({ host, port, secure, timeout = 20000 }) { Object.assign(this, { host, port, secure, timeout }); this.n = 0; this.chunks = []; this.size = 0; this.need = 0; this.cur = null; this.wait = null; this.dead = null; }

  connect() {
    return new Promise((resolve, reject) => {
      this.wait = { tag: "*", resolve, reject, data: [] };
      const s = this.sock = this.secure
        ? tls.connect({ host: this.host, port: this.port, servername: net.isIP(this.host) ? undefined : this.host })
        : net.connect({ host: this.host, port: this.port });
      s.setTimeout(this.timeout);
      s.on("data", d => { try { this.feed(d); } catch { this.kill(mailErr("mail_down", "메일 서버 응답을 해석하지 못했습니다.")); } });
      s.on("timeout", () => this.kill(mailErr("mail_down", "메일 서버가 응답하지 않습니다.")));
      s.on("error", e => this.kill(mailErr("mail_down", "메일 서버에 연결할 수 없습니다. (" + (e.code || e.message) + ")")));
      s.on("close", () => this.kill(mailErr("mail_down", "메일 서버와 연결이 끊어졌습니다.")));
    });
  }
  kill(e) { if (!this.dead) { this.dead = e; this.sock.destroy(); } const w = this.wait; this.wait = null; w?.reject(e); }

  feed(d) {
    this.chunks.push(d); this.size += d.length;
    if (this.size < this.need) return;
    let buf = Buffer.concat(this.chunks), pos = 0;
    this.need = 0;
    for (;;) {
      if (this.cur?.lit >= 0) { // 리터럴 {n} 받는 중
        if (buf.length - pos < this.cur.lit) { this.need = this.cur.lit; break; }
        this.cur.lits.push(Buffer.from(buf.subarray(pos, pos + this.cur.lit))); pos += this.cur.lit; this.cur.lit = -1;
      }
      const e = buf.indexOf("\r\n", pos); if (e < 0) break;
      const line = buf.toString("latin1", pos, e); pos = e + 2;
      this.cur ||= { text: "", lits: [], lit: -1 };
      this.cur.text += line;
      const m = line.match(/\{(\d+)\}$/);
      if (m) { this.cur.lit = +m[1]; continue; }
      const r = this.cur; this.cur = null; this.line(r);
    }
    buf = buf.subarray(pos); this.chunks = [buf]; this.size = buf.length;
  }
  line(r) {
    const w = this.wait; if (!w) return;
    if (w.tag === "*") { // 첫 인사말
      this.wait = null;
      return /^\* OK/i.test(r.text) ? w.resolve() : w.reject(mailErr("mail_down", "메일 서버가 연결을 거절했습니다."));
    }
    if (r.text.startsWith("+")) { if (w.more) { const x = w.more; w.more = null; this.sock.write(x + "\r\n"); } return; }
    if (r.text.startsWith(w.tag + " ")) { this.wait = null; return w.resolve({ status: r.text.slice(w.tag.length + 1).split(" ")[0].toUpperCase(), data: w.data }); }
    w.data.push(r);
  }
  cmd(text, more) {
    if (this.dead) return Promise.reject(this.dead);
    const tag = "a" + (++this.n);
    return new Promise((resolve, reject) => { this.wait = { tag, resolve, reject, data: [], more }; this.sock.write(`${tag} ${text}\r\n`); });
  }
  async ok(text) { const r = await this.cmd(text); if (r.status !== "OK") throw mailErr("mail_error", "메일 서버가 요청을 처리하지 못했습니다."); return r.data; }

  // 정상 계정이면 true, 메일 서버가 거절하면 false. 연결 문제는 예외로 구분합니다.
  async login(user, pass) {
    const r = await this.cmd("AUTHENTICATE PLAIN", Buffer.from(`\0${user}\0${pass}`, "utf8").toString("base64"));
    if (r.status === "OK") return true;
    if (r.status === "NO") return false;
    if (/[^\x20-\x7e]/.test(user + pass)) return false;
    const q = s => `"${s.replace(/([\\"])/g, "\\$1")}"`;
    return (await this.cmd(`LOGIN ${q(user)} ${q(pass)}`)).status === "OK";
  }
  async uids(since) {
    const M = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    const data = await this.ok(`UID SEARCH SINCE ${since.getDate()}-${M[since.getMonth()]}-${since.getFullYear()}`);
    return data.filter(r => /^\* SEARCH/i.test(r.text)).flatMap(r => r.text.split(" ").slice(2)).map(Number).filter(n => n > 0);
  }
  async headers(uids) {
    const out = [];
    for (let i = 0; i < uids.length; i += 200) {
      const data = await this.ok(`UID FETCH ${uids.slice(i, i + 200).join(",")} (UID BODY.PEEK[HEADER.FIELDS (FROM DATE LIST-UNSUBSCRIBE LIST-ID AUTO-SUBMITTED PRECEDENCE)])`);
      for (const r of data) { const u = r.text.match(/\bUID (\d+)/i); if (u && r.lits[0]) out.push({ uid: +u[1], h: parseHeaders(r.lits[0].toString("latin1")) }); }
    }
    return out;
  }
  async message(uid, max) { const r = (await this.ok(`UID FETCH ${uid} (UID BODY.PEEK[]<0.${max}>)`)).find(x => x.lits[0]); return r ? r.lits[0] : null; }
  async close() { if (!this.dead) { try { await this.cmd("LOGOUT"); } catch {} this.dead ||= mailErr("closed"); this.sock.destroy(); } }
}

/* ---------- MIME ---------- */
function decodeText(buf, cs) {
  cs = String(cs || "utf-8").trim().toLowerCase().replace(/^["']|["']$/g, "");
  if (/^(ks_?c_?5601.*|cp949|ms949|x-windows-949|uhc)$/.test(cs)) cs = "euc-kr";
  try { return new TextDecoder(cs).decode(buf); } catch { return new TextDecoder("utf-8").decode(buf); }
}
const unQ = s => Buffer.from(s.replace(/=([0-9A-Fa-f]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16))), "latin1");
export function decodeWords(s) {
  return String(s || "").replace(/(\?=)\s+(=\?)/g, "$1$2").replace(/=\?([^?]+)\?([bq])\?([^?]*)\?=/gi, (_, cs, e, t) =>
    decodeText(e.toLowerCase() === "b" ? Buffer.from(t, "base64") : unQ(t.replace(/_/g, " ")), cs.split("*")[0]));
}
function parseHeaders(txt) {
  const h = {};
  for (const l of txt.replace(/\r?\n[ \t]+/g, " ").split(/\r?\n/)) { const i = l.indexOf(":"); if (i > 0) h[l.slice(0, i).trim().toLowerCase()] ??= l.slice(i + 1).trim(); }
  return h;
}
const param = (v, k) => { const m = String(v || "").match(new RegExp(`;\\s*${k}\\s*=\\s*(?:"([^"]*)"|([^;\\s]+))`, "i")); return m ? m[1] ?? m[2] : ""; };
export function parseFrom(v) {
  const raw = /[\x80-\xff]/.test(v || "") ? Buffer.from(v, "latin1").toString("utf8") : String(v || "");
  const m = raw.match(/<\s*([^<>\s]+@[^<>\s]+)\s*>/) || raw.match(/([^\s<>",;]+@[^\s<>",;]+)/);
  return m ? { addr: m[1].toLowerCase(), name: decodeWords(raw.slice(0, m.index)).replace(/["<]/g, "").trim().slice(0, 100) } : null;
}
// 메일 원문 → { text, html, images }. 앞부분만 받아 잘린 메일도 읽을 수 있는 데까지 읽습니다.
// 그림 형식은 파일 앞부분으로 판단합니다(API가 지원하는 jpeg·png·gif·webp만)
export function sniffImage(b) {
  if (b.length > 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return "image/jpeg";
  if (b.length > 8 && b[0] === 0x89 && b.toString("latin1", 1, 4) === "PNG") return "image/png";
  if (b.length > 6 && b.toString("latin1", 0, 4) === "GIF8") return "image/gif";
  if (b.length > 12 && b.toString("latin1", 0, 4) === "RIFF" && b.toString("latin1", 8, 12) === "WEBP") return "image/webp";
  return "";
}

export function parseMessage(raw) {
  const out = { text: "", html: "", images: [] };
  walk(raw.toString("latin1"), 0, out);
  return out;
}
function walk(src, depth, out) {
  const cut = src.match(/\r?\n\r?\n/); if (!cut || depth > 8) return;
  const h = parseHeaders(src.slice(0, cut.index)), body = src.slice(cut.index + cut[0].length);
  const ct = h["content-type"] || "text/plain", type = ct.split(";")[0].trim().toLowerCase();
  if (type.startsWith("multipart/")) {
    const b = param(ct, "boundary"); if (!b) return;
    const parts = ("\n" + body).split("\n--" + b).slice(1);
    parts.forEach((p, i) => { if (!p.startsWith("--")) walk(p.replace(/^[^\n]*\n/, "").replace(/\r$/, ""), depth + 1, Object.assign(out, { cutOff: i === parts.length - 1 })); });
    return;
  }
  if (/^attachment/i.test(h["content-disposition"] || "")) return;
  const enc = (h["content-transfer-encoding"] || "").toLowerCase();
  const data = () => enc === "base64" ? Buffer.from(body.replace(/[^A-Za-z0-9+/=]/g, ""), "base64") : enc === "quoted-printable" ? unQ(body.replace(/=[ \t]*\r?\n/g, "")) : Buffer.from(body, "latin1");
  if (type === "text/plain" && !out.text) out.text = decodeText(data(), param(ct, "charset"));
  else if (type === "text/html" && !out.html) out.html = decodeText(data(), param(ct, "charset"));
  else if (/^image\//.test(type) && !out.cutOff) { const buf = data(), t = sniffImage(buf); if (t) out.images.push({ type: t, buf }); } // 메일의 형식 표시가 틀린 경우가 많아 내용으로 판단
}

/* ---------- 본문에서 서명 부분만 ---------- */
const ENT = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " ", middot: "·", bull: "•", copy: "©", reg: "®", ndash: "–", mdash: "—" };
export function htmlToText(html) {
  let s = html.replace(/<!--[\s\S]*?-->/g, "").replace(/<(style|script|head|title)\b[\s\S]*?<\/\1\s*>/gi, "");
  const q = s.search(/<blockquote\b|<[^>]+class="?gmail_quote|<[^>]+id="?(?:divRplyFwdMsg|appendonsend)/i); // 인용된 이전 메일
  if (q > 0 && s.slice(0, q).replace(/<[^>]*>|&nbsp;|\s/g, "")) s = s.slice(0, q);
  return s.replace(/\s+/g, " ").replace(/<(br|\/p|\/div|\/tr|\/li|\/h\d|\/table)\b[^>]*>/gi, "\n").replace(/<\/t[dh]\s*>/gi, "  ").replace(/<[^>]*>/g, "")
    .replace(/&(#x?[0-9a-f]+|[a-z]+);/gi, (m, e) => { if (e[0] !== "#") return ENT[e.toLowerCase()] ?? m; const n = /^#x/i.test(e) ? parseInt(e.slice(2), 16) : +e.slice(1); return n > 0 && n < 0x110000 ? String.fromCodePoint(n) : ""; });
}
const HDR1 = /^\W*(From|보낸\s?사람|발신(자|인)?|差出人|发件人)\W*\s*:/i, HDR2 = /^\W*(Sent|To|Date|Cc|Subject|보낸\s?날짜|날짜|받는\s?사람|수신(자|인)?|참조|제목|送信日時|宛先|发送时间|收件人)\W*\s*:/i;
export function dropQuoted(text) {
  const L = text.replace(/\r/g, "").split("\n");
  for (let i = 0; i < L.length; i++) {
    const l = L[i].trim(), two = l + " " + (L[i + 1] || "").trim();
    if (/^-{2,}\s*(Original|Forwarded|원본|전달)/i.test(l) || /^On\b.{5,200}\bwrote:$/i.test(l) || /^On\b.{5,250}\bwrote:$/i.test(two) || /님이\s*(작성|쓴 글)\s*:?$/.test(l)
      || (HDR1.test(l) && L.slice(i + 1, i + 5).some(x => HDR2.test(x)))) return L.slice(0, i).join("\n");
  }
  return L.filter(l => !/^\s*>/.test(l)).join("\n");
}
const PHONE = /(?:\+|\(|\b)\d[\d\s().\-/]{6,}\d/;
export const hasPhone = s => (s.replace(/\d{4}\s?[-./년]\s?\d{1,2}\s?[-./월]\s?\d{1,2}/g, "").match(new RegExp(PHONE, "g")) || []).some(x => x.replace(/\D/g, "").length >= 8);
const CLOSING = /^(감사합니다|고맙습니다|수고하세요|.{0,20}(드림|올림|배상)|(with )?(best|kind|warm|many)?\s*(regards|wishes|thanks)|(yours )?(sincerely|faithfully|truly)|thank you|cheers).{0,12}$/i;
export function signatureOf(msg) {
  const top = dropQuoted(msg.text.trim() ? msg.text : htmlToText(msg.html));
  let L = top.split("\n").map(l => l.replace(/[\s ​]+/g, " ").trim());
  const d = L.findLastIndex(l => l === "--"); if (d >= 0 && L.slice(d + 1).some(Boolean)) L = L.slice(d + 1);
  L = L.filter(l => l && l.length <= 200).slice(-30); // 긴 줄은 본문이나 보안 고지문
  const c = L.findLastIndex(l => CLOSING.test(l));
  if (c >= 0 && hasPhone(L.slice(c).join("\n"))) L = L.slice(c); // 맺음말 앞의 본문은 보내지 않습니다
  return L.join("\n").slice(0, 3000);
}

/* ---------- 거르기 ---------- */
export function isBulk(h, addr) {
  return !!(h["list-unsubscribe"] || h["list-id"]) || /bulk|list|junk/i.test(h.precedence || "") || (h["auto-submitted"] && !/^no$/i.test(h["auto-submitted"]))
    || /^(no-?_?\.?reply|do-?not-?reply|mailer-daemon|postmaster|newsletters?|news|notifications?|notify|alerts?|bounces?|webmaster|system)([-+._].*)?@/i.test(addr);
}
