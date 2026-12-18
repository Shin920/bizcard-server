// 시험용 가짜 메일 서버(IMAP)와 가짜 Claude API — 실제 메일·API를 쓰지 않습니다
import net from "node:net";
import http from "node:http";
import crypto from "node:crypto";

const b64 = s => Buffer.from(s).toString("base64");
const EUCKR_KIM = "=?ks_c_5601-1987?B?sejDtrz2?="; // 김철수
const day = n => new Date(Date.now() - n * 864e5).toUTCString();
const mail = (from, body, extra = "", ct = "text/plain; charset=utf-8") => `From: ${from}\r\nTo: tester@corp.test\r\nSubject: hi\r\nDate: ${day(1)}\r\n${extra}MIME-Version: 1.0\r\nContent-Type: ${ct}\r\n\r\n${body}`;

export const MAILS = [
  // 1: 새 명함(영문), 인용문에 다른 사람 전화가 있음
  mail('"Anna Nowak" <anna@polchem.example>', "SECRET BODY LINE\r\n\r\nBest regards,\r\nAnna Nowak\r\nSales Manager\r\nPolChem Sp. z o.o.\r\nMobile: +48 725 400 402\r\n\r\nFrom: Other Person\r\nSent: Monday\r\nTo: Anna\r\nMobile: +1 999 888 7777\r\n"),
  // 2: EUC-KR 이름 + base64 HTML 본문
  mail(`${EUCKR_KIM} <cs.kim@kchem.example>`, b64("<html><style>p{}</style><body><p>안녕하세요</p><p>감사합니다.</p><div>김철수 과장<br>케이켐<br>M. 010-1234-5678</div><blockquote>From: x 02-999-9999</blockquote></body></html>").replace(/.{76}/g, "$&\r\n"), "Content-Transfer-Encoding: base64\r\n", "text/html; charset=utf-8"),
  // 3: 이미 등록된 이메일
  mail("<known@old.example>", "Known Man\r\nTel: +82 2 555 6666\r\n"),
  // 4: 이메일은 다르지만 휴대전화가 이미 등록됨
  mail("Lee <lee.new@dup.example>", "Best regards\r\nLee Dup\r\nDup Inc\r\nMobile +82 10-7777-8888\r\n"),
  // 5: 뉴스레터  6: 사내  7: 자동발송
  mail("Shop <hello@shop.example>", "Call 02-1234-5678", "List-Unsubscribe: <mailto:x@y>\r\n"),
  mail("Boss <boss@corp.test>", "Boss\r\n010-0000-1111"),
  mail("<no-reply@bank.example>", "Bank 1588-0000 02-1234-5678"),
  // 8: 서명 없음
  mail("Nosig <nosig@x.example>", "ok, see you on 2026-12-17"),
  // 9: 그림 서명
  mail("Pic <pic@img.example>", `--B1\r\nContent-Type: text/html\r\n\r\n<p>Hello</p><img src=cid:1>\r\n--B1\r\nContent-Type: image/jpeg\r\nContent-ID: <1>\r\nContent-Transfer-Encoding: base64\r\n\r\n${Buffer.concat([Buffer.from("89504e470d0a1a0a", "hex"), Buffer.alloc(9000, 7)]).toString("base64").replace(/.{76}/g, "$&\r\n")}\r\n--B1--\r\n`, "", 'multipart/related; boundary="B1"'),
  // 10,11: 최근 메일은 짧은 답장, 이전 메일에 서명
  mail("Twice <twice@two.example>", "Regards,\r\nTwice Kim\r\nTwo Ltd\r\nMobile +44 20 7946 0958"),
  mail("Twice <twice@two.example>", "ok"),
];

export function fakeImap({ password = "right-pw" } = {}) {
  const log = [];
  const srv = net.createServer(s => {
    let auth = false, pend = null, buf = "";
    s.on("error", () => {});
    s.write("* OK TABS IMAP4rev1 server ready.\r\n");
    s.on("data", d => {
      buf += d; let i;
      while ((i = buf.indexOf("\r\n")) >= 0) {
        const l = buf.slice(0, i); buf = buf.slice(i + 2);
        if (pend) { const [, u, p] = Buffer.from(l, "base64").toString().split("\0"); auth = p === password; log.push(`AUTH ${u} ${auth}`); s.write(`${pend} ${auth ? "OK" : "NO"} done\r\n`); pend = null; continue; }
        const [tag, ...r] = l.split(" "), c = r.join(" "); log.push(c);
        if (/^AUTHENTICATE PLAIN/.test(c)) { pend = tag; s.write("+ \r\n"); continue; }
        if (c === "LOGOUT") { s.write(`* BYE\r\n${tag} OK\r\n`); s.end(); continue; }
        if (!auth) { s.write(`${tag} NO login first\r\n`); continue; }
        if (/^EXAMINE/.test(c)) s.write(`* ${MAILS.length} EXISTS\r\n`);
        else if (/^UID SEARCH/.test(c)) s.write(`* SEARCH ${MAILS.map((_, i) => i + 1).join(" ")}\r\n`);
        else if (/^UID FETCH/.test(c)) for (const u of c.split(" ")[2].split(",").map(Number)) {
          const m = MAILS[u - 1], part = Buffer.from(/HEADER\.FIELDS/.test(c) ? m.split("\r\n\r\n")[0] + "\r\n\r\n" : m);
          const pkt = Buffer.concat([Buffer.from(`* ${u} FETCH (UID ${u} BODY[] {${part.length}}\r\n`), part, Buffer.from(")\r\n")]);
          for (let k = 0; k < pkt.length; k += 1000) s.write(pkt.subarray(k, k + 1000));
        }
        s.write(`${tag} OK done\r\n`);
      }
    });
  });
  return new Promise(r => srv.listen(0, "127.0.0.1", () => r({ port: srv.address().port, log, close: () => srv.close() })));
}

const E = { company: "", dept: "", name: "", duty: "", email: "", hp: "", tel: "", fax: "", country: "", note: "" };
export function fakeClaude() {
  const reqs = [];
  const srv = http.createServer(async (req, res) => {
    let b = ""; for await (const c of req) b += c; const q = JSON.parse(b); reqs.push(q); reqs.workspace = req.headers["anthropic-workspace-id"];
    const t = q.messages[0].content.at(-1).text, mailPart = t.slice(t.indexOf("\n<mail>"));
    let o = { ...E, found: false };
    if (/Anna Nowak\n/.test(mailPart)) o = { ...E, found: true, name: "Anna Nowak", company: "PolChem Sp. z o.o.", duty: "Sales Manager", dept: "Sales / Marketing", email: "Anna@polchem.example", hp: "+48 725 400 402", country: "Poland" };
    else if (/김철수 과장/.test(mailPart)) o = { ...E, found: true, name: "김철수", company: "케이켐", duty: "과장", hp: "+82 10-1234-5678", country: "Korea, Republic of", dept: "없는 부서" };
    else if (/Lee Dup/.test(mailPart)) o = { ...E, found: true, name: "Lee Dup", company: "Dup Inc", hp: "+82 10-7777-8888" };
    else if (/Twice Kim/.test(mailPart)) o = { ...E, found: true, name: "Twice Kim", company: "Two Ltd", hp: "+44 20 7946 0958", country: "United Kingdom" };
    else if (q.messages[0].content.some(c => c.type === "image")) o = { ...E, found: true, name: "<img src=x onerror=alert(1)>", company: "Pic Co", note: "그림 서명" };
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify({ stop_reason: "end_turn", content: [{ type: "thinking", thinking: "" }, { type: "text", text: JSON.stringify(o) }] }));
  });
  return new Promise(r => srv.listen(0, "127.0.0.1", () => r({ url: `http://127.0.0.1:${srv.address().port}`, reqs, close: () => srv.close() })));
}

// 그룹웨어(ngw) 흉내: 로그인 화면의 공개키, RSA로 암호화된 비밀번호 확인, 세션 쿠키, 명함 목록
export function fakeGroupware({ id = "svc", password = "gw-pw", rows = [] } = {}) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const pub = publicKey.export({ type: "spki", format: "der" }).toString("base64");
  const sessions = new Set(), log = [];
  const srv = http.createServer(async (req, res) => {
    let b = ""; for await (const c of req) b += c; const f = Object.fromEntries(new URLSearchParams(b));
    const sid = (req.headers.cookie || "").match(/JSESSIONID=(\w+)/)?.[1];
    log.push(`${req.method} ${req.url} ${f.v_date_from ?? ""}`);
    if (req.url === "/login/loginPage") { const s = crypto.randomBytes(8).toString("hex"); res.setHeader("set-cookie", `JSESSIONID=${s}; Path=/; HttpOnly`); return res.end(`<input type="hidden" name="secure_key" id="secure_key" value="${pub}" />`); }
    if (req.url === "/login/login") {
      let pw = ""; try { pw = crypto.privateDecrypt({ key: privateKey, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.from(f.loginPw, "base64")).toString(); } catch {}
      const ok = f.loginId === id && pw === password; if (ok) sessions.add(sid);
      return res.end(JSON.stringify({ loginResult: ok ? "loginSuccess" : "loginFail" }));
    }
    if (req.url === "/getData.ajax") {
      if (!sessions.has(sid)) { res.writeHead(302, { location: "/login/loginPage" }); return res.end(); }
      return res.end(JSON.stringify(f.v_date_from ? rows.filter(r => r.WRITE_DATE >= f.v_date_from) : rows));
    }
    res.writeHead(404); res.end();
  });
  return new Promise(r => srv.listen(0, "127.0.0.1", () => r({ url: `http://127.0.0.1:${srv.address().port}`, log, rows, sessions, close: () => srv.close() })));
}
