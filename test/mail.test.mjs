// 실행: node --test test/
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { spawn } from "node:child_process";
import { fakeImap, fakeClaude, fakeGroupware } from "./fakes.mjs";
import { signatureOf, parseFrom, hasPhone, isBulk } from "../mail.js";

const root = path.resolve(import.meta.dirname, ".."), PORT = 3900 + Math.floor(Math.random() * 90), BASE = `http://127.0.0.1:${PORT}`;
const H = { "content-type": "application/json", "x-bc": "1" };
const post = (u, b, cookie = "") => fetch(BASE + u, { method: "POST", headers: { ...H, cookie }, body: JSON.stringify(b) });
const get = async (u, cookie) => (await fetch(BASE + u, { headers: { cookie } })).json();
const sid = r => r.headers.get("set-cookie").split(";")[0];

test("서명 추출 규칙", () => {
  const sig = signatureOf({ text: "본문 비밀 이야기\n\n감사합니다.\n홍길동 드림\nT. 02-123-4567\n\n2026년 12월 1일 (화) 오후 3:00, 김 <a@b.c>님이 작성:\n> 010-9999-9999", html: "" });
  assert.match(sig, /홍길동/); assert.match(sig, /02-123-4567/); assert.doesNotMatch(sig, /비밀|9999/);
  assert.equal(hasPhone("2026-12-17 회의"), false); assert.equal(hasPhone("M +82 10.1234.5678"), true);
  assert.deepEqual(parseFrom('"Kim, A" <A.Kim@X.com>'), { addr: "a.kim@x.com", name: "Kim, A" });
  assert.equal(isBulk({}, "no-reply@x.com"), true); assert.equal(isBulk({}, "newsom@x.com"), false);
});

test("메일 로그인 → 후보 → 등록 → 개수 감소", async t => {
  const imap = await fakeImap(), ai = await fakeClaude(), data = fs.mkdtempSync(path.join(os.tmpdir(), "bizcard-"));
  const salt = "ab".repeat(16), hash = crypto.scryptSync("old1234", salt, 32).toString("hex");
  fs.writeFileSync(path.join(data, "users.json"), JSON.stringify({ uold: { name: "신과장", salt, hash } }));
  fs.writeFileSync(path.join(data, "store.json"), JSON.stringify({ cards: {}, people: { uold: { name: "신과장", items: { c1: { name: "Known Man", email: "known@old.example" }, c2: { name: "다른 표기", hp: "010-7777-8888" } } } } }));
  const env = { ...process.env, PORT, HOST: "127.0.0.1", DATA_DIR: data, ANTHROPIC_API_KEY: "test", ANTHROPIC_WORKSPACE_ID: "wrkspc_test", ANTHROPIC_BASE_URL: ai.url, MAIL_HOST: "127.0.0.1", MAIL_PORT: imap.port, MAIL_SECURE: "0", MAIL_DOMAIN: "corp.test", ADMINS: "tester@corp.test" };
  let out = ""; const srv = spawn(process.execPath, ["server.js"], { cwd: root, env }); srv.stdout.on("data", d => out += d); srv.stderr.on("data", d => out += d);
  t.after(() => { srv.kill(); imap.close(); ai.close(); fs.rmSync(data, { recursive: true, force: true }); });
  for (let i = 0; i < 50; i++) { try { await fetch(BASE + "/healthz"); break; } catch { await new Promise(r => setTimeout(r, 100)); } }

  // 로그인 판단
  assert.equal((await post("/api/login", { email: "a@gmail.com", password: "right-pw" })).status, 400);
  assert.equal((await post("/api/login", { name: "신과장", password: "old1234" })).status, 400, "이름 로그인은 막힘");
  assert.equal((await post("/api/login", { email: "tester@corp.test", password: "wrong" })).status, 401);
  assert.equal((await post("/api/login", { email: "tester@corp.test", password: "right-pw" })).status, 409, "처음이면 이름을 물음");
  assert.equal((await post("/api/login", { email: "tester", password: "right-pw", name: "신과장", oldPassword: "nope" })).status, 401);
  const r = await post("/api/login", { email: "tester", password: "right-pw", name: "신과장", oldPassword: "old1234" });
  assert.equal(r.status, 200); const me = sid(r);
  assert.deepEqual(await get("/api/me", me), { id: "uold", name: "신과장", canEdit: true, ai: true }, "기존 계정에 연결");
  for (let i = 0; i < 4; i++) assert.equal((await post("/api/login", { email: "x@corp.test", password: "bad" })).status, 401);
  const before = imap.log.length; assert.equal((await post("/api/login", { email: "x@corp.test", password: "right-pw" })).status, 429);
  assert.equal(imap.log.length, before, "막힌 시도는 메일 서버로 가지 않음");

  // 후보
  const scan = async (c, force) => { let s = await (await post("/api/mail/scan", { force }, c)).json(); while (s.running) { await new Promise(r => setTimeout(r, 100)); s = await get("/api/mail", c); } return s; };
  let s = await scan(me); assert.equal(s.error, "");
  assert.deepEqual(s.items.map(x => x.id).sort(), ["anna@polchem.example", "cs.kim@kchem.example", "pic@img.example", "twice@two.example"]);
  assert.equal(s.dup, 2, "이메일 중복 1 + 휴대전화 중복 1");
  assert.equal(ai.reqs.workspace, "wrkspc_test");
  const kim = s.items.find(x => x.id.startsWith("cs.kim")); assert.equal(kim.email, "cs.kim@kchem.example"); assert.equal(kim.dept, "");
  const sent = JSON.stringify(ai.reqs); assert.doesNotMatch(sent, /SECRET BODY|999 888|999-9999/); assert.match(sent, /보낸 사람: 김철수/);
  assert.ok(ai.reqs.some(q => q.messages[0].content.some(c => c.type === "image" && c.source.media_type === "image/png")), "형식 표시가 틀린 그림도 내용대로 보냄");
  assert.ok(!imap.log.some(l => /SELECT|STORE/.test(l) || (/FETCH/.test(l) && !/PEEK/.test(l))), "읽음 표시를 바꾸지 않음");

  // 확인 페이지와 서명 원문
  const pg = await (await fetch(BASE + "/mail", { headers: { cookie: me } })).text(); assert.match(pg, /window\.__LISTS=/); assert.match(pg, /Sales \/ Marketing/);
  const anna = s.items.find(x => x.id.startsWith("anna")); assert.match(anna.sig, /Anna Nowak[\s\S]*\+48 725/); assert.doesNotMatch(anna.sig, /SECRET BODY/); assert.equal(anna.fromName, "Anna Nowak");

  // 승인: 사용자가 고친 값으로 내 명함에 추가 → 후보에서 빠짐. 남의 후보나 없는 id는 무시
  let ad = await (await post("/api/mail/add", { writer: "W1", items: [{ id: "anna@polchem.example", cat: "원료제조사", duty: "Head of Sales", junk: "x" }, { id: "nobody@x.example" }] }, me)).json();
  assert.equal(ad.added, 1); assert.equal(ad.items.length, 3);
  const doc = (await get("/api/db/people", me)).docs.find(d => d.id === "uold").data, nc = Object.values(doc.items).find(c => c.name === "Anna Nowak");
  assert.equal(nc.cat, "원료제조사"); assert.equal(nc.duty, "Head of Sales"); assert.equal(nc.company, "PolChem Sp. z o.o."); assert.equal(nc.writer, "W1"); assert.equal(nc.junk, undefined);
  assert.match(nc.note, /메일 서명에서 등록/); assert.equal(Object.keys(doc.items).length, 3, "기존 명함 유지");
  ad = await (await post("/api/mail/add", { items: [{ id: "anna@polchem.example" }] }, me)).json(); assert.equal(ad.added, 0, "두 번 추가되지 않음");

  // 제외하면 사라지고, 다시 확인해도 같은 메일을 또 읽지 않음
  s = await (await post("/api/mail/skip", { id: "pic@img.example" }, me)).json(); assert.equal(s.items.length, 2);
  const n = ai.reqs.length; await new Promise(r => setTimeout(r, 5100)); s = await scan(me, true);
  assert.equal(ai.reqs.length, n); assert.equal(s.items.length, 2); assert.equal(s.dup, 3, "방금 승인한 사람도 이미 등록으로 셈");

  // 사진 읽기(기존 기능)도 그대로
  const rd = await post("/api/read", { images: [{ type: "image/png", data: "AAAA" }] }, me); assert.equal(rd.status, 200); assert.equal((await rd.json()).result.company, "Pic Co");
  assert.equal(ai.reqs.at(-1).max_tokens, 2048); assert.ok(ai.reqs.at(-1).output_config.format);

  // 다른 사람에게는 내 후보가 보이지 않고, 비밀번호는 파일·로그에 남지 않음
  const r2 = await post("/api/login", { email: "other@corp.test", password: "right-pw", name: "다른이" }); assert.equal((await get("/api/mail", sid(r2))).items.length, 0);
  assert.equal((await fetch(BASE + "/api/mail")).status, 401);
  for (const f of fs.readdirSync(data).filter(f => f.endsWith(".json"))) assert.doesNotMatch(fs.readFileSync(path.join(data, f), "utf8"), /right-pw/);
  assert.doesNotMatch(out, /right-pw/);

  // 메일 서버 장애는 비밀번호 오류와 구분
  imap.close(); await new Promise(r => setTimeout(r, 200));
  assert.equal((await post("/api/login", { email: "other@corp.test", password: "right-pw" })).status, 503);
});

test("그룹웨어 명함관리에 있는 사람은 후보에서 빠짐", async t => {
  const rows = [
    { GA_BUSINESSCARD_CUST_ID: 1, EMAIL: "Anna@PolChem.example", MOBILE: "", NAME: "Anna Nowak", COMPANY: "PolChem", WRITE_DATE: "2020-01-01" }, // 이메일(대소문자 다름)
    { GA_BUSINESSCARD_CUST_ID: 2, EMAIL: "old@two.example", MOBILE: "+44 (0)20 7946-0958", NAME: "T Kim", COMPANY: "Other", WRITE_DATE: "2020-01-01" }, // 휴대전화
  ];
  const imap = await fakeImap(), ai = await fakeClaude(), ngw = await fakeGroupware({ rows }), data = fs.mkdtempSync(path.join(os.tmpdir(), "bizcard-"));
  const port = PORT + 100, B = `http://127.0.0.1:${port}`;
  const env = { ...process.env, PORT: port, HOST: "127.0.0.1", DATA_DIR: data, ANTHROPIC_API_KEY: "test", ANTHROPIC_BASE_URL: ai.url, MAIL_HOST: "127.0.0.1", MAIL_PORT: imap.port, MAIL_SECURE: "0", MAIL_DOMAIN: "corp.test", NGW_URL: ngw.url, NGW_ID: "svc", NGW_PW: "gw-pw" };
  let out = ""; const srv = spawn(process.execPath, ["server.js"], { cwd: root, env }); srv.stdout.on("data", d => out += d); srv.stderr.on("data", d => out += d);
  t.after(() => { srv.kill(); imap.close(); ai.close(); ngw.close(); fs.rmSync(data, { recursive: true, force: true }); });
  for (let i = 0; i < 50; i++) { try { await fetch(B + "/healthz"); break; } catch { await new Promise(r => setTimeout(r, 100)); } }
  const P = (u, b, c = "") => fetch(B + u, { method: "POST", headers: { ...H, cookie: c }, body: JSON.stringify(b) });
  const me = sid(await P("/api/login", { email: "gw@corp.test", password: "right-pw", name: "그룹" }));
  let s = await (await P("/api/mail/scan", {}, me)).json(); while (s.running) { await new Promise(r => setTimeout(r, 100)); s = await (await fetch(B + "/api/mail", { headers: { cookie: me } })).json(); }
  assert.equal(s.error, ""); assert.deepEqual(s.gw, { n: 2, at: s.gw.at, error: "" });
  assert.deepEqual(s.items.map(x => x.id).sort(), ["cs.kim@kchem.example", "lee.new@dup.example", "pic@img.example"]);
  assert.ok(!ai.reqs.some(q => /Anna Nowak/.test(JSON.stringify(q))), "그룹웨어에 있는 이메일은 메일을 읽지도 않음");
  assert.ok(ngw.log.some(l => /getData/.test(l)), "목록 조회"); assert.ok(ngw.log.some(l => /login\/login/.test(l)));
  assert.match(out, /그룹웨어 명함 2건/); assert.doesNotMatch(out + fs.readFileSync(path.join(data, "ngw.json"), "utf8"), /gw-pw/);
});

test("그룹웨어: 비밀번호 확인, 세션 만료 후 재로그인, 최근분 조회", async t => {
  const { Groupware } = await import("../ngw.js");
  const ngw = await fakeGroupware({ rows: [{ GA_BUSINESSCARD_CUST_ID: 1, WRITE_DATE: "2026-12-18" }, { GA_BUSINESSCARD_CUST_ID: 2, WRITE_DATE: "2020-01-01" }] }); t.after(() => ngw.close());
  await assert.rejects(new Groupware({ url: ngw.url, id: "svc", pw: "bad" }).cards(), /로그인 실패/);
  const g = new Groupware({ url: ngw.url, id: "svc", pw: "gw-pw" });
  assert.equal((await g.cards()).length, 2); ngw.sessions.clear();
  assert.equal((await g.cards("2026-12-15", "2026-12-18")).length, 1, "만료되면 다시 로그인");
  assert.equal(ngw.log.filter(l => l.startsWith("POST /login/login ")).length, 3);
});
