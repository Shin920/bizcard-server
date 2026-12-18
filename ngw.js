// 그룹웨어(ngw) 명함관리 목록 읽기 — 외부 패키지 없음, 읽기 전용
// 로그인: 로그인 화면의 공개키(secure_key)로 비밀번호를 RSA(PKCS#1 v1.5) 암호화해 /login/login 에 보냅니다.
// 목록: 명함관리 화면과 같은 조회(queryId ga.S_GA_BUSINESSCARD_CUST)를 /getData.ajax 로 부릅니다.
import crypto from "node:crypto";

export class Groupware {
  constructor({ url, id, pw, timeout = 180000 }) {
    this.url = url.replace(/\/+$/, ""); this.id = id; this.pw = pw; this.timeout = timeout; this.jar = new Map();
  }
  async req(p, form) {
    const r = await fetch(this.url + p, {
      method: form ? "POST" : "GET", redirect: "manual", signal: AbortSignal.timeout(this.timeout),
      headers: { cookie: [...this.jar].map(([k, v]) => `${k}=${v}`).join("; "), "x-requested-with": "XMLHttpRequest", ...(form ? { "content-type": "application/x-www-form-urlencoded; charset=UTF-8" } : {}) },
      body: form ? new URLSearchParams(form) : undefined,
    });
    for (const c of r.headers.getSetCookie?.() || []) { const m = c.match(/^([^=;]+)=([^;]*)/); if (m) this.jar.set(m[1].trim(), m[2]); }
    return r;
  }
  async login() {
    this.jar.clear();
    const html = await (await this.req("/login/loginPage")).text();
    const key = html.match(/id=["']secure_key["'][^>]*value=["']([A-Za-z0-9+/=]+)["']/)?.[1] || html.match(/value=["']([A-Za-z0-9+/=]{200,})["'][^>]*id=["']secure_key["']/)?.[1];
    if (!key) throw new Error("그룹웨어 로그인 화면을 읽지 못했습니다.");
    const pem = `-----BEGIN PUBLIC KEY-----\n${key.match(/.{1,64}/g).join("\n")}\n-----END PUBLIC KEY-----\n`;
    const loginPw = crypto.publicEncrypt({ key: pem, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.from(this.pw, "utf8")).toString("base64");
    const j = await (await this.req("/login/login", { loginLang: "KO", loginId: this.id, loginPw })).json().catch(() => ({}));
    if (!/^loginSuccess/.test(j.loginResult || "")) { this.jar.clear(); throw Object.assign(new Error(`그룹웨어 로그인 실패 (${j.loginResult || "응답 없음"})`), { auth: true }); }
    // 브라우저처럼 첫 화면과 명함관리 화면을 열어 세션에 회사·메뉴 정보를 채웁니다
    for (const p of ["/", "/Page?menu_code=ga_businesscard_cust_search"]) await (await this.req(p)).arrayBuffer().catch(() => {});
  }
  // from·to: 'YYYY-MM-DD' (작성일 기준). 둘 다 비우면 전체
  async cards(from = "", to = "") {
    const form = { queryId: "ga.S_GA_BUSINESSCARD_CUST", v_businesscard_no: "", v_writer: "", v_country: "", v_continent: "", v_category_code: "", v_company: "", v_name: "", v_email: "", v_date_from: from, v_date_to: to, function_name: "f_search" };
    let why = "";
    for (let i = 0; i < 2; i++) {
      if (!this.jar.size) await this.login();
      const r = await this.req("/getData.ajax", form), t = await r.text().catch(() => "");
      if (r.status === 200 && t.trimStart().startsWith("[")) return JSON.parse(t);
      let msg = ""; try { msg = JSON.parse(t).error_msg || ""; } catch {}
      why = `HTTP ${r.status}${r.headers.get("location") ? " → " + r.headers.get("location") : ""}${msg ? ", " + msg : t ? ", " + t.replace(/<[^>]*>/g, " ").replace(/\s+/g, " ").trim().slice(0, 120) : ""}`;
      this.jar.clear(); // 세션 만료 → 다시 로그인
    }
    throw new Error(`그룹웨어 명함 목록을 읽지 못했습니다 (${why}).`);
  }
}
