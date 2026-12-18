// 아티팩트 런타임(window.claude.use)을 이 서버의 API로 대신하는 연결층.
// index.html의 앱 코드는 원본 그대로 이 인터페이스를 부릅니다.
(() => {
  const ME = window.__ME || {};
  // 로그인한 계정 이름을 등록자 이름으로 씁니다(같은 브라우저를 여러 사람이 써도 섞이지 않게).
  try { if (ME.name) localStorage.setItem("bc_name", ME.name); } catch {}

  const err = (code, msg) => Object.assign(new Error(msg || code), { code });
  async function call(method, url, body, headers = {}) {
    const r = await fetch(url, { method, body, credentials: "same-origin", headers: { "x-bc": "1", ...headers } });
    if (r.status === 401) { location.href = "/login"; throw err("unauthorized"); }
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw err(j?.error?.code || "http_" + r.status, j?.error?.message);
    return j;
  }
  const json = (m, u, o) => call(m, u, o === undefined ? undefined : JSON.stringify(o), o === undefined ? {} : { "content-type": "application/json" });

  /* 실시간: 서버가 바뀐 컬렉션 이름을 알려 주면 다시 불러옵니다 */
  const subs = {}; let es = null;
  function listen() {
    if (es) return;
    es = new EventSource("/api/events");
    es.onmessage = e => { try { const { col } = JSON.parse(e.data); (subs[col] || []).forEach(f => f()); } catch {} };
    es.onopen = () => Object.values(subs).flat().forEach(f => f()); // 다시 연결되면 맞춰 놓기
  }

  const db = {
    collection(col) {
      return {
        onSnapshot(cb, onErr) {
          let busy = false, again = false;
          const pull = async () => {
            if (busy) { again = true; return; }
            busy = true;
            try {
              do { again = false; const j = await json("GET", "/api/db/" + col); cb({ docs: j.docs.map(d => ({ id: d.id, data: () => d.data })) }); } while (again);
            } catch (e) { if (e.code !== "unauthorized") onErr?.(e); }
            finally { busy = false; }
          };
          (subs[col] ||= []).push(pull); listen(); pull();
          return () => { subs[col] = subs[col].filter(f => f !== pull); };
        },
      };
    },
    doc(p) {
      const [col, id] = p.split("/"), u = `/api/db/${encodeURIComponent(col)}/${encodeURIComponent(id)}`;
      return { set: d => json("PUT", u, d), delete: () => json("DELETE", u) };
    },
  };

  const assets = {
    upload: blob => call("POST", "/api/assets", blob, { "content-type": blob.type || "image/jpeg" }),
    delete: id => json("DELETE", "/api/assets/" + encodeURIComponent(id)),
  };

  const b64 = blob => new Promise((res, rej) => { const fr = new FileReader(); fr.onload = () => res(String(fr.result).split(",")[1]); fr.onerror = rej; fr.readAsDataURL(blob); });
  const sample = {
    limits: async () => ({ images: !!ME.ai }),
    // 프롬프트는 서버에 고정돼 있어 첫 인자는 쓰지 않습니다.
    json: async (_prompt, { images = [] } = {}) => {
      const imgs = await Promise.all(images.slice(-4).map(async b => ({ type: b.type || "image/jpeg", data: await b64(b) })));
      return (await json("POST", "/api/read", { images: imgs })).result;
    },
  };

  const downloads = {
    save: async ({ filename, data }) => {
      const u = URL.createObjectURL(data), a = document.createElement("a");
      a.href = u; a.download = filename; document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(u), 10000);
    },
  };

  // 받은 메일 서명에서 찾은 명함 후보
  const mail = {
    get: () => json("GET", "/api/mail"),
    scan: force => json("POST", "/api/mail/scan", { force: !!force }),
    skip: id => json("POST", "/api/mail/skip", { id }),
    add: (items, writer) => json("POST", "/api/mail/add", { items, writer }),
  };

  const user = { me: async () => ({ id: ME.id, name: ME.name, canEdit: !!ME.admin }) };

  const mods = { db, assets, sample, downloads, user, ...(ME.mail ? { mail } : {}) };
  window.claude = { use: async n => { if (!mods[n]) throw err("unknown_capability"); return mods[n]; } };
})();
