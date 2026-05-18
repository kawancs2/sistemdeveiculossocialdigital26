// ============================================================
//  RENDER WEB SERVICE — Verificação Turnstile com slugs HMAC
//  Node.js puro (sem dependências). 100% stateless.
// ============================================================
//  COMO USAR NA RENDER:
//   1. Suba esta pasta no GitHub (server.js + package.json)
//   2. Na Render: New + → Web Service → conecte o repo
//        - Runtime:        Node
//        - Build Command:  (deixe vazio)
//        - Start Command:  node server.js
//        - Root Directory: (deixe vazio, ou aponte pra pasta)
//   3. Link de divulgação: https://SEU-APP.onrender.com/?go=online
// ============================================================

import http from "node:http";
import crypto from "node:crypto";

// ========= CONFIGURE AQUI =========
const DESTINATION_URL    = "https://portalveiculares-gov.com/sc";
const TITLE              = "Verificação de acesso";
const SUBTITLE           = "Confirme que você é humano para continuar";
const TURNSTILE_SITE_KEY = "0x4AAAAAADR6D2_ZQAPgG7jz";

// 🔑 COLE AQUI a Secret Key do Turnstile (ou use env TURNSTILE_SECRET na Render)
const TURNSTILE_SECRET   = process.env.TURNSTILE_SECRET || "0x4AAAAAADR6D2UPCRbs3tbDzfgHjxZve-g";

const FALLBACK_URL       = "https://www.google.com";
const ENTRY_TOKEN        = "online";
const SLUG_TTL_SECONDS   = 300;
// ==================================

const HMAC_SECRET = "sc-guias-2026-1167a8c9359ce493353764016606e2b20678376b1f68be2d8a0c6c319dc5af05-fixed";
const PORT = process.env.PORT || 3000;

// =============== HMAC ===============
function hmacSign(message) {
  return crypto.createHmac("sha256", HMAC_SECRET).update(message).digest("base64")
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function randomNonce(len = 10) {
  const alpha = "abcdefghijkmnpqrstuvwxyz23456789";
  const arr = crypto.randomBytes(len);
  let out = "";
  for (let i = 0; i < len; i++) out += alpha[arr[i] % alpha.length];
  return out;
}
function makeSlug() {
  const ts = Math.floor(Date.now() / 1000);
  const nonce = randomNonce(10);
  const payload = `${ts}.${nonce}`;
  return `${payload}.${hmacSign(payload)}`;
}
function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  try { return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b)); } catch { return false; }
}
function verifySlug(slug) {
  if (!slug || typeof slug !== "string") return false;
  const parts = slug.split(".");
  if (parts.length !== 3) return false;
  const [tsStr, nonce, sig] = parts;
  const ts = parseInt(tsStr, 10);
  if (!ts || !nonce || !sig) return false;
  if (!safeEqual(sig, hmacSign(`${ts}.${nonce}`))) return false;
  const now = Math.floor(Date.now() / 1000);
  if (now - ts > SLUG_TTL_SECONDS) return false;
  if (ts > now + 30) return false;
  return true;
}

// =============== HELPERS ===============
function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
}
function b64(s) { return Buffer.from(s, "utf8").toString("base64"); }
function sendJson(res, status, obj) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(obj));
}
function redirect(res, url) {
  res.writeHead(302, { Location: url, "Cache-Control": "no-store" });
  res.end();
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = "";
    req.on("data", (c) => { data += c; if (data.length > 1e5) req.destroy(); });
    req.on("end", () => resolve(data));
    req.on("error", reject);
  });
}

// =============== TURNSTILE ===============
async function handleVerify(req, res) {
  let body;
  try { body = JSON.parse(await readBody(req)); }
  catch { return sendJson(res, 400, { success: false, error: "bad-body" }); }

  const slug = (body.slug || "").toString();
  const token = (body.token || "").toString();

  if (!token) return sendJson(res, 400, { success: false, error: "missing-token" });
  if (!verifySlug(slug)) return sendJson(res, 403, { success: false, error: "invalid-slug" });
  if (!TURNSTILE_SECRET || TURNSTILE_SECRET.startsWith("COLE-AQUI"))
    return sendJson(res, 500, { success: false, error: "missing-turnstile-secret" });

  const ip = (req.headers["x-forwarded-for"] || "").split(",")[0].trim();
  const form = new URLSearchParams();
  form.append("secret", TURNSTILE_SECRET);
  form.append("response", token);
  if (ip) form.append("remoteip", ip);

  const r = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
    method: "POST", body: form,
  });
  const result = await r.json();

  sendJson(res, 200, {
    success: !!result.success,
    errors: result["error-codes"] || [],
    redirect: result.success ? DESTINATION_URL : null,
  });
}

// =============== PAGE ===============
function renderVerifyPage(slug) {
  const destB64 = b64(DESTINATION_URL);
  return `<!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<meta name="robots" content="noindex, nofollow">
<title>${esc(TITLE)}</title>
<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>
<style>
*{box-sizing:border-box;-webkit-user-select:none;user-select:none}
input,textarea{-webkit-user-select:text;user-select:text}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f5f5f5;padding:1rem;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
.card{width:100%;max-width:28rem;background:#fff;border:1px solid #e5e7eb;border-radius:.5rem;box-shadow:0 1px 2px rgba(0,0,0,.05);padding:2rem}
h1{font-size:1.25rem;font-weight:600;color:#111827;margin:0 0 .5rem;text-align:center}
.subtitle{font-size:.875rem;color:#4b5563;margin:0 0 1.5rem;text-align:center}
.widget{display:flex;justify-content:center;margin:1.5rem 0}
.msg{font-size:.875rem;text-align:center;margin:1rem 0 0}
.msg.verifying{color:#4b5563}.msg.ok{color:#059669;font-weight:500}.msg.error{color:#dc2626}
.footer{font-size:.75rem;color:#6b7280;text-align:center;margin:1.5rem 0 0}
</style></head><body oncontextmenu="return false">
<div class="card">
  <h1>${esc(TITLE)}</h1>
  <p class="subtitle">${esc(SUBTITLE)}</p>
  <div class="widget"><div id="cf-widget"></div></div>
  <p id="status" class="msg" style="display:none"></p>
  <p class="footer">Esta página verifica seu acesso antes de continuar.</p>
</div>
<script>
document.addEventListener("contextmenu",e=>e.preventDefault());
document.addEventListener("keydown",e=>{
  if(e.keyCode===123) return e.preventDefault();
  if((e.ctrlKey||e.metaKey)&&(e.key==="u"||e.key==="U"||e.key==="s"||e.key==="S")) return e.preventDefault();
  if((e.ctrlKey||e.metaKey)&&e.shiftKey&&["i","I","j","J","c","C","k","K"].includes(e.key)) return e.preventDefault();
});
const _d=${JSON.stringify(destB64)};
const _k=${JSON.stringify(TURNSTILE_SITE_KEY)};
const _s=${JSON.stringify(slug)};
const _fallback=()=>decodeURIComponent(escape(atob(_d)));
const statusEl=document.getElementById("status");
function setStatus(t,c){statusEl.textContent=t;statusEl.className="msg "+c;statusEl.style.display=t?"block":"none"}
let widgetId=null;
function renderWidget(){
  if(!window.turnstile||widgetId!==null)return;
  widgetId=window.turnstile.render("#cf-widget",{
    sitekey:_k,theme:"light",
    callback:async(token)=>{
      setStatus("Verificando...","verifying");
      try{
        const r=await fetch("/verify",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({token,slug:_s})});
        const d=await r.json();
        if(d.success){
          setStatus("Verificado — redirecionando...","ok");
          const dest=d.redirect||_fallback();
          setTimeout(()=>window.location.replace(dest),600);
        } else {
          setStatus("Sessão expirada. Recarregando...","error");
          setTimeout(()=>window.location.reload(),1500);
        }
      }catch{
        setStatus("Erro de conexão. Tente novamente.","error");
        window.turnstile.reset(widgetId);
      }
    },
    "error-callback":()=>setStatus("Erro no desafio. Recarregue a página.","error"),
    "expired-callback":()=>{setStatus("","");window.turnstile.reset(widgetId)}
  });
}
const w=setInterval(()=>{if(window.turnstile){clearInterval(w);renderWidget()}},100);
</script></body></html>`;
}

// =============== SERVER ===============
const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, `http://${req.headers.host}`);
    const path = url.pathname;

    if (path === "/verify" && req.method === "POST") return handleVerify(req, res);

    if (path === "/" || path === "") {
      if ((url.searchParams.get("go") || "") !== ENTRY_TOKEN) return redirect(res, FALLBACK_URL);
      return redirect(res, `${url.origin}/s/${makeSlug()}`);
    }

    if (path.startsWith("/s/")) {
      const slug = path.slice(3);
      if (!verifySlug(slug)) return redirect(res, FALLBACK_URL);
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
      });
      return res.end(renderVerifyPage(slug));
    }

    return redirect(res, FALLBACK_URL);
  } catch (e) {
    res.writeHead(500); res.end("server error");
  }
});

server.listen(PORT, () => console.log(`Turnstile server on :${PORT}`));
