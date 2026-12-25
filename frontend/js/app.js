import { api } from "./api.js";
import { I18N } from "./i18n.js";

// Strict HTML escaper — prevents XSS everywhere
function esc(val) {
  return String(val ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

// Strict safe Markdown subset renderer (escapes ALL HTML first)
function renderSafeMarkdown(md) {
  const safe = esc(md || "");
  const lines = safe.split(/\r?\n/);
  const out = [];
  let inList = false;
  for (const line of lines) {
    if (line.startsWith("### ")) {
      if (inList) { out.push("</ul>"); inList = false; }
      out.push(`<h3>${inlineFormat(line.slice(4))}</h3>`);
    } else if (line.startsWith("## ")) {
      if (inList) { out.push("</ul>"); inList = false; }
      out.push(`<h3>${inlineFormat(line.slice(3))}</h3>`);
    } else if (line.startsWith("- ")) {
      if (!inList) { out.push("<ul>"); inList = true; }
      out.push(`<li>${inlineFormat(line.slice(2))}</li>`);
    } else if (line.trim() === "") {
      if (inList) { out.push("</ul>"); inList = false; }
    } else {
      if (inList) { out.push("</ul>"); inList = false; }
      out.push(`<p>${inlineFormat(line)}</p>`);
    }
  }
  if (inList) out.push("</ul>");
  return out.join("");
}

function inlineFormat(s) {
  return s
    .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
    .replace(/`([^`]+)`/g, "<code>$1</code>");
}

const state = {
  lang: localStorage.getItem("vg_lang") === "en" ? "en" : "fr",
  view: "home",
  user: null,
  staffMfaRecommended: false,
  mfaVerified: false,
  catalogFilters: { domain: "", level: "", kind: "", q: "" },
  standardsFilters: { domain: "", source: "", q: "" },
  currentModuleId: null,
  termHistory: [],
  termHistIdx: -1,
  timerInterval: null,
};

function t(key) {
  return I18N[state.lang][key] || key;
}

function toast(message, kind = "info") {
  const el = document.getElementById("vg-toast");
  if (!el) return;
  el.textContent = message;
  el.className = `vg-toast show ${kind}`;
  clearTimeout(toast._t);
  toast._t = setTimeout(() => { el.className = "vg-toast"; }, 4200);
}

function clearLabTimer() {
  if (state.timerInterval) {
    clearInterval(state.timerInterval);
    state.timerInterval = null;
  }
}

function levelLabel(lvl) {
  return t(`lvl_${lvl}`) || lvl;
}

function domainBadgeClass(dom) {
  return dom === "cyber" ? "vg-badge-cyber" : dom === "netcom" ? "vg-badge-netcom" : "vg-badge-ai";
}

function domainName(dom) {
  if (dom === "cyber") return "Cyber";
  if (dom === "netcom") return "NetCom / 5G";
  return "AI / ML";
}

function renderChrome() {
  document.documentElement.lang = state.lang;
  const footerNote = document.getElementById("vg-footer-note");
  if (footerNote) footerNote.textContent = t("footer_note");

  const nav = document.getElementById("vg-nav");
  const links = [
    ["home", t("nav_home")],
    ["catalog", t("nav_catalog")],
    ["standards", t("nav_standards")],
  ];
  if (state.user) {
    links.push(["progress", t("nav_progress")]);
    links.push(["account", t("nav_account")]);
    if (state.user.role === "creator" || state.user.role === "admin") {
      links.push(["studio", t("nav_studio")]);
    }
    if (state.user.role === "admin") {
      links.push(["admin", t("nav_admin")]);
    }
  }
  nav.innerHTML = links
    .map(
      ([id, label]) =>
        `<button type="button" class="vg-nav-btn ${state.view === id ? "active" : ""}" data-nav="${esc(id)}">${esc(label)}</button>`
    )
    .join("");

  const authChip = document.getElementById("auth-chip");
  if (state.user) {
    authChip.innerHTML = `
      <span class="vg-user-pill">
        <span>${esc(state.user.username)}</span>
        <span class="vg-user-lvl">${esc(state.user.current_level)}</span>
        <span class="vg-mono vg-muted">${esc(state.user.xp)} XP</span>
      </span>
      <button type="button" class="vg-btn vg-btn-ghost vg-btn-sm" id="logout-btn">${esc(t("logout"))}</button>
    `;
    document.getElementById("logout-btn").addEventListener("click", async () => {
      try { await api.logout(); } catch {}
      state.user = null;
      state.staffMfaRecommended = false;
      toast(state.lang === "fr" ? "Session révoquée et déconnectée." : "Session revoked and signed out.", "success");
      navigate("home");
    });
  } else {
    authChip.innerHTML = `<button type="button" class="vg-btn vg-btn-primary vg-btn-sm" data-nav="auth">${esc(t("nav_auth"))}</button>`;
  }

  document.querySelectorAll("[data-nav]").forEach((btn) => {
    btn.addEventListener("click", () => navigate(btn.getAttribute("data-nav")));
  });
}

async function navigate(view, moduleId = null) {
  clearLabTimer();
  state.view = view;
  if (moduleId) state.currentModuleId = moduleId;
  renderChrome();
  const main = document.getElementById("vg-main");
  main.innerHTML = `<div class="vg-card vg-muted">Loading...</div>`;
  try {
    if (view === "home") await renderHome(main);
    else if (view === "catalog") await renderCatalog(main);
    else if (view === "module") await renderModule(main, state.currentModuleId);
    else if (view === "progress") await renderProgress(main);
    else if (view === "standards") await renderStandards(main);
    else if (view === "auth") renderAuth(main);
    else if (view === "account") renderAccountSecurity(main);
    else if (view === "studio") renderStudio(main);
    else if (view === "admin") await renderAdmin(main);
    else await renderHome(main);
  } catch (err) {
    main.innerHTML = `<div class="vg-alert vg-alert-danger">${esc(err.message)}</div>`;
  }
  window.scrollTo({ top: 0, behavior: "instant" });
}

// =============================================================================
// HOME
// =============================================================================
async function renderHome(main) {
  let counts = { modules: 23, standards: 25 };
  try {
    const [cat, std] = await Promise.all([api.catalog(), api.standards()]);
    counts = { modules: cat.count, standards: std.count };
  } catch {}

  const mfaBanner = state.staffMfaRecommended
    ? `<div class="vg-alert vg-alert-warn vg-between">
        <span><strong>${state.lang === "fr" ? "Sécurité Staff :" : "Staff Security:"}</strong> ${
          state.lang === "fr"
            ? "Activez le MFA TOTP (RFC 6238) sur votre compte privilégié."
            : "Enable TOTP MFA (RFC 6238) on your privileged account."
        }</span>
        <button type="button" class="vg-btn vg-btn-amber vg-btn-sm" data-nav="account">${state.lang === "fr" ? "Configurer MFA" : "Setup MFA"}</button>
      </div>`
    : "";

  main.innerHTML = `
    ${mfaBanner}
    <section class="vg-hero">
      <div>
        <span class="vg-kicker">● ${esc(t("hero_kicker"))}</span>
        <h1>${esc(t("hero_title_1"))}<span>${esc(t("hero_title_hl"))}</span>${esc(t("hero_title_2"))}</h1>
        <p>${esc(t("hero_desc"))}</p>
        <div class="vg-hero-actions">
          <button type="button" class="vg-btn vg-btn-primary" data-nav="catalog">${esc(t("cta_catalog"))}</button>
          <button type="button" class="vg-btn" data-nav="${state.user ? "progress" : "auth"}">${esc(state.user ? t("nav_progress") : t("cta_start"))}</button>
          <a href="/openapi.json" target="_blank" rel="noopener noreferrer" class="vg-btn vg-btn-ghost">OpenAPI 3.1</a>
        </div>
        <div class="vg-flex vg-mt" style="gap:1.5rem">
          <div><div class="vg-kpi-val">${esc(counts.modules)}</div><div class="vg-kpi-lbl">${state.lang === "fr" ? "Modules & Labs" : "Modules & Labs"}</div></div>
          <div><div class="vg-kpi-val">${esc(counts.standards)}</div><div class="vg-kpi-lbl">${state.lang === "fr" ? "Standards" : "Standards"}</div></div>
          <div><div class="vg-kpi-val">4</div><div class="vg-kpi-lbl">${state.lang === "fr" ? "Paliers Auto" : "Auto Tiers"}</div></div>
          <div><div class="vg-kpi-val" style="color:var(--green)">A+</div><div class="vg-kpi-lbl">Hardening</div></div>
        </div>
      </div>
      <div class="vg-hero-visual">
        <img src="/assets/logo-hero.jpeg" alt="VectraGrid by CyberAnonymat" />
      </div>
    </section>

    <section class="vg-section">
      <div class="vg-grid-3">
        <div class="vg-card vg-domain-cyber vg-card-click" data-domain-jump="cyber">
          <div class="vg-tag-row"><span class="vg-badge vg-badge-cyber">MITRE ATT&amp;CK · OWASP · CWE</span></div>
          <h3 class="vg-card-title">${esc(t("pillar_cyber"))}</h3>
          <p class="vg-card-desc">${esc(t("pillar_cyber_desc"))}</p>
        </div>
        <div class="vg-card vg-domain-netcom vg-card-click" data-domain-jump="netcom">
          <div class="vg-tag-row"><span class="vg-badge vg-badge-netcom">RFC · 3GPP 5G · SDN</span></div>
          <h3 class="vg-card-title">${esc(t("pillar_netcom"))}</h3>
          <p class="vg-card-desc">${esc(t("pillar_netcom_desc"))}</p>
        </div>
        <div class="vg-card vg-domain-ai vg-card-click" data-domain-jump="ai">
          <div class="vg-tag-row"><span class="vg-badge vg-badge-ai">MITRE ATLAS · OWASP LLM</span></div>
          <h3 class="vg-card-title">${esc(t("pillar_ai"))}</h3>
          <p class="vg-card-desc">${esc(t("pillar_ai_desc"))}</p>
        </div>
      </div>
    </section>

    <section class="vg-section">
      <h2 class="vg-section-title"><span class="accent">//</span> ${esc(t("roadmap_title"))}</h2>
      <p class="vg-muted vg-mb">${esc(t("roadmap_rule"))}</p>
      <div class="vg-grid-4">
        ${["beginner", "intermediate", "advanced", "expert"]
          .map(
            (lvl, idx) => `
          <div class="vg-card vg-card-click" data-level-jump="${esc(lvl)}">
            <div class="vg-tag-row"><span class="vg-badge">TIER 0${idx + 1}</span></div>
            <h3 class="vg-card-title">${esc(levelLabel(lvl))}</h3>
            <p class="vg-card-desc">${esc(
              state.lang === "fr"
                ? ["Fondamentaux, recon, PCAP & Guardrails IA", "AppSec SQLi, BGP/RPKI & DLP RAG", "Zero Trust K8s, 5G SUCI & ML robuste", "Supply-chain IR, SDN DDoS & Agents IA"][idx]
                : ["Foundations, recon, PCAP & AI Guardrails", "AppSec SQLi, BGP/RPKI & RAG DLP", "K8s Zero Trust, 5G SUCI & robust ML", "Supply-chain IR, SDN DDoS & AI Agents"][idx]
            )}</p>
          </div>`
          )
          .join("")}
      </div>
    </section>

    <section class="vg-section">
      <h2 class="vg-section-title"><span class="accent">//</span> ${esc(t("hardening_title"))}</h2>
      <div class="vg-grid-4">
        <div class="vg-card">
          <div class="vg-tag-row"><span class="vg-badge vg-badge-ok">CSP strict-self</span></div>
          <p class="vg-card-desc" style="margin:0">${state.lang === "fr" ? "Zéro CDN tiers, zéro script inline, headers HSTS / X-Frame-Options DENY / nosniff." : "Zero third-party CDNs, zero inline scripts, HSTS / X-Frame-Options DENY / nosniff."}</p>
        </div>
        <div class="vg-card">
          <div class="vg-tag-row"><span class="vg-badge vg-badge-ok">scrypt + TOTP</span></div>
          <p class="vg-card-desc" style="margin:0">${state.lang === "fr" ? "KDF coûteux en mémoire, MFA RFC 6238, révocation JWT JTI & anti brute-force." : "Memory-hard KDF, RFC 6238 MFA, JWT JTI revocation & brute-force lockout."}</p>
        </div>
        <div class="vg-card">
          <div class="vg-tag-row"><span class="vg-badge vg-badge-ok">HMAC Flags</span></div>
          <p class="vg-card-desc" style="margin:0">${state.lang === "fr" ? "Flags uniques par utilisateur/session, comparaison temps constant côté serveur uniquement." : "Per-user/session flags with constant-time server-side-only verification."}</p>
        </div>
        <div class="vg-card">
          <div class="vg-tag-row"><span class="vg-badge vg-badge-ok">DENY_ALL + Kill-Switch</span></div>
          <p class="vg-card-desc" style="margin:0">${state.lang === "fr" ? "Egress bloqué, 169.254.169.254 interdit, détection de scans & arrêt d'urgence SecOps." : "Egress blocked, 169.254.169.254 denied, scan detector & SecOps Kill-Switch."}</p>
        </div>
      </div>
    </section>
  `;

  main.querySelectorAll("[data-nav]").forEach((el) =>
    el.addEventListener("click", () => navigate(el.getAttribute("data-nav")))
  );
  main.querySelectorAll("[data-domain-jump]").forEach((el) =>
    el.addEventListener("click", () => {
      state.catalogFilters = { domain: el.getAttribute("data-domain-jump"), level: "", kind: "", q: "" };
      navigate("catalog");
    })
  );
  main.querySelectorAll("[data-level-jump]").forEach((el) =>
    el.addEventListener("click", () => {
      state.catalogFilters = { domain: "", level: el.getAttribute("data-level-jump"), kind: "", q: "" };
      navigate("catalog");
    })
  );
}

// =============================================================================
// CATALOG
// =============================================================================
async function renderCatalog(main) {
  const { modules } = await api.catalog(state.catalogFilters);

  main.innerHTML = `
    <div class="vg-between vg-mb">
      <h1 style="margin:0">${esc(t("nav_catalog"))} <span class="vg-muted vg-mono" style="font-size:1rem">(${modules.length})</span></h1>
    </div>
    <div class="vg-filters">
      <select id="f-domain" class="vg-select" aria-label="${esc(t("filter_domain"))}">
        <option value="">${esc(t("filter_domain"))}: ${esc(t("all"))}</option>
        <option value="cyber" ${state.catalogFilters.domain === "cyber" ? "selected" : ""}>Cybersécurité</option>
        <option value="netcom" ${state.catalogFilters.domain === "netcom" ? "selected" : ""}>Réseaux &amp; Télécoms</option>
        <option value="ai" ${state.catalogFilters.domain === "ai" ? "selected" : ""}>Intelligence Artificielle</option>
      </select>
      <select id="f-level" class="vg-select" aria-label="${esc(t("filter_level"))}">
        <option value="">${esc(t("filter_level"))}: ${esc(t("all"))}</option>
        ${["beginner", "intermediate", "advanced", "expert"]
          .map((l) => `<option value="${l}" ${state.catalogFilters.level === l ? "selected" : ""}>${esc(levelLabel(l))}</option>`)
          .join("")}
      </select>
      <select id="f-kind" class="vg-select" aria-label="${esc(t("filter_kind"))}">
        <option value="">${esc(t("filter_kind"))}: ${esc(t("all"))}</option>
        ${["theory", "lab", "ctf", "appsec"]
          .map((k) => `<option value="${k}" ${state.catalogFilters.kind === k ? "selected" : ""}>${k.toUpperCase()}</option>`)
          .join("")}
      </select>
      <input id="f-q" class="vg-input" style="flex:1;min-width:200px" placeholder="${esc(t("filter_search"))}" value="${esc(state.catalogFilters.q)}" />
      <button type="button" class="vg-btn vg-btn-primary vg-btn-sm" id="f-apply">OK</button>
    </div>

    <div class="vg-grid-3">
      ${modules
        .map((m) => {
          const title = state.lang === "fr" ? m.title_fr : m.title_en;
          const desc = state.lang === "fr" ? m.summary_fr : m.summary_en;
          return `
          <article class="vg-card vg-card-click vg-domain-${esc(m.domain)}" data-open-module="${esc(m.id)}" style="${m.locked ? "opacity:0.65" : ""}">
            <div class="vg-tag-row">
              <span class="vg-badge ${domainBadgeClass(m.domain)}">${esc(domainName(m.domain))}</span>
              <span class="vg-badge">${esc(levelLabel(m.level_key))}</span>
              <span class="vg-badge">${esc(m.kind)}</span>
              ${m.is_capstone ? `<span class="vg-badge vg-badge-cap">★ ${esc(t("capstone"))}</span>` : ""}
              ${m.is_critical && !m.is_capstone ? `<span class="vg-badge vg-badge-crit">${esc(t("critical"))}</span>` : ""}
              ${m.completed ? `<span class="vg-badge vg-badge-ok">✓ ${esc(t("completed"))}</span>` : ""}
              ${m.locked ? `<span class="vg-badge">🔒 ${esc(t("locked"))}</span>` : ""}
            </div>
            <h3 class="vg-card-title">${esc(title)}</h3>
            <p class="vg-card-desc">${esc(desc)}</p>
            <div class="vg-tag-row">
              ${m.standards.slice(0, 3).map((s) => `<span class="vg-badge" style="font-size:0.62rem">${esc(s)}</span>`).join("")}
            </div>
            <div class="vg-card-foot">
              <span>${esc(m.estimated_min)} min</span>
              <span style="color:var(--amber)">+${esc(m.xp_reward)} XP</span>
            </div>
          </article>`;
        })
        .join("")}
    </div>
  `;

  const apply = () => {
    state.catalogFilters = {
      domain: document.getElementById("f-domain").value,
      level: document.getElementById("f-level").value,
      kind: document.getElementById("f-kind").value,
      q: document.getElementById("f-q").value.trim(),
    };
    renderCatalog(main);
  };
  document.getElementById("f-apply").addEventListener("click", apply);
  ["f-domain", "f-level", "f-kind"].forEach((id) => document.getElementById(id).addEventListener("change", apply));
  document.getElementById("f-q").addEventListener("keydown", (e) => { if (e.key === "Enter") apply(); });
  main.querySelectorAll("[data-open-module]").forEach((card) =>
    card.addEventListener("click", () => navigate("module", card.getAttribute("data-open-module")))
  );
}

// =============================================================================
// MODULE / INTERACTIVE LAB WORKBENCH
// =============================================================================
async function renderModule(main, moduleId) {
  const data = await api.moduleDetail(moduleId);
  const m = data.module;
  let session = data.active_session;
  const title = state.lang === "fr" ? m.title_fr : m.title_en;
  const summary = state.lang === "fr" ? m.summary_fr : m.summary_en;
  const hints = state.lang === "fr" ? m.hints_fr : m.hints_en;

  const isLab = m.kind !== "theory";

  main.innerHTML = `
    <div class="vg-between vg-mb">
      <button type="button" class="vg-btn vg-btn-ghost vg-btn-sm" id="back-cat">← ${esc(t("nav_catalog"))}</button>
      <div class="vg-tag-row" style="margin:0">
        <span class="vg-badge ${domainBadgeClass(m.domain)}">${esc(domainName(m.domain))}</span>
        <span class="vg-badge">${esc(levelLabel(m.level_key))}</span>
        <span class="vg-badge">${esc(m.kind)}</span>
        ${m.completed ? `<span class="vg-badge vg-badge-ok">✓ ${esc(t("completed"))}</span>` : ""}
      </div>
    </div>

    <div class="vg-card vg-mb">
      <h1 style="margin:0 0 0.4rem;font-size:1.55rem">${esc(title)}</h1>
      <p class="vg-muted" style="margin:0 0 0.7rem">${esc(summary)}</p>
      <div class="vg-tag-row">
        ${m.standards.map((s) => `<span class="vg-badge">${esc(s)}</span>`).join("")}
        <span class="vg-badge" style="color:var(--amber)">+${esc(m.xp_reward)} XP</span>
        ${m.image_digest ? `<span class="vg-badge" style="font-size:0.62rem">${esc(m.image_digest)}</span>` : ""}
      </div>
    </div>

    <div id="unlock-banner"></div>

    ${m.locked ? `<div class="vg-alert vg-alert-warn">🔒 ${esc(state.lang === "fr" ? "Ce palier est verrouillé. Validez le palier précédent pour le débloquer automatiquement." : "This tier is locked. Complete the previous tier to unlock it automatically.")}</div>` : ""}

    ${isLab ? renderLabSectionHtml(m, session, hints) : renderTheorySectionHtml(m)}

    <div class="vg-card vg-mt">
      <div class="vg-between vg-mb">
        <h3 style="margin:0">${esc(t("writeup_title"))}</h3>
        <button type="button" class="vg-btn vg-btn-sm" id="save-wp" ${!state.user ? "disabled" : ""}>${esc(t("save_writeup"))}</button>
      </div>
      <div class="vg-grid-2">
        <textarea id="wp-input" class="vg-textarea" rows="5" placeholder="# Notes / Evidence...">${esc(data.writeup || "")}</textarea>
        <div class="vg-card vg-prose" id="wp-preview" style="background:var(--bg);margin:0;padding:0.7rem 0.9rem">${renderSafeMarkdown(data.writeup || "")}</div>
      </div>
    </div>
  `;

  document.getElementById("back-cat").addEventListener("click", () => navigate("catalog"));

  const wpInput = document.getElementById("wp-input");
  const wpPreview = document.getElementById("wp-preview");
  wpInput.addEventListener("input", () => { wpPreview.innerHTML = renderSafeMarkdown(wpInput.value); });
  document.getElementById("save-wp").addEventListener("click", async () => {
    try {
      await api.saveWriteup(m.id, wpInput.value);
      toast(state.lang === "fr" ? "Writeup enregistré." : "Writeup saved.", "success");
    } catch (e) { toast(e.message, "error"); }
  });

  if (isLab) {
    bindLabControls(m, session, main);
  } else {
    bindTheoryControls(m);
  }
}

function renderTheorySectionHtml(m) {
  const lesson = state.lang === "fr" ? m.lesson_fr : m.lesson_en;
  const q = m.quiz;
  return `
    <div class="vg-card vg-prose vg-mb">${renderSafeMarkdown(lesson)}</div>
    ${
      q
        ? `<div class="vg-card">
            <h3 style="margin:0 0 0.6rem">${state.lang === "fr" ? "Validation de connaissances" : "Knowledge Check"}</h3>
            <p style="margin:0 0 0.8rem">${esc(state.lang === "fr" ? q.question_fr : q.question_en)}</p>
            <div id="quiz-opts" style="display:grid;gap:0.5rem;margin-bottom:0.9rem">
              ${q.options
                .map(
                  (opt) => `
                <label class="vg-card" style="padding:0.65rem 0.9rem;display:flex;gap:0.6rem;align-items:center;cursor:pointer">
                  <input type="radio" name="vg_quiz" value="${esc(opt.id)}" />
                  <span>${esc(state.lang === "fr" ? opt.fr : opt.en)}</span>
                </label>`
                )
                .join("")}
            </div>
            ${
              state.user
                ? `<button type="button" class="vg-btn vg-btn-primary" id="quiz-submit">${esc(t("submit_quiz"))}</button>`
                : `<button type="button" class="vg-btn vg-btn-primary" id="goto-auth">${esc(t("nav_auth"))}</button>`
            }
          </div>`
        : ""
    }
  `;
}

function bindTheoryControls(m) {
  const gotoAuth = document.getElementById("goto-auth");
  if (gotoAuth) gotoAuth.addEventListener("click", () => navigate("auth"));

  const btn = document.getElementById("quiz-submit");
  if (!btn) return;
  btn.addEventListener("click", async () => {
    const selected = document.querySelector('input[name="vg_quiz"]:checked');
    if (!selected) {
      toast(state.lang === "fr" ? "Choisissez une réponse." : "Select an answer.", "error");
      return;
    }
    try {
      const res = await api.submit(m.id, { answer: selected.value });
      if (res.passed) {
        await refreshUserSilent();
        toast(state.lang === "fr" ? `Validé ! +${res.xp_awarded} XP` : `Passed! +${res.xp_awarded} XP`, "success");
        showUnlockBanner(res.level_unlocked);
        renderChrome();
      } else {
        toast(state.lang === "fr" ? "Réponse incorrecte, réessayez." : "Incorrect answer, try again.", "error");
      }
    } catch (e) { toast(e.message, "error"); }
  });
}

function renderLabSectionHtml(m, session, hints) {
  const objective = state.lang === "fr" ? m.objective_fr : m.objective_en;
  return `
    ${!state.user ? `<div class="vg-alert vg-alert-warn vg-between"><span>${esc(t("no_auth_lab"))}</span><button type="button" class="vg-btn vg-btn-primary vg-btn-sm" id="goto-auth-lab">${esc(t("nav_auth"))}</button></div>` : ""}

    <div class="vg-card vg-mb">
      <h3 style="margin:0 0 0.4rem">${state.lang === "fr" ? "Objectif du Lab" : "Lab Objective"}</h3>
      <p class="vg-prose" style="margin:0">${inlineFormat(esc(objective))}</p>
      ${hints.length ? `<details class="vg-mt"><summary style="cursor:pointer;color:var(--amber);font-size:0.86rem">💡 ${esc(t("hints"))}</summary><ul class="vg-muted" style="font-size:0.86rem">${hints.map((h) => `<li>${inlineFormat(esc(h))}</li>`).join("")}</ul></details>` : ""}
    </div>

    <div class="vg-lab-bar">
      <div class="vg-flex">
        <span class="vg-badge ${session ? "vg-badge-ok" : ""}" id="lab-status">${session ? "RUNNING" : "STOPPED"}</span>
        <span class="vg-mono vg-muted" style="font-size:0.82rem" id="lab-ip">${session ? esc(session.virtual_ip) : "—"}</span>
        <span class="vg-badge vg-badge-netcom">EGRESS: DENY_ALL</span>
        <span class="vg-badge">500m CPU · 512Mi · RO</span>
        <span class="vg-mono" style="color:var(--amber);font-size:0.84rem" id="lab-timer">${session ? "59:59" : "--:--"}</span>
      </div>
      <div class="vg-flex">
        <button type="button" class="vg-btn vg-btn-primary vg-btn-sm" id="lab-start" ${!state.user || m.locked ? "disabled" : ""}>${esc(t("start_lab"))}</button>
        <button type="button" class="vg-btn vg-btn-danger vg-btn-sm" id="lab-stop" ${!session ? "disabled" : ""}>${esc(t("stop_lab"))}</button>
        <button type="button" class="vg-btn vg-btn-ghost vg-btn-sm" id="lab-reset" ${!session ? "disabled" : ""}>${esc(t("reset_lab"))}</button>
      </div>
    </div>

    <div class="vg-terminal vg-mb">
      <div class="vg-term-head">
        <div class="vg-term-dots"><span class="vg-term-dot r"></span><span class="vg-term-dot y"></span><span class="vg-term-dot g"></span></div>
        <span>vectragrid-sandbox :: ${esc(m.id)} (zero-host-exec)</span>
        <span class="vg-mono">uid=10001</span>
      </div>
      <div class="vg-term-out" id="term-out">${session ? `[SANDBOX] Connected to isolated lab namespace (${esc(session.virtual_ip)}).\nType 'help' to see available commands.\n` : `[SANDBOX] Start the lab session above to open your isolated console.\n`}</div>
      <form class="vg-term-form" id="term-form" autocomplete="off">
        <span class="vg-term-prompt">learner@vg:~$</span>
        <input id="term-input" class="vg-term-input" type="text" placeholder="${session ? "help" : "session stopped"}" ${session ? "" : "disabled"} />
      </form>
    </div>

    <div class="vg-card">
      <form id="flag-form" class="vg-flex" style="width:100%" autocomplete="off">
        <input id="flag-input" class="vg-input vg-mono" style="flex:1;min-width:260px" placeholder="VG{...}" ${!state.user || m.locked ? "disabled" : ""} />
        <button type="submit" class="vg-btn vg-btn-primary" ${!state.user || m.locked ? "disabled" : ""}>${esc(t("submit_flag"))}</button>
      </form>
    </div>
  `;
}

function bindLabControls(m, initialSession, main) {
  let session = initialSession;
  const gotoAuth = document.getElementById("goto-auth-lab");
  if (gotoAuth) gotoAuth.addEventListener("click", () => navigate("auth"));

  const out = document.getElementById("term-out");
  const input = document.getElementById("term-input");
  const appendLine = (text, cls = "") => {
    const div = document.createElement("div");
    if (cls) div.className = cls;
    div.textContent = text;
    out.appendChild(div);
    out.scrollTop = out.scrollHeight;
  };

  const startCountdown = (expiresIso) => {
    clearLabTimer();
    const timerEl = document.getElementById("lab-timer");
    if (!timerEl || !expiresIso) return;
    const tick = () => {
      const diff = Math.max(0, Math.floor((new Date(expiresIso).getTime() - Date.now()) / 1000));
      const mm = String(Math.floor(diff / 60)).padStart(2, "0");
      const ss = String(diff % 60).padStart(2, "0");
      timerEl.textContent = `${mm}:${ss}`;
    };
    tick();
    state.timerInterval = setInterval(tick, 1000);
  };
  if (session) startCountdown(session.expires_at);

  const btnStart = document.getElementById("lab-start");
  const btnStop = document.getElementById("lab-stop");
  const btnReset = document.getElementById("lab-reset");

  if (btnStart) {
    btnStart.addEventListener("click", async () => {
      try {
        const res = await api.startSession(m.id);
        session = res.session;
        document.getElementById("lab-status").textContent = "RUNNING";
        document.getElementById("lab-status").className = "vg-badge vg-badge-ok";
        document.getElementById("lab-ip").textContent = session.virtual_ip;
        btnStop.disabled = false;
        btnReset.disabled = false;
        input.disabled = false;
        input.placeholder = "help";
        input.focus();
        startCountdown(session.expires_at);
        appendLine(`[PROVISIONED] Isolated session ready (${session.virtual_ip}) | egress=DENY_ALL | type 'help'`, "vg-term-line-cmd");
        toast(state.lang === "fr" ? "Lab isolé démarré !" : "Isolated lab started!", "success");
      } catch (e) { toast(e.message, "error"); }
    });
  }

  if (btnStop) {
    btnStop.addEventListener("click", async () => {
      if (!session) return;
      try {
        await api.stopSession(session.id);
        clearLabTimer();
        session = null;
        document.getElementById("lab-status").textContent = "STOPPED";
        document.getElementById("lab-status").className = "vg-badge";
        document.getElementById("lab-timer").textContent = "--:--";
        btnStop.disabled = true;
        btnReset.disabled = true;
        input.disabled = true;
        appendLine("[TERMINATED] Session destroyed and ephemeral storage purged.");
      } catch (e) { toast(e.message, "error"); }
    });
  }

  if (btnReset) {
    btnReset.addEventListener("click", async () => {
      if (!session) return;
      try {
        await api.stopSession(session.id);
        await renderModule(main, m.id);
        toast(state.lang === "fr" ? "Session réinitialisée." : "Session reset.", "info");
      } catch (e) { toast(e.message, "error"); }
    });
  }

  document.getElementById("term-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!session) return;
    const cmd = input.value.trim();
    if (!cmd) return;
    state.termHistory.unshift(cmd);
    state.termHistIdx = -1;
    input.value = "";
    appendLine(`learner@vg:~$ ${cmd}`, "vg-term-line-cmd");
    try {
      const res = await api.execTerminal(session.id, cmd);
      if (res.output === "__CLEAR__") {
        out.textContent = "";
      } else {
        appendLine(res.output, res.blocked ? "vg-term-line-block" : "");
      }
    } catch (err) {
      appendLine(`[ERROR] ${err.message}`, "vg-term-line-block");
    }
  });

  input.addEventListener("keydown", (e) => {
    if (e.key === "ArrowUp" && state.termHistory.length) {
      state.termHistIdx = Math.min(state.termHistory.length - 1, state.termHistIdx + 1);
      input.value = state.termHistory[state.termHistIdx];
      e.preventDefault();
    } else if (e.key === "ArrowDown") {
      state.termHistIdx = Math.max(-1, state.termHistIdx - 1);
      input.value = state.termHistIdx >= 0 ? state.termHistory[state.termHistIdx] : "";
      e.preventDefault();
    }
  });

  document.getElementById("flag-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const flagVal = document.getElementById("flag-input").value.trim();
    if (!flagVal) return;
    try {
      const res = await api.submit(m.id, { flag: flagVal });
      if (res.passed) {
        await refreshUserSilent();
        toast(state.lang === "fr" ? `Flag validé ! +${res.xp_awarded} XP` : `Flag accepted! +${res.xp_awarded} XP`, "success");
        showUnlockBanner(res.level_unlocked);
        renderChrome();
      } else {
        toast(state.lang === "fr" ? "Flag invalide pour cette session." : "Invalid flag for this session.", "error");
      }
    } catch (err) { toast(err.message, "error"); }
  });
}

function showUnlockBanner(unlocked) {
  const el = document.getElementById("unlock-banner");
  if (!el || !unlocked) return;
  el.innerHTML = `
    <div class="vg-alert vg-alert-ok">
      <strong>🎉 LEVEL_UNLOCKED!</strong>
      ${esc(unlocked.from_level.toUpperCase())} → <strong>${esc(unlocked.to_level.toUpperCase())}</strong>
      · Certificat : <span class="vg-mono">${esc(unlocked.certificate_code)}</span>
    </div>`;
}

// =============================================================================
// PROGRESS & CERTIFICATES
// =============================================================================
async function renderProgress(main) {
  if (!state.user) { navigate("auth"); return; }
  const data = await api.progress();

  main.innerHTML = `
    <div class="vg-between vg-mb">
      <div>
        <h1 style="margin:0">${esc(t("nav_progress"))}</h1>
        <p class="vg-muted" style="margin:0.2rem 0 0">${esc(t("roadmap_rule"))}</p>
      </div>
      <div class="vg-badge vg-badge-amber" style="padding:0.45rem 0.85rem;font-size:0.85rem">
        ${esc(levelLabel(data.user.current_level))} · ${esc(data.user.xp)} XP
      </div>
    </div>

    <div class="vg-grid-3 vg-mb">
      ${["cyber", "netcom", "ai"]
        .map((dom) => {
          const s = data.domains[dom];
          const pct = s.total ? Math.round((s.completed / s.total) * 100) : 0;
          return `
          <div class="vg-card vg-domain-${dom}">
            <div class="vg-between"><strong>${esc(domainName(dom))}</strong><span class="vg-mono">${s.completed}/${s.total}</span></div>
            <div class="vg-bar-track"><div class="vg-bar-fill" style="width:${pct}%"></div></div>
          </div>`;
        })
        .join("")}
    </div>

    <div class="vg-grid-2 vg-mb">
      ${data.levels
        .map((l) => {
          const pct = l.modules_total ? Math.round((l.modules_passed / l.modules_total) * 100) : 0;
          return `
          <div class="vg-card">
            <div class="vg-between">
              <h3 class="vg-card-title" style="margin:0">${esc(levelLabel(l.level_key))}</h3>
              <span class="vg-badge ${l.eligible_to_unlock ? "vg-badge-ok" : ""}">${pct}%</span>
            </div>
            <div class="vg-bar-track vg-mb"><div class="vg-bar-fill" style="width:${pct}%"></div></div>
            <div class="vg-flex vg-mono" style="font-size:0.78rem">
              <span class="vg-badge ${l.theory_ok ? "vg-badge-ok" : ""}">Theory ${l.theory_done}/${l.theory_total}</span>
              <span class="vg-badge ${l.practical_ok ? "vg-badge-ok" : ""}">Labs ${l.practical_done}/${l.practical_total} (${l.practical_ratio}%)</span>
              <span class="vg-badge ${l.critical_ok ? "vg-badge-ok" : ""}">Critical ${l.critical_done}/${l.critical_total}</span>
              <span class="vg-badge ${l.capstone_ok ? "vg-badge-ok" : ""}">Capstone ${l.capstone_done}/${l.capstone_total}</span>
            </div>
          </div>`;
        })
        .join("")}
    </div>

    <section class="vg-section">
      <h2 class="vg-section-title"><span class="accent">//</span> ${state.lang === "fr" ? "Certificats Vérifiables" : "Verifiable Certificates"}</h2>
      ${
        data.unlocks.length
          ? data.unlocks
              .map(
                (u) => `
          <div class="vg-cert">
            <img src="/assets/vectragrid-logo-mono.svg" alt="VectraGrid Certified Seal" />
            <h2 style="margin:0.3rem 0">CERTIFICAT DE MAÎTRISE — ${esc(u.from_level.toUpperCase())}</h2>
            <p style="margin:0.3rem 0">Décerné à <strong>${esc(data.user.username)}</strong> · ${esc(u.unlocked_at.slice(0, 10))}</p>
            <div class="vg-cert-code">${esc(u.certificate_code)}</div>
            <button type="button" class="vg-btn vg-btn-sm no-print vg-mt" id="print-cert-${esc(u.certificate_code)}">🖨 Print / PDF</button>
          </div>`
              )
              .join("")
          : `<div class="vg-card vg-muted">${state.lang === "fr" ? "Terminez votre premier palier et son capstone pour générer votre certificat signé HMAC." : "Complete your first tier and capstone to unlock your HMAC-signed certificate."}</div>`
      }

      <div class="vg-card vg-mt">
        <form id="verify-cert-form" class="vg-flex">
          <input id="verify-cert-input" class="vg-input vg-mono" style="flex:1;min-width:240px" placeholder="VG-CERT-BEG-..." />
          <button type="submit" class="vg-btn vg-btn-primary vg-btn-sm">${state.lang === "fr" ? "Vérifier un certificat" : "Verify certificate"}</button>
        </form>
        <div id="verify-cert-out" class="vg-mt"></div>
      </div>
    </section>
  `;

  main.querySelectorAll("[id^='print-cert-']").forEach((btn) =>
    btn.addEventListener("click", () => window.print())
  );
  document.getElementById("verify-cert-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const code = document.getElementById("verify-cert-input").value.trim();
    const box = document.getElementById("verify-cert-out");
    if (!code) return;
    try {
      const res = await api.verifyCert(code);
      box.innerHTML = `<div class="vg-alert vg-alert-ok">✓ VALID — <strong>${esc(res.certificate.username)}</strong> · ${esc(res.certificate.from_level.toUpperCase())} (${esc(res.certificate.unlocked_at)})</div>`;
    } catch {
      box.innerHTML = `<div class="vg-alert vg-alert-danger">✕ Certificate code not found.</div>`;
    }
  });
}

// =============================================================================
// STANDARDS EXPLORER
// =============================================================================
async function renderStandards(main) {
  const data = await api.standards(state.standardsFilters);
  main.innerHTML = `
    <h1 style="margin:0 0 0.8rem">${esc(t("nav_standards"))} <span class="vg-muted vg-mono" style="font-size:1rem">(${data.count})</span></h1>
    <div class="vg-filters">
      <select id="s-domain" class="vg-select">
        <option value="">${esc(t("filter_domain"))}: ${esc(t("all"))}</option>
        <option value="cyber" ${state.standardsFilters.domain === "cyber" ? "selected" : ""}>Cyber</option>
        <option value="netcom" ${state.standardsFilters.domain === "netcom" ? "selected" : ""}>NetCom / 5G</option>
        <option value="ai" ${state.standardsFilters.domain === "ai" ? "selected" : ""}>AI / ML</option>
      </select>
      <input id="s-q" class="vg-input" style="flex:1;min-width:220px" placeholder="ATT&CK, CWE-89, RFC-4271, TS-33.501, LLM01..." value="${esc(state.standardsFilters.q)}" />
      <button type="button" class="vg-btn vg-btn-primary vg-btn-sm" id="s-apply">OK</button>
    </div>
    <div class="vg-table-wrap">
      <table class="vg-table">
        <thead>
          <tr><th>Source</th><th>ID</th><th>Domain</th><th>Title</th><th>Summary</th><th>SHA-256</th></tr>
        </thead>
        <tbody>
          ${data.standards
            .map(
              (s) => `
            <tr>
              <td><span class="vg-badge">${esc(s.source)}</span></td>
              <td class="vg-mono" style="color:var(--cyan)">${esc(s.external_id)}</td>
              <td><span class="vg-badge ${domainBadgeClass(s.domain)}">${esc(s.domain)}</span></td>
              <td><strong>${esc(s.title)}</strong></td>
              <td class="vg-muted">${esc(state.lang === "fr" ? s.summary_fr : s.summary_en)}</td>
              <td class="vg-mono vg-muted" style="font-size:0.72rem">${esc(s.checksum.slice(0, 12))}…</td>
            </tr>`
            )
            .join("")}
        </tbody>
      </table>
    </div>
  `;
  const apply = () => {
    state.standardsFilters = {
      domain: document.getElementById("s-domain").value,
      source: "",
      q: document.getElementById("s-q").value.trim(),
    };
    renderStandards(main);
  };
  document.getElementById("s-domain").addEventListener("change", apply);
  document.getElementById("s-apply").addEventListener("click", apply);
  document.getElementById("s-q").addEventListener("keydown", (e) => { if (e.key === "Enter") apply(); });
}

// =============================================================================
// AUTH (LOGIN / REGISTER)
// =============================================================================
function renderAuth(main) {
  let mode = "login";
  const draw = () => {
    main.innerHTML = `
      <div class="vg-auth-box">
        <div style="text-align:center;margin-bottom:1rem">
          <img src="/assets/vectragrid-logo-horizontal.svg" alt="VectraGrid" style="max-width:260px" />
        </div>
        <div class="vg-tabs">
          <button type="button" class="vg-tab ${mode === "login" ? "active" : ""}" id="tab-login">${state.lang === "fr" ? "Connexion" : "Sign In"}</button>
          <button type="button" class="vg-tab ${mode === "register" ? "active" : ""}" id="tab-reg">${state.lang === "fr" ? "Inscription" : "Register"}</button>
        </div>
        <form id="auth-form">
          ${
            mode === "register"
              ? `<div class="vg-field"><label>Username</label><input class="vg-input" name="username" required minlength="3" maxlength="32" /></div>
                 <div class="vg-field"><label>Email</label><input class="vg-input" name="email" type="email" required /></div>`
              : `<div class="vg-field"><label>${state.lang === "fr" ? "Nom d'utilisateur ou Email" : "Username or Email"}</label><input class="vg-input" name="identifier" required /></div>`
          }
          <div class="vg-field"><label>${state.lang === "fr" ? "Mot de passe" : "Password"}</label><input class="vg-input" name="password" type="password" required /></div>
          ${mode === "login" ? `<div class="vg-field" id="mfa-row" style="display:none"><label>TOTP MFA Code (6 digits / Recovery)</label><input class="vg-input vg-mono" name="totp_code" placeholder="123456" /></div>` : ""}
          <button type="submit" class="vg-btn vg-btn-primary" style="width:100%">${mode === "login" ? (state.lang === "fr" ? "Se connecter" : "Sign In") : (state.lang === "fr" ? "Créer mon compte" : "Create Account")}</button>
        </form>
        <div class="vg-alert vg-mt" style="font-size:0.78rem">
          <strong>Demo Local Accounts (dev mode):</strong><br/>
          <button type="button" class="vg-btn vg-btn-ghost vg-btn-sm vg-mt" id="fill-learner">Learner</button>
          <button type="button" class="vg-btn vg-btn-ghost vg-btn-sm vg-mt" id="fill-creator">Creator</button>
          <button type="button" class="vg-btn vg-btn-ghost vg-btn-sm vg-mt" id="fill-admin">SecOps Admin</button>
        </div>
      </div>
    `;
    document.getElementById("tab-login").addEventListener("click", () => { mode = "login"; draw(); });
    document.getElementById("tab-reg").addEventListener("click", () => { mode = "register"; draw(); });

    const form = document.getElementById("auth-form");
    const fill = (id, pw) => {
      if (mode !== "login") { mode = "login"; draw(); return; }
      form.identifier.value = id;
      form.password.value = pw;
    };
    document.getElementById("fill-learner").addEventListener("click", () => fill("learner_demo", "Vectra!Learn2026"));
    document.getElementById("fill-creator").addEventListener("click", () => fill("creator_demo", "Vectra!Create2026"));
    document.getElementById("fill-admin").addEventListener("click", () => fill("admin_secops", "Vectra!SecOps2026"));

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        if (mode === "register") {
          const res = await api.register({
            username: form.username.value.trim(),
            email: form.email.value.trim(),
            password: form.password.value,
          });
          state.user = res.user;
          toast(state.lang === "fr" ? "Compte créé et connecté !" : "Account created!", "success");
          navigate("catalog");
        } else {
          const res = await api.login({
            identifier: form.identifier.value.trim(),
            password: form.password.value,
            totp_code: form.totp_code.value.trim(),
          });
          if (res.mfa_required) {
            document.getElementById("mfa-row").style.display = "flex";
            toast(res.message, "info");
            return;
          }
          state.user = res.user;
          state.staffMfaRecommended = Boolean(res.staff_mfa_recommended);
          toast(`${state.lang === "fr" ? "Bienvenue" : "Welcome"}, ${res.user.username}!`, "success");
          navigate(res.user.role === "admin" ? "admin" : "catalog");
        }
      } catch (err) {
        toast(err.message, "error");
      }
    });
  };
  draw();
}

// =============================================================================
// ACCOUNT SECURITY (TOTP MFA + GDPR)
// =============================================================================
function renderAccountSecurity(main) {
  if (!state.user) { navigate("auth"); return; }
  main.innerHTML = `
    <h1 style="margin:0 0 1rem">${esc(t("nav_account"))} &amp; RGPD / GDPR</h1>
    <div class="vg-grid-2">
      <div class="vg-card">
        <div class="vg-between">
          <h3 style="margin:0">MFA TOTP (RFC 6238)</h3>
          <span class="vg-badge ${state.user.mfa_enabled ? "vg-badge-ok" : "vg-badge-crit"}">${state.user.mfa_enabled ? "ENABLED" : "DISABLED"}</span>
        </div>
        <p class="vg-card-desc vg-mt">${state.lang === "fr" ? "Protégez votre compte avec Google Authenticator, Authy, FreeOTP ou Bitwarden." : "Protect your account with Google Authenticator, Authy, FreeOTP, or Bitwarden."}</p>
        <button type="button" class="vg-btn vg-btn-primary vg-btn-sm" id="mfa-init">${state.lang === "fr" ? "Générer un secret TOTP" : "Generate TOTP Secret"}</button>
        <div id="mfa-setup-box" class="vg-mt"></div>
      </div>

      <div class="vg-card">
        <h3 style="margin:0 0 0.5rem">${state.lang === "fr" ? "Confidentialité & RGPD" : "Privacy & GDPR"}</h3>
        <p class="vg-card-desc">${state.lang === "fr" ? "Email stocké en empreinte HMAC-SHA256. Exportez ou supprimez vos données à tout moment." : "Email is stored as HMAC-SHA256 fingerprint. Export or delete your data anytime."}</p>
        <p class="vg-mono vg-muted" style="font-size:0.82rem">${esc(state.user.email_masked)}</p>
        <div class="vg-flex">
          <button type="button" class="vg-btn vg-btn-sm" id="gdpr-export">${state.lang === "fr" ? "Exporter mes données (JSON)" : "Export my data (JSON)"}</button>
          <button type="button" class="vg-btn vg-btn-danger vg-btn-sm" id="gdpr-delete" ${state.user.role === "admin" ? "disabled" : ""}>${state.lang === "fr" ? "Supprimer mon compte" : "Delete account"}</button>
        </div>
      </div>
    </div>
  `;

  document.getElementById("mfa-init").addEventListener("click", async () => {
    try {
      const res = await api.mfaSetup();
      const box = document.getElementById("mfa-setup-box");
      box.innerHTML = `
        <div class="vg-alert vg-alert-warn" style="font-size:0.82rem">
          <div><strong>Secret (Base32):</strong> <code class="vg-mono">${esc(res.secret)}</code></div>
          <div class="vg-mt"><strong>Recovery codes:</strong> ${res.recovery_codes.map((c) => `<code>${esc(c)}</code>`).join(" · ")}</div>
        </div>
        <form id="mfa-verify-form" class="vg-flex">
          <input id="mfa-code-input" class="vg-input vg-mono" placeholder="123456" required maxlength="6" />
          <button type="submit" class="vg-btn vg-btn-primary vg-btn-sm">${state.lang === "fr" ? "Activer MFA" : "Enable MFA"}</button>
        </form>
      `;
      document.getElementById("mfa-verify-form").addEventListener("submit", async (e) => {
        e.preventDefault();
        try {
          await api.mfaEnable(document.getElementById("mfa-code-input").value.trim());
          state.user.mfa_enabled = 1;
          state.staffMfaRecommended = false;
          toast("MFA TOTP activated!", "success");
          renderAccountSecurity(main);
        } catch (err) { toast(err.message, "error"); }
      });
    } catch (e) { toast(e.message, "error"); }
  });

  document.getElementById("gdpr-export").addEventListener("click", async () => {
    try {
      const data = await api.exportMe();
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `vectragrid-gdpr-${state.user.username}.json`;
      a.click();
      URL.revokeObjectURL(url);
      toast("GDPR export downloaded.", "success");
    } catch (e) { toast(e.message, "error"); }
  });

  const delBtn = document.getElementById("gdpr-delete");
  if (delBtn) {
    delBtn.addEventListener("click", async () => {
      if (!confirm(state.lang === "fr" ? "Supprimer définitivement ce compte ?" : "Permanently delete this account?")) return;
      try {
        await api.deleteMe();
        state.user = null;
        toast("Account deleted.", "success");
        navigate("home");
      } catch (e) { toast(e.message, "error"); }
    });
  }
}

// =============================================================================
// CREATOR STUDIO
// =============================================================================
function renderStudio(main) {
  if (!state.user || !["creator", "admin"].includes(state.user.role)) {
    main.innerHTML = `<div class="vg-alert vg-alert-danger">RBAC: creator or admin role required.</div>`;
    return;
  }
  main.innerHTML = `
    <h1 style="margin:0 0 1rem">${esc(t("nav_studio"))} — ${state.lang === "fr" ? "Créer un module / lab" : "Publish module / lab"}</h1>
    <div class="vg-card" style="max-width:720px">
      <form id="studio-form">
        <div class="vg-grid-2">
          <div class="vg-field"><label>Module ID (slug)</label><input class="vg-input vg-mono" name="id" placeholder="m-lab-zero-day" required /></div>
          <div class="vg-field"><label>Domain</label><select class="vg-select" name="domain"><option value="cyber">cyber</option><option value="netcom">netcom</option><option value="ai">ai</option></select></div>
          <div class="vg-field"><label>Level</label><select class="vg-select" name="level_key"><option value="beginner">beginner</option><option value="intermediate">intermediate</option><option value="advanced">advanced</option><option value="expert">expert</option></select></div>
          <div class="vg-field"><label>Type</label><select class="vg-select" name="kind"><option value="lab">lab</option><option value="ctf">ctf</option><option value="appsec">appsec</option><option value="theory">theory</option></select></div>
        </div>
        <div class="vg-field"><label>Title (FR)</label><input class="vg-input" name="title_fr" required /></div>
        <div class="vg-field"><label>Title (EN)</label><input class="vg-input" name="title_en" /></div>
        <div class="vg-field"><label>Summary (FR)</label><textarea class="vg-textarea" name="summary_fr" rows="3" required></textarea></div>
        <div class="vg-field"><label>Standards (comma-separated)</label><input class="vg-input vg-mono" name="standards" placeholder="MITRE_ATTACK:T1046,OWASP:A01:2021" /></div>
        <button type="submit" class="vg-btn vg-btn-primary">${state.lang === "fr" ? "Publier dans le catalogue" : "Publish to catalog"}</button>
      </form>
    </div>
  `;
  document.getElementById("studio-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = e.target;
    try {
      const res = await api.createModule({
        id: f.id.value.trim(),
        domain: f.domain.value,
        level_key: f.level_key.value,
        kind: f.kind.value,
        title_fr: f.title_fr.value.trim(),
        title_en: f.title_en.value.trim() || f.title_fr.value.trim(),
        summary_fr: f.summary_fr.value.trim(),
        summary_en: f.summary_fr.value.trim(),
        standards: f.standards.value.trim(),
      });
      toast(`Module ${res.id} published!`, "success");
      navigate("catalog");
    } catch (err) { toast(err.message, "error"); }
  });
}

// =============================================================================
// SECOPS ADMIN CONTROL CENTER
// =============================================================================
async function renderAdmin(main) {
  const data = await api.adminOverview();
  const m = data.metrics;

  main.innerHTML = `
    <div class="vg-between vg-mb">
      <div>
        <h1 style="margin:0">SecOps Control Center</h1>
        <p class="vg-muted" style="margin:0.2rem 0 0">${state.lang === "fr" ? "Supervision, détection d'abus, ingestion des standards & arrêt d'urgence." : "Monitoring, abuse detection, standards ingestion & emergency kill-switch."}</p>
      </div>
      <div class="vg-flex">
        <button type="button" class="vg-btn vg-btn-sm" id="btn-ingest">↻ ${state.lang === "fr" ? "Synchroniser Standards" : "Sync Standards"}</button>
        <button type="button" class="vg-btn vg-btn-danger vg-btn-sm" id="btn-kill">⚠ KILL-SWITCH</button>
      </div>
    </div>

    <div class="vg-grid-4 vg-mb">
      <div class="vg-card"><div class="vg-kpi-val">${esc(m.users)}</div><div class="vg-kpi-lbl">Users</div></div>
      <div class="vg-card"><div class="vg-kpi-val">${esc(m.running_labs)}</div><div class="vg-kpi-lbl">Active Labs</div></div>
      <div class="vg-card"><div class="vg-kpi-val" style="color:var(--green)">${esc(m.level_unlocks)}</div><div class="vg-kpi-lbl">Level Unlocks</div></div>
      <div class="vg-card"><div class="vg-kpi-val" style="color:${m.security_alerts ? "var(--amber)" : "var(--green)"}">${esc(m.security_alerts)}</div><div class="vg-kpi-lbl">Security Alerts</div></div>
    </div>

    <div class="vg-card vg-mb">
      <h3 style="margin:0 0 0.6rem">Active Isolated Lab Sessions (${data.running_sessions.length})</h3>
      ${
        data.running_sessions.length
          ? `<div class="vg-table-wrap"><table class="vg-table"><thead><tr><th>User</th><th>Lab</th><th>Virtual IP</th><th>Policy</th><th>Expires</th></tr></thead><tbody>${data.running_sessions.map((s) => `<tr><td>${esc(s.username)}</td><td class="vg-mono">${esc(s.module_id)}</td><td class="vg-mono">${esc(s.virtual_ip)}</td><td><span class="vg-badge vg-badge-netcom">${esc(s.egress_policy)}</span></td><td class="vg-mono">${esc(s.expires_at)}</td></tr>`).join("")}</tbody></table></div>`
          : `<p class="vg-muted" style="margin:0">No running lab sessions.</p>`
      }
    </div>

    <div class="vg-card">
      <h3 style="margin:0 0 0.6rem">Anonymized Audit &amp; Threat Telemetry</h3>
      <div class="vg-table-wrap">
        <table class="vg-table">
          <thead><tr><th>Time</th><th>Severity</th><th>Event</th><th>IP (Anon)</th><th>Detail</th></tr></thead>
          <tbody>
            ${data.audit_events
              .map(
                (ev) => `
              <tr>
                <td class="vg-mono" style="font-size:0.75rem">${esc(ev.created_at)}</td>
                <td><span class="vg-badge ${ev.severity === "critical" ? "vg-badge-crit" : ev.severity === "warning" ? "vg-badge-cyber" : "vg-badge-ok"}">${esc(ev.severity)}</span></td>
                <td class="vg-mono">${esc(ev.event_type)}</td>
                <td class="vg-mono vg-muted">${esc(ev.ip_anon)}</td>
                <td class="vg-mono vg-muted" style="font-size:0.72rem">${esc(ev.detail_json)}</td>
              </tr>`
              )
              .join("")}
          </tbody>
        </table>
      </div>
    </div>
  `;

  document.getElementById("btn-kill").addEventListener("click", async () => {
    if (!confirm("Terminate ALL running isolated lab sessions immediately?")) return;
    try {
      const res = await api.killSwitch();
      toast(`Kill-Switch executed: ${res.sessions_killed} session(s) terminated.`, "success");
      renderAdmin(main);
    } catch (e) { toast(e.message, "error"); }
  });

  document.getElementById("btn-ingest").addEventListener("click", async () => {
    try {
      const res = await api.ingestStandards();
      const s = res.ingestion;
      toast(`Standards synced: +${s.inserted} / ~${s.updated} / =${s.unchanged}`, "success");
      renderAdmin(main);
    } catch (e) { toast(e.message, "error"); }
  });
}

async function refreshUserSilent() {
  try {
    const me = await api.me();
    state.user = me.user;
    state.staffMfaRecommended = Boolean(me.staff_mfa_recommended);
  } catch {}
}

// ---- Boot ----
document.getElementById("lang-toggle").addEventListener("click", () => {
  state.lang = state.lang === "fr" ? "en" : "fr";
  localStorage.setItem("vg_lang", state.lang);
  navigate(state.view, state.currentModuleId);
});

(async function init() {
  await refreshUserSilent();
  navigate("home");
})();
