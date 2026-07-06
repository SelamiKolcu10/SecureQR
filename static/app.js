/**
 * app.js — SecureQR Auth Frontend
 * Güvenli QR Kod ile Kimlik Doğrulama Sistemi
 */

// ============================================================
// GLOBAL STATE
// ============================================================

let currentToken     = null;
let countdownInterval = null;
let tokenExpiresAt   = null;
let tokenTTL         = 120;

// ============================================================
// BAŞLANGIC
// ============================================================

document.addEventListener("DOMContentLoaded", () => {
    initTabs();
    loadUsers();
    initRangeSlider();
    renderScenarios();
    refreshLog();
});

// ============================================================
// TABS
// ============================================================

function initTabs() {
    document.querySelectorAll(".tab").forEach(btn => {
        btn.addEventListener("click", () => {
            const tabId = btn.dataset.tab;
            document.querySelectorAll(".tab").forEach(t => t.classList.remove("active"));
            document.querySelectorAll(".tab-content").forEach(p => p.classList.remove("active"));
            btn.classList.add("active");
            document.getElementById(`panel-${tabId}`).classList.add("active");

            if (tabId === "log") refreshLog();
        });
    });
}

// ============================================================
// KULLANICI LİSTESİ
// ============================================================

async function loadUsers() {
    try {
        const res  = await fetch("/api/users");
        const data = await res.json();
        const sel  = document.getElementById("userId");
        sel.innerHTML = `<option value="">-- Kullanıcı Seç --</option>`;
        data.users.forEach(u => {
            const opt = document.createElement("option");
            opt.value       = u.user_id;
            opt.textContent = `${u.name} (${u.role}) ${u.active ? "" : "🚫 Devre Dışı"}`;
            sel.appendChild(opt);
        });
    } catch (e) {
        showToast("Kullanıcılar yüklenemedi", "error");
    }
}

// ============================================================
// RANGE SLIDER
// ============================================================

function initRangeSlider() {
    const slider  = document.getElementById("ttlRange");
    const display = document.getElementById("ttlDisplay");

    slider.addEventListener("input", () => {
        display.textContent = slider.value;
        tokenTTL = parseInt(slider.value);
        // Bar doluluk güncelle
        const pct = ((slider.value - slider.min) / (slider.max - slider.min)) * 100;
        slider.style.background =
            `linear-gradient(to right, var(--green) ${pct}%, rgba(255,255,255,0.1) ${pct}%)`;
    });
}

// ============================================================
// QR ÜRET
// ============================================================

async function generateQR() {
    const userId = document.getElementById("userId").value;
    const ttl    = parseInt(document.getElementById("ttlRange").value);
    const btn    = document.getElementById("generateBtn");

    if (!userId) { showToast("Lütfen bir kullanıcı seçin", "error"); return; }

    btn.disabled = true;
    btn.innerHTML = `<span class="spinner"></span> Üretiliyor...`;

    try {
        const res  = await fetch("/api/generate", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body:    JSON.stringify({ user_id: userId, ttl })
        });
        const data = await res.json();

        if (!data.success) {
            showToast(data.error || "Hata oluştu", "error");
            return;
        }

        displayQR(data);
        showToast("QR kod başarıyla üretildi ✓");

    } catch (e) {
        showToast("Sunucu hatası", "error");
    } finally {
        btn.disabled = false;
        btn.innerHTML = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="20" height="20"><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/><rect x="14" y="14" width="3" height="3"/><rect x="18" y="14" width="3" height="3"/><rect x="14" y="18" width="3" height="3"/><rect x="18" y="18" width="3" height="3"/></svg> Güvenli QR Üret`;
    }
}

function displayQR(data) {
    currentToken   = data.token;
    tokenExpiresAt = data.expires_at;

    // QR göster
    document.getElementById("qrImage").src = data.qr_image;
    document.getElementById("qrUserInfo").textContent =
        `${data.user.name} • ${data.user.role} • TTL: ${data.ttl}sn`;
    document.getElementById("tokenDisplay").textContent = data.token;
    document.getElementById("qrResultCard").style.display = "block";

    // Meta bilgiler
    const meta = document.getElementById("tokenMeta");
    meta.innerHTML = `
        <div class="meta-item">
            <div class="meta-label">JTI (Token ID)</div>
            <div class="meta-value">${data.jti.substring(0, 18)}...</div>
        </div>
        <div class="meta-item">
            <div class="meta-label">User Hash (SHA-256)</div>
            <div class="meta-value">${data.user_hash}</div>
        </div>
        <div class="meta-item">
            <div class="meta-label">Algoritma</div>
            <div class="meta-value">HMAC-SHA256</div>
        </div>
        <div class="meta-item">
            <div class="meta-label">Geçerlilik</div>
            <div class="meta-value">${data.ttl} saniye</div>
        </div>
    `;

    // Geri sayım
    startCountdown(data.ttl);

    // Token analiz sekmesini doldur
    document.getElementById("analyzeToken").value = data.token;
}

// ============================================================
// GERİ SAYIM
// ============================================================

function startCountdown(ttl) {
    if (countdownInterval) clearInterval(countdownInterval);

    let remaining = ttl;
    const total   = ttl;

    function update() {
        const timerEl = document.getElementById("countdownTimer");
        const barEl   = document.getElementById("countdownBar");

        if (!timerEl) return;

        timerEl.textContent = remaining;
        timerEl.className   = "countdown-timer";

        const pct = (remaining / total) * 100;
        barEl.style.width = pct + "%";

        if (remaining <= 30) {
            timerEl.classList.add("warning");
            barEl.style.background = "var(--yellow)";
        }
        if (remaining <= 10) {
            timerEl.classList.remove("warning");
            timerEl.classList.add("danger");
            barEl.style.background = "var(--red)";
        }

        if (remaining <= 0) {
            clearInterval(countdownInterval);
            timerEl.textContent = "SÜRESI DOLDU";
            timerEl.className   = "countdown-timer danger";
            barEl.style.width   = "0%";
            showToast("⏰ Token süresi doldu!", "error");
        }

        remaining--;
    }

    update();
    countdownInterval = setInterval(update, 1000);
}

// ============================================================
// KOPYALA
// ============================================================

function copyToken() {
    if (!currentToken) return;
    navigator.clipboard.writeText(currentToken).then(() => {
        showToast("Token panoya kopyalandı ✓");
        document.getElementById("copyTokenBtn").textContent = "✅";
        setTimeout(() => {
            document.getElementById("copyTokenBtn").textContent = "📋";
        }, 2000);
    });
}

// ============================================================
// DOĞRULAMA SEKMESİNE GÖNDER
// ============================================================

function sendToVerify() {
    if (!currentToken) return;
    document.getElementById("verifyToken").value = currentToken;
    // Doğrula sekmesine geç
    document.querySelectorAll(".tab").forEach(t => t.classList.remove("active"));
    document.querySelectorAll(".tab-content").forEach(p => p.classList.remove("active"));
    document.getElementById("tab-verify").classList.add("active");
    document.getElementById("panel-verify").classList.add("active");
    showToast("Token doğrulama sekmesine gönderildi");
}

// ============================================================
// TOKEN DOĞRULA
// ============================================================

async function verifyToken() {
    const token = document.getElementById("verifyToken").value.trim();
    if (!token) { showToast("Token boş olamaz", "error"); return; }

    try {
        const res  = await fetch("/api/verify", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body:    JSON.stringify({ token })
        });
        const data = await res.json();

        displayVerifyResult(data);
        refreshLog();

    } catch (e) {
        showToast("Sunucu hatası", "error");
    }
}

function displayVerifyResult(data) {
    const card    = document.getElementById("verifyResultCard");
    const result  = document.getElementById("verifyResult");
    const details = document.getElementById("verifyDetails");

    card.style.display = "block";

    // Sonuç kutusu
    const icons = {
        SUCCESS:           { icon: "✅", title: "Kimlik Doğrulandı",          cls: "success" },
        REPLAY_ATTACK:     { icon: "🔄", title: "Replay Attack Engellendi!",   cls: "replay"  },
        TOKEN_EXPIRED:     { icon: "⏰", title: "Token Süresi Dolmuş",         cls: "failure" },
        INVALID_SIGNATURE: { icon: "⚠️", title: "Geçersiz İmza — Manipülasyon!", cls: "failure" },
        INVALID_FORMAT:    { icon: "❌", title: "Geçersiz Format",              cls: "failure" },
        MISSING_CLAIMS:    { icon: "❌", title: "Eksik Alanlar",               cls: "failure" },
        INVALID_HEADER:    { icon: "❌", title: "Geçersiz Header",             cls: "failure" },
        INVALID_PAYLOAD:   { icon: "❌", title: "Geçersiz Payload",            cls: "failure" }
    };

    const info = icons[data.reason] || { icon: "❓", title: data.reason, cls: "failure" };

    result.className = `verify-result ${info.cls}`;
    result.innerHTML = `
        <span class="verify-icon">${info.icon}</span>
        <div class="verify-title">${info.title}</div>
        <span class="verify-reason">${data.reason}</span>
        ${data.user && data.valid ? `
        <div class="user-card">
            <div class="user-avatar">👤</div>
            <div>
                <div class="user-name">${data.user.name}</div>
                <div class="user-role">${data.user.role} • ${data.user.department}</div>
            </div>
        </div>` : ""}
    `;

    // Detaylar
    const det = data.details || {};
    let rows  = "";

    if (det.message) {
        const cls = data.valid ? "success" : (data.reason === "REPLAY_ATTACK" ? "attack" : "attack");
        rows += detailRow("Mesaj", det.message, data.valid ? "success" : "attack");
    }
    if (det.remaining_sec !== undefined)  rows += detailRow("Kalan Süre", `${det.remaining_sec} saniye`);
    if (det.jti)                          rows += detailRow("JTI", det.jti.substring(0, 18) + "...");
    if (det.user_hash)                    rows += detailRow("User Hash", det.user_hash);
    if (det.algorithm)                    rows += detailRow("Algoritma", det.algorithm);
    if (det.elapsed_sec !== undefined)    rows += detailRow("Sona Erme", `${det.elapsed_sec}sn önce`, "attack");
    if (det.attack)                       rows += detailRow("⚠ Saldırı Tipi", det.attack, "attack");

    rows += detailRow("Doğrulama Zamanı", data.verified_at);

    details.innerHTML = rows;
}

function detailRow(key, val, valClass = "") {
    return `
        <div class="detail-row">
            <span class="detail-key">${key}</span>
            <span class="detail-value ${valClass}">${val}</span>
        </div>`;
}

// ============================================================
// SENARYOLAR
// ============================================================

const SCENARIOS = [
    {
        id:      "valid_token",
        name:    "Geçerli Token Doğrulama",
        desc:    "Normal senaryo: token üretilip doğrulanır",
        attack:  false,
        emoji:   "🔑"
    },
    {
        id:      "unique_jti",
        name:    "Benzersiz JTI Üretimi",
        desc:    "Her token farklı UUID içerir",
        attack:  false,
        emoji:   "🆔"
    },
    {
        id:      "multiple_users",
        name:    "Çoklu Kullanıcı Tokenları",
        desc:    "Farklı kullanıcılar farklı token alır",
        attack:  false,
        emoji:   "👥"
    },
    {
        id:      "no_plaintext",
        name:    "QR'da Plain-Text Yok",
        desc:    "Token içinde kullanıcı adı/email bulunmaz",
        attack:  false,
        emoji:   "🔒"
    },
    {
        id:      "ttl_accuracy",
        name:    "TTL Doğruluğu",
        desc:    "Sona erme zamanı doğru hesaplanır",
        attack:  false,
        emoji:   "⏱️"
    },
    {
        id:      "wrong_user_token",
        name:    "Token Sahibi Kimliği",
        desc:    "Token, doğru kullanıcı hash'ini taşır",
        attack:  false,
        emoji:   "🪪"
    },
    {
        id:      "new_token_after_use",
        name:    "Kullanım Sonrası Yeni Token",
        desc:    "Aynı kullanıcı yeni token alabilir",
        attack:  false,
        emoji:   "🔄"
    },
    {
        id:      "valid_token",
        name:    "Farklı Kullanıcı Token Üretimi",
        desc:    "Bob için token başarıyla üretilir",
        attack:  false,
        emoji:   "👤"
    },
    {
        id:      "unique_jti",
        name:    "İmza Doğrulama (Tekrar)",
        desc:    "HMAC imzası header+payload üzerinden hesaplanır",
        attack:  false,
        emoji:   "🔏"
    },
    {
        id:      "ttl_accuracy",
        name:    "Blacklist Temizleme",
        desc:    "Süresi dolmuş JTI'lar bellekten temizlenir",
        attack:  false,
        emoji:   "🧹"
    },
    // Saldırı Senaryoları
    {
        id:      "replay_attack",
        name:    "Replay Attack Önleme",
        desc:    "Aynı token 2. kez kullanılamaz",
        attack:  true,
        emoji:   "⚔️"
    },
    {
        id:      "expired_token",
        name:    "Süresi Dolmuş Token Reddi",
        desc:    "TTL aşıldıktan sonra token geçersizdir",
        attack:  true,
        emoji:   "⏰"
    },
    {
        id:      "tampered_token",
        name:    "Token Manipülasyon Tespiti",
        desc:    "Değiştirilen token imza doğrulamada başarısız olur",
        attack:  true,
        emoji:   "🔨"
    },
    {
        id:      "brute_force_jti",
        name:    "Brute-Force / Sahte Token",
        desc:    "Rastgele oluşturulmuş sahte token reddedilir",
        attack:  true,
        emoji:   "💣"
    }
];

function renderScenarios() {
    const normalList = document.getElementById("normalScenarios");
    const attackList = document.getElementById("attackScenarios");

    normalList.innerHTML = "";
    attackList.innerHTML = "";

    let normalIdx = 1, attackIdx = 1;

    SCENARIOS.forEach((s, i) => {
        const isAttack = s.attack;
        const num      = isAttack ? attackIdx++ : normalIdx++;
        const list     = isAttack ? attackList : normalList;

        const div = document.createElement("div");
        div.innerHTML = `
            <button class="scenario-btn ${isAttack ? "attack-btn" : ""}"
                    id="sbtn-${i}"
                    onclick="runScenario('${s.id}', ${i})">
                <div class="scenario-num">${num}</div>
                <div>
                    <div class="scenario-name">${s.emoji} ${s.name}</div>
                    <div style="font-size:0.7rem;color:var(--text-muted);margin-top:2px">${s.desc}</div>
                </div>
                <span class="scenario-badge badge-run" id="sbadge-${i}">▶ Çalıştır</span>
            </button>
            <div class="scenario-steps" id="ssteps-${i}"></div>
        `;
        list.appendChild(div);
    });
}

async function runScenario(id, idx) {
    const btn   = document.getElementById(`sbtn-${idx}`);
    const badge = document.getElementById(`sbadge-${idx}`);
    const steps = document.getElementById(`ssteps-${idx}`);

    btn.classList.add("loading");
    badge.textContent = "...";
    badge.className   = "scenario-badge badge-run";

    try {
        const res  = await fetch("/api/test/run", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body:    JSON.stringify({ scenario: id })
        });
        const data = await res.json();

        badge.textContent = data.passed ? "✅ GEÇTİ" : "❌ KALDI";
        badge.className   = `scenario-badge ${data.passed ? "badge-pass" : "badge-fail"}`;

        // Adımları göster
        steps.innerHTML = data.steps.map(s => `▸ ${s}`).join("\n");
        steps.classList.add("visible");

        refreshLog();

    } catch (e) {
        badge.textContent = "HATA";
        badge.className   = "scenario-badge badge-fail";
    } finally {
        btn.classList.remove("loading");
    }
}

async function runAllScenarios() {
    const allResult = document.getElementById("allResult");
    allResult.style.display = "block";
    allResult.textContent   = "⏳ Tüm senaryolar çalıştırılıyor...";

    let passed = 0, failed = 0;
    let log    = "Test Sonuçları:\n" + "─".repeat(50) + "\n";

    // Her senaryoyu sırayla çalıştır
    for (let i = 0; i < SCENARIOS.length; i++) {
        const s = SCENARIOS[i];
        try {
            const res  = await fetch("/api/test/run", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body:    JSON.stringify({ scenario: s.id })
            });
            const data = await res.json();

            const icon  = data.passed ? "✅" : "❌";
            const label = `${s.emoji} ${s.name}`;
            log += `${icon} [${s.attack ? "SALDIRI" : "NORMAL"}] ${label}\n`;

            if (data.passed) passed++;
            else             failed++;

            // Badge güncelle
            const badge = document.getElementById(`sbadge-${i}`);
            const steps = document.getElementById(`ssteps-${i}`);
            if (badge) {
                badge.textContent = data.passed ? "✅ GEÇTİ" : "❌ KALDI";
                badge.className   = `scenario-badge ${data.passed ? "badge-pass" : "badge-fail"}`;
            }
            if (steps) {
                steps.innerHTML = data.steps.map(s => `▸ ${s}`).join("\n");
                steps.classList.add("visible");
            }

            // Kısa bekleme (expired_token için 2sn zaten var)
            await new Promise(r => setTimeout(r, 100));

        } catch (e) {
            log += `❓ ${s.name} — HATA\n`;
            failed++;
        }
    }

    log += "\n" + "─".repeat(50) + "\n";
    log += `📊 SONUÇ: ${passed} GEÇTİ / ${failed} KALDI / ${SCENARIOS.length} TOPLAM\n`;
    log += passed === SCENARIOS.length
        ? "🏆 TÜM SENARYOLAR BAŞARILI!"
        : `⚠ ${failed} senaryo başarısız.`;

    allResult.textContent = log;

    const clr = passed === SCENARIOS.length ? "var(--green)" : "var(--yellow)";
    allResult.style.borderColor = clr;
    allResult.style.color       = clr;

    refreshLog();
    showToast(`${passed}/${SCENARIOS.length} senaryo başarılı`);
}

// ============================================================
// AUDİT LOG
// ============================================================

async function refreshLog() {
    try {
        const res  = await fetch("/api/log?n=80");
        const data = await res.json();
        renderLog(data.log);
    } catch (e) { /* sessiz hata */ }
}

function renderLog(entries) {
    const container = document.getElementById("logContainer");
    if (!container) return;

    if (!entries || entries.length === 0) {
        container.innerHTML = `<div class="log-empty">Henüz kayıt yok. QR üretin veya doğrulayın.</div>`;
        return;
    }

    const typeConfig = {
        QR_GENERATED:      { cls: "info",    label: "QR_GENERATED" },
        AUTH_SUCCESS:      { cls: "success", label: "AUTH_SUCCESS" },
        AUTH_FAILED:       { cls: "error",   label: "AUTH_FAILED" },
        REPLAY_ATTACK:     { cls: "error",   label: "REPLAY_ATTACK 🔄" },
        TOKEN_EXPIRED:     { cls: "warning", label: "EXPIRED ⏰" },
        INVALID_SIGNATURE: { cls: "error",   label: "INVALID_SIG ⚠️" },
        INVALID_FORMAT:    { cls: "error",   label: "INVALID_FORMAT" }
    };

    container.innerHTML = entries.map(e => {
        const cfg = typeConfig[e.event_type] || { cls: "info", label: e.event_type };
        const msg = e.details?.message || e.details?.reason || JSON.stringify(e.details).substring(0, 80);
        return `
            <div class="log-entry ${cfg.cls}">
                <span class="log-time">${e.time_str}</span>
                <span class="log-type" style="color:${cfg.cls === 'success' ? 'var(--green)' : cfg.cls === 'error' ? 'var(--red)' : cfg.cls === 'warning' ? 'var(--yellow)' : 'var(--blue)'}">${cfg.label}</span>
                <span class="log-msg">${msg}</span>
            </div>`;
    }).join("");
}

async function clearLog() {
    await fetch("/api/log/clear", { method: "POST" });
    refreshLog();
    showToast("Audit log temizlendi");
}

// ============================================================
// TOKEN ANALİZ
// ============================================================

async function analyzeToken() {
    const token = document.getElementById("analyzeToken").value.trim();
    if (!token) { showToast("Token boş olamaz", "error"); return; }

    try {
        const res  = await fetch("/api/decode", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body:    JSON.stringify({ token })
        });
        const data = await res.json();

        if (!data.success) { showToast("Analiz hatası", "error"); return; }

        displayAnalysis(data.decoded);
        document.getElementById("analyzeResultCard").style.display = "block";

    } catch (e) {
        showToast("Sunucu hatası", "error");
    }
}

function displayAnalysis(d) {
    const result = document.getElementById("analyzeResult");

    const exp = d.payload?.exp
        ? new Date(d.payload.exp * 1000).toLocaleTimeString("tr-TR")
        : "?";

    const iat = d.payload?.iat
        ? new Date(d.payload.iat * 1000).toLocaleTimeString("tr-TR")
        : "?";

    result.innerHTML = `
        <div class="analyze-section">
            <div class="analyze-title">📌 Token Özeti</div>
            <div class="analyze-val">${d.raw_token}</div>
        </div>

        <div class="analyze-section">
            <div class="analyze-title">🔖 Header (Algoritma Bilgisi)</div>
            <div class="analyze-val">alg: ${d.header?.alg || "?"}<br>typ: ${d.header?.typ || "?"}</div>
        </div>

        <div class="analyze-section">
            <div class="analyze-title">📦 Payload (Güvenli Veriler)</div>
            <div class="analyze-val">
sub (SHA-256 hash): ${d.payload?.sub_hashed?.substring(0, 32)}...<br>
jti (Token ID):     ${d.payload?.jti?.substring(0, 20)}...<br>
iat (Üretim):       ${iat}<br>
exp (Sona Erme):    ${exp}<br>
ver:                ${d.payload?.ver || "?"}
            </div>
            <div class="no-plain-text-badge">
                🔒 Plain-text kullanıcı adı/email YOK — SHA-256 ile korunuyor
            </div>
        </div>

        <div class="analyze-section">
            <div class="analyze-title">✍ İmza (HMAC-SHA256)</div>
            <div class="analyze-val">${d.signature}</div>
        </div>

        <div class="analyze-section" style="background:rgba(16,185,129,0.06);border-color:rgba(16,185,129,0.2)">
            <div class="analyze-title" style="color:var(--green)">💡 Güvenlik Notu</div>
            <div class="analyze-val" style="color:var(--text-secondary)">${d.note}</div>
        </div>
    `;
}

// ============================================================
// TOAST
// ============================================================

let toastTimeout;

function showToast(msg, type = "success") {
    const toast = document.getElementById("toast");
    toast.textContent = msg;
    toast.className   = `toast ${type === "error" ? "error" : ""} show`;

    clearTimeout(toastTimeout);
    toastTimeout = setTimeout(() => {
        toast.classList.remove("show");
    }, 3000);
}
