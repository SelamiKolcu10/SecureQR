"""
app.py — Flask REST API Backend
================================

Güvenli QR Kod ile Kimlik Doğrulama Sistemi — Ana Sunucu

Endpoint'ler:
    POST /api/generate   — Kullanıcı için QR token üret
    POST /api/verify     — Token doğrula
    GET  /api/users      — Kullanıcı listesi
    GET  /api/status     — Sistem durumu
    GET  /api/log        — Audit log
    GET  /               — Web arayüzü
"""

import time
from flask import Flask, request, jsonify, render_template, send_from_directory

from qr_auth.token_manager import generate_token, verify_token, decode_token_parts
from qr_auth.qr_generator   import generate_qr_safe
from qr_auth.models          import get_user, get_all_users, find_user_by_hash, audit_log
from qr_auth.replay_guard    import ReplayGuard


app = Flask(__name__)
app.config["JSON_ENSURE_ASCII"] = False  # Türkçe karakter desteği


# ===========================================================================
# YARDIMCI
# ===========================================================================

def _now_str() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


# ===========================================================================
# ENDPOINT: Web Arayüzü
# ===========================================================================

@app.route("/")
def index():
    """Ana sayfa — web arayüzünü sun."""
    return render_template("index.html")


@app.route("/static/qr_codes/<filename>")
def serve_qr(filename):
    import os
    return send_from_directory(os.path.join("static", "qr_codes"), filename)


# ===========================================================================
# ENDPOINT: Kullanıcı Listesi
# ===========================================================================

@app.route("/api/users", methods=["GET"])
def api_users():
    """Tüm demo kullanıcıları listele."""
    return jsonify({
        "success": True,
        "users": get_all_users()
    })


# ===========================================================================
# ENDPOINT: QR Token Üret
# ===========================================================================

@app.route("/api/generate", methods=["POST"])
def api_generate():
    """
    Kullanıcı için güvenli QR token üret.

    Request JSON:
        { "user_id": "alice", "ttl": 120 }

    Response:
        { "token": "...", "qr_image": "data:image/png;base64,...", ... }
    """
    data = request.get_json(silent=True) or {}
    user_id = data.get("user_id", "").strip()
    ttl     = int(data.get("ttl", 120))

    # Kullanıcı kontrolü
    user = get_user(user_id)
    if not user:
        return jsonify({"success": False, "error": f"Kullanıcı bulunamadı: '{user_id}'"}), 404

    if not user.get("active", False):
        audit_log.record("AUTH_FAILED", {
            "reason":  "Devre dışı kullanıcı",
            "user_id": user_id
        })
        return jsonify({
            "success": False,
            "error":   f"Kullanıcı '{user_id}' devre dışı — QR üretilemez"
        }), 403

    # TTL sınırı
    ttl = max(10, min(ttl, 3600))

    # Token üret
    token_info = generate_token(user_id, ttl)
    token      = token_info["token"]

    # QR görsel üret
    qr_image = generate_qr_safe(token)

    # Audit log
    audit_log.record("QR_GENERATED", {
        "user_id":    user_id,
        "user_name":  user["name"],
        "jti":        token_info["jti"],
        "ttl":        ttl,
        "expires_at": token_info["expires_at"]
    })

    return jsonify({
        "success":    True,
        "token":      token,
        "qr_image":   qr_image,
        "user":       {
            "user_id": user["user_id"],
            "name":    user["name"],
            "role":    user["role"]
        },
        "jti":        token_info["jti"],
        "ttl":        ttl,
        "expires_at": token_info["expires_at"],
        "user_hash":  token_info["user_hash"],
        "generated_at": _now_str(),
        "security_note": (
            "QR içinde açık veri YOK. "
            "Token = HMAC-SHA256 imzalı, "
            "SHA-256 hashed kullanıcı kimliği içerir."
        )
    })


# ===========================================================================
# ENDPOINT: Token Doğrula
# ===========================================================================

@app.route("/api/verify", methods=["POST"])
def api_verify():
    """
    QR token'ı doğrula — 4 güvenlik katmanı uygular.

    Request JSON:
        { "token": "header.payload.signature" }

    Response:
        { "valid": true/false, "reason": "...", "details": {...} }
    """
    data  = request.get_json(silent=True) or {}
    token = data.get("token", "").strip()

    if not token:
        return jsonify({"success": False, "error": "Token boş olamaz"}), 400

    # Doğrulama
    result = verify_token(token)

    # Başarılı → Kullanıcı bilgilerini ekle
    user_info = None
    if result.valid:
        user_hash_prefix = result.details.get("user_hash", "").replace("...", "")
        # Full hash bulmak için token'ı decode et
        parts = token.split(".")
        if len(parts) == 3:
            import json, base64
            try:
                payload_b64 = parts[1]
                padding = 4 - len(payload_b64) % 4
                if padding != 4:
                    payload_b64 += "=" * padding
                payload = json.loads(base64.urlsafe_b64decode(payload_b64))
                user = find_user_by_hash(payload.get("sub", ""))
                if user:
                    user_info = {
                        "user_id":    user["user_id"],
                        "name":       user["name"],
                        "role":       user["role"],
                        "department": user["department"]
                    }
            except Exception:
                pass

    # Audit log
    event_type = "AUTH_SUCCESS" if result.valid else result.reason
    audit_log.record(event_type, {
        "valid":   result.valid,
        "reason":  result.reason,
        "details": result.details
    })

    return jsonify({
        "success": True,
        "valid":   result.valid,
        "reason":  result.reason,
        "details": result.details,
        "user":    user_info,
        "verified_at": _now_str()
    })


# ===========================================================================
# ENDPOINT: Token Yapısını Göster (Eğitim Amaçlı)
# ===========================================================================

@app.route("/api/decode", methods=["POST"])
def api_decode():
    """
    Token yapısını göster — imza doğrulamadan decode.
    Eğitim amaçlı: QR içinde plain metin YOK olduğunu kanıtlar.
    """
    data  = request.get_json(silent=True) or {}
    token = data.get("token", "").strip()

    if not token:
        return jsonify({"success": False, "error": "Token boş olamaz"}), 400

    decoded = decode_token_parts(token)
    return jsonify({"success": True, "decoded": decoded})


# ===========================================================================
# ENDPOINT: Sistem Durumu
# ===========================================================================

@app.route("/api/status", methods=["GET"])
def api_status():
    """Sistem durumunu ve güvenlik bileşenlerini göster."""
    from qr_auth.token_manager import replay_guard
    stats = replay_guard.get_stats()

    return jsonify({
        "success": True,
        "status":  "running",
        "security_components": {
            "token_signing":    "HMAC-SHA256",
            "user_id_hashing":  "SHA-256",
            "replay_protection": "JTI Blacklist",
            "default_ttl_sec":  120,
            "replay_guard":     stats
        },
        "server_time": _now_str()
    })


# ===========================================================================
# ENDPOINT: Audit Log
# ===========================================================================

@app.route("/api/log", methods=["GET"])
def api_log():
    """Son olayları döndür."""
    n = int(request.args.get("n", 50))
    return jsonify({
        "success": True,
        "log":     audit_log.get_recent(n),
        "attacks": audit_log.get_attacks()
    })


@app.route("/api/log/clear", methods=["POST"])
def api_log_clear():
    """Audit log'u temizle."""
    audit_log.clear()
    return jsonify({"success": True, "message": "Audit log temizlendi"})


# ===========================================================================
# ENDPOINT: Test Senaryoları (Otomatik)
# ===========================================================================

@app.route("/api/test/run", methods=["POST"])
def api_run_test():
    """
    Belirli bir test senaryosunu çalıştır ve sonucu döndür.
    
    Request: { "scenario": "replay_attack" }
    """
    data     = request.get_json(silent=True) or {}
    scenario = data.get("scenario", "")

    result = run_test_scenario(scenario)
    return jsonify(result)


def run_test_scenario(scenario: str) -> dict:
    """Test senaryolarını çalıştır."""
    from qr_auth.token_manager import generate_token, verify_token, SECRET_KEY
    import hmac, hashlib, time

    steps = []
    passed = False

    if scenario == "valid_token":
        # Senaryo 1: Geçerli token doğrulanmalı
        info   = generate_token("alice", ttl=60)
        result = verify_token(info["token"])
        passed = result.valid
        steps  = [
            "Alice için token üretildi (TTL: 60sn)",
            f"Token: {info['token'][:30]}...",
            f"Doğrulama: {'✅ BAŞARILI' if passed else '❌ BAŞARISIZ'}",
            f"Neden: {result.reason}"
        ]

    elif scenario == "replay_attack":
        # Senaryo: Replay Attack — aynı token 2 kez
        info   = generate_token("bob", ttl=60)
        token  = info["token"]
        r1     = verify_token(token)
        r2     = verify_token(token)
        passed = r1.valid and not r2.valid and r2.reason == "REPLAY_ATTACK"
        steps  = [
            "Bob için token üretildi",
            f"1. Kullanım: {'✅ BAŞARILI' if r1.valid else '❌'}",
            f"2. Kullanım (Replay): {'✅ Engellendi!' if not r2.valid else '❌ Geçti (güvenlik açığı!)'}",
            f"Sonuç: {r2.reason}",
            f"Test: {'✅ GEÇTİ' if passed else '❌ KALDI'}"
        ]

    elif scenario == "expired_token":
        # Senaryo: Süresi Dolmuş Token
        info  = generate_token("charlie", ttl=1)  # 1 saniye TTL
        token = info["token"]
        time.sleep(2)  # 2 saniye bekle
        result = verify_token(token)
        passed = not result.valid and result.reason == "TOKEN_EXPIRED"
        steps  = [
            "Charlie için token üretildi (TTL: 1sn)",
            "2 saniye beklendi...",
            f"Doğrulama sonucu: {result.reason}",
            f"Test: {'✅ GEÇTİ — Süresi dolmuş token reddedildi!' if passed else '❌ KALDI'}"
        ]

    elif scenario == "tampered_token":
        # Senaryo: Değiştirilmiş Token (Signature Manipulation)
        info   = generate_token("diana", ttl=60)
        token  = info["token"]
        # Son karakteri değiştir
        tampered = token[:-4] + "XXXX"
        result   = verify_token(tampered)
        passed   = not result.valid and result.reason == "INVALID_SIGNATURE"
        steps    = [
            "Diana için token üretildi",
            f"Token sonuna 'XXXX' eklenerek değiştirildi",
            f"Sonuç: {result.reason}",
            f"Test: {'✅ GEÇTİ — Manipülasyon tespit edildi!' if passed else '❌ KALDI'}"
        ]

    elif scenario == "no_plaintext":
        # Senaryo: QR'da Plain-text kullanıcı adı yok
        info  = generate_token("alice", ttl=60)
        token = info["token"]
        # Token içinde "alice" geçiyor mu?
        contains_plaintext = "alice" in token or "Alice" in token
        passed = not contains_plaintext
        steps  = [
            "Alice için token üretildi",
            f"Token içinde 'alice' aranıyor...",
            f"Plain-text bulundu mu: {'EVET (güvenlik açığı!)' if contains_plaintext else 'HAYIR ✅'}",
            f"User ID SHA-256 hash ile korunuyor",
            f"Test: {'✅ GEÇTİ — Plain-text YOK' if passed else '❌ KALDI'}"
        ]

    elif scenario == "unique_jti":
        # Senaryo: Her token benzersiz JTI
        t1 = generate_token("alice", ttl=60)
        t2 = generate_token("alice", ttl=60)
        passed = t1["jti"] != t2["jti"]
        steps  = [
            "Aynı kullanıcı için 2 token üretildi",
            f"JTI 1: {t1['jti'][:20]}...",
            f"JTI 2: {t2['jti'][:20]}...",
            f"Benzersiz mi: {'✅ EVET' if passed else '❌ HAYIR'}",
            f"Test: {'✅ GEÇTİ' if passed else '❌ KALDI'}"
        ]

    elif scenario == "multiple_users":
        # Senaryo: Farklı kullanıcılar farklı token
        t_alice   = generate_token("alice", ttl=60)
        t_bob     = generate_token("bob", ttl=60)
        r_alice   = verify_token(t_alice["token"])
        r_bob     = verify_token(t_bob["token"])
        passed    = r_alice.valid and r_bob.valid and t_alice["token"] != t_bob["token"]
        steps     = [
            "Alice ve Bob için ayrı tokenlar üretildi",
            f"Alice token doğrulama: {'✅' if r_alice.valid else '❌'}",
            f"Bob token doğrulama: {'✅' if r_bob.valid else '❌'}",
            f"Tokenlar farklı mı: {'✅ EVET' if t_alice['token'] != t_bob['token'] else '❌ HAYIR'}",
            f"Test: {'✅ GEÇTİ' if passed else '❌ KALDI'}"
        ]

    elif scenario == "wrong_user_token":
        # Senaryo: Alice'in tokenını Bob olarak doğrulamaya çalış
        info   = generate_token("alice", ttl=60)
        result = verify_token(info["token"])
        # Token geçerli ama user_hash bob'a ait değil
        import hashlib
        bob_hash = hashlib.sha256("bob".encode()).hexdigest()
        import json, base64
        parts = info["token"].split(".")
        payload_b64 = parts[1] + "=="
        payload = json.loads(base64.urlsafe_b64decode(payload_b64))
        is_alice = payload["sub"] == hashlib.sha256("alice".encode()).hexdigest()
        is_bob   = payload["sub"] == bob_hash
        passed   = is_alice and not is_bob
        steps    = [
            "Alice için token üretildi",
            f"Payload'daki sub (hash): {payload['sub'][:20]}...",
            f"Alice hash mi: {'✅ EVET' if is_alice else 'HAYIR'}",
            f"Bob hash mi: {'❌ HAYIR' if not is_bob else 'EVET (yanlış!)'}",
            f"Test: {'✅ GEÇTİ — Token sahibi doğru tespit edildi' if passed else '❌ KALDI'}"
        ]

    elif scenario == "ttl_accuracy":
        # Senaryo: TTL değeri doğru mu?
        ttl    = 90
        before = int(time.time())
        info   = generate_token("alice", ttl=ttl)
        after  = int(time.time())
        expected_min = before + ttl
        expected_max = after + ttl
        passed = expected_min <= info["expires_at"] <= expected_max + 1
        steps  = [
            f"Token TTL={ttl}sn ile üretildi",
            f"expires_at: {info['expires_at']}",
            f"Beklenen aralık: [{expected_min}, {expected_max}]",
            f"TTL doğru mu: {'✅ EVET' if passed else '❌ HAYIR'}",
            f"Test: {'✅ GEÇTİ' if passed else '❌ KALDI'}"
        ]

    elif scenario == "new_token_after_use":
        # Senaryo: Eski token kullanıldıktan sonra yeni token geçerli
        t1 = generate_token("alice", ttl=60)
        verify_token(t1["token"])  # Kullan (blacklist'e ekle)
        t2 = generate_token("alice", ttl=60)
        r2 = verify_token(t2["token"])
        passed = r2.valid
        steps  = [
            "Alice için ilk token üretildi ve kullanıldı",
            "Alice için yeni (ikinci) token üretildi",
            f"İkinci token doğrulanabildi mi: {'✅ EVET' if r2.valid else '❌ HAYIR'}",
            f"Test: {'✅ GEÇTİ — Yeni token bağımsız çalışıyor' if passed else '❌ KALDI'}"
        ]

    elif scenario == "brute_force_jti":
        # Saldırı Senaryosu: Rastgele JTI ile sahte token
        fake_token = "eyJhbGciOiJITUFDLVNIQTI1NiIsInR5cCI6IlFSLUFVVEgifQ.eyJzdWIiOiJhYmNkZWYiLCJqdGkiOiJmYWtlLXV1aWQiLCJpYXQiOjE3MDAwMDAwMDAsImV4cCI6OTk5OTk5OTk5OX0.FAKESIGNATURE"
        result = verify_token(fake_token)
        passed = not result.valid
        steps  = [
            "Sahte token oluşturuldu (rastgele imza)",
            f"Doğrulama sonucu: {result.reason}",
            f"Test: {'✅ GEÇTİ — Sahte token reddedildi!' if passed else '❌ KALDI (GÜVENLİK AÇIĞI!)'}"
        ]

    else:
        steps  = [f"Bilinmeyen senaryo: {scenario}"]
        passed = False

    return {
        "scenario": scenario,
        "passed":   passed,
        "steps":    steps,
        "result":   "✅ GEÇTİ" if passed else "❌ KALDI"
    }


# ===========================================================================
# ÇALIŞTIR
# ===========================================================================

if __name__ == "__main__":
    print("=" * 60)
    print("  Güvenli QR Kod Kimlik Doğrulama Sistemi")
    print("  Data Security Projesi — Konu 9")
    print("=" * 60)
    print("  Sunucu: http://localhost:5000")
    print("  Güvenlik: HMAC-SHA256 + SHA-256 + Replay Guard")
    print("=" * 60)
    app.run(debug=True, host="0.0.0.0", port=5000)
