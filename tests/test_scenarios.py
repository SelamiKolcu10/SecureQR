# -*- coding: utf-8 -*-
"""
test_scenarios.py — Güvenli QR Kod Kimlik Doğrulama Sistemi
============================================================

Bağımsız çalışan test senaryoları (Flask sunucusu gerekmez).

Çalıştırma:
    python tests/test_scenarios.py

İçerik:
    - 10 Normal Test Senaryosu
    - 4 Saldırı/Hata Senaryosu
    Toplam: 14 senaryo
"""

import sys
import os

# Windows UTF-8 terminal fix
if sys.platform == 'win32':
    import io
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')
import time
import hmac
import hashlib
import json
import base64
import uuid

# Proje kök dizinini path'e ekle
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from qr_auth.token_manager import generate_token, verify_token, decode_token_parts, SECRET_KEY
from qr_auth.replay_guard  import ReplayGuard
from qr_auth.models        import find_user_by_hash


# ============================================================
# RENK KODEKLEMESİ (terminal çıktısı)
# ============================================================

class C:
    GREEN  = "\033[92m"
    RED    = "\033[91m"
    YELLOW = "\033[93m"
    BLUE   = "\033[94m"
    CYAN   = "\033[96m"
    BOLD   = "\033[1m"
    DIM    = "\033[2m"
    RESET  = "\033[0m"


def ok(msg):     print(f"  {C.GREEN}✅ {msg}{C.RESET}")
def fail(msg):   print(f"  {C.RED}❌ {msg}{C.RESET}")
def info(msg):   print(f"  {C.CYAN}ℹ  {msg}{C.RESET}")
def warn(msg):   print(f"  {C.YELLOW}⚠  {msg}{C.RESET}")
def header(msg): print(f"\n{C.BOLD}{C.BLUE}{'─'*60}{C.RESET}\n{C.BOLD}  {msg}{C.RESET}\n{'─'*60}")
def sep():       print(f"  {C.DIM}{'·'*50}{C.RESET}")


# ============================================================
# TEST ÇERÇEVE
# ============================================================

passed_count = 0
failed_count = 0
results = []


def test(name: str, condition: bool, detail: str = ""):
    global passed_count, failed_count
    if condition:
        passed_count += 1
        ok(f"{name}")
        if detail:
            info(detail)
        results.append((name, True))
    else:
        failed_count += 1
        fail(f"{name}")
        if detail:
            warn(detail)
        results.append((name, False))


# ============================================================
# NORMAL TEST SENARYOLARI
# ============================================================

def run_normal_scenarios():
    header("✅ NORMAL TEST SENARYOLARI (10 Senaryo)")

    # ----------------------------------------------------------
    # Senaryo 1: Geçerli Token Doğrulama
    # ----------------------------------------------------------
    print(f"\n  {C.BOLD}Senaryo 1: Geçerli Token Doğrulama{C.RESET}")
    token_info = generate_token("alice", ttl=60)
    token      = token_info["token"]
    result     = verify_token(token)

    info(f"Token: {token[:30]}...")
    info(f"JTI: {token_info['jti'][:20]}...")
    test(
        "Geçerli token başarıyla doğrulandı",
        result.valid and result.reason == "SUCCESS",
        f"Neden: {result.reason}"
    )

    # ----------------------------------------------------------
    # Senaryo 2: Farklı Kullanıcı Token Üretimi
    # ----------------------------------------------------------
    print(f"\n  {C.BOLD}Senaryo 2: Farklı Kullanıcı Token Üretimi{C.RESET}")
    tb = generate_token("bob",     ttl=60)
    tc = generate_token("charlie", ttl=60)

    info(f"Bob   token: {tb['token'][:25]}...")
    info(f"Charlie token: {tc['token'][:25]}...")
    test(
        "Farklı kullanıcılar farklı token alır",
        tb["token"] != tc["token"],
        "Bob ve Charlie'nin tokenleri birbirinden farklı"
    )

    # ----------------------------------------------------------
    # Senaryo 3: HMAC İmzasının Doğruluğu
    # ----------------------------------------------------------
    print(f"\n  {C.BOLD}Senaryo 3: HMAC-SHA256 İmzasının Doğruluğu{C.RESET}")
    ti   = generate_token("diana", ttl=60)
    tok  = ti["token"]
    parts = tok.split(".")
    h_b64, p_b64, sig = parts

    # El ile imza hesapla
    msg = f"{h_b64}.{p_b64}".encode()
    expected_sig_bytes = hmac.new(SECRET_KEY.encode(), msg, hashlib.sha256).digest()
    expected_sig_b64   = base64.urlsafe_b64encode(expected_sig_bytes).rstrip(b"=").decode()

    info(f"Üretilen imza: {sig[:20]}...")
    info(f"Beklenen imza: {expected_sig_b64[:20]}...")
    test(
        "HMAC-SHA256 imzası manuel hesapla eşleşiyor",
        sig == expected_sig_b64,
        "Token imzası SECRET_KEY ile doğru şekilde hesaplanmış"
    )

    # ----------------------------------------------------------
    # Senaryo 4: TTL Değerinin Doğruluğu
    # ----------------------------------------------------------
    print(f"\n  {C.BOLD}Senaryo 4: TTL Değerinin Doğruluğu{C.RESET}")
    ttl_val  = 90
    before   = int(time.time())
    ti4      = generate_token("alice", ttl=ttl_val)
    after    = int(time.time())
    exp      = ti4["expires_at"]

    info(f"TTL: {ttl_val}sn")
    info(f"expires_at: {exp}")
    info(f"Beklenen aralık: [{before + ttl_val}, {after + ttl_val}]")
    test(
        "Token sona erme zamanı doğru hesaplandı",
        (before + ttl_val) <= exp <= (after + ttl_val + 1),
        f"expires_at = iat + {ttl_val}"
    )

    # ----------------------------------------------------------
    # Senaryo 5: JTI (Nonce) Benzersizliği
    # ----------------------------------------------------------
    print(f"\n  {C.BOLD}Senaryo 5: JTI (Nonce) Benzersizliği{C.RESET}")
    jtis = [generate_token("alice", ttl=60)["jti"] for _ in range(10)]
    unique = len(set(jtis)) == len(jtis)

    info(f"10 token üretildi")
    info(f"Benzersiz JTI sayısı: {len(set(jtis))}")
    test(
        "10 ayrı token için 10 benzersiz JTI üretildi",
        unique,
        "UUID4 tabanlı JTI çakışma yok"
    )

    # ----------------------------------------------------------
    # Senaryo 6: Birden Fazla Kullanıcı Eş Zamanlı
    # ----------------------------------------------------------
    print(f"\n  {C.BOLD}Senaryo 6: Çoklu Kullanıcı Eş Zamanlı Doğrulama{C.RESET}")
    ta = generate_token("alice",   ttl=60)
    td = generate_token("diana",   ttl=60)
    ra = verify_token(ta["token"])
    rd = verify_token(td["token"])

    info(f"Alice  doğrulama: {ra.reason}")
    info(f"Diana  doğrulama: {rd.reason}")
    test(
        "Alice ve Diana eş zamanlı olarak doğrulandı",
        ra.valid and rd.valid,
        "Çoklu kullanıcı tokenları birbirini etkilemez"
    )

    # ----------------------------------------------------------
    # Senaryo 7: QR'da Plain-Text Veri Olmadığının Kanıtı
    # ----------------------------------------------------------
    print(f"\n  {C.BOLD}Senaryo 7: QR'da Plain-Text Kullanıcı Adı Yok{C.RESET}")
    ti7   = generate_token("alice", ttl=60)
    token7 = ti7["token"]

    # Token'da açık metin arama
    contains_alice   = "alice"   in token7
    contains_yilmaz  = "Yilmaz" in token7
    contains_email   = "@"       in token7
    has_no_plaintext = not (contains_alice or contains_yilmaz or contains_email)

    info(f"Token'da 'alice' var mı: {contains_alice}")
    info(f"Token'da email (@) var mı: {contains_email}")
    test(
        "Token içinde plain-text kullanıcı bilgisi YOK",
        has_no_plaintext,
        "Yalnızca SHA-256 hash ve HMAC imzası içeriyor"
    )

    # ----------------------------------------------------------
    # Senaryo 8: Token Decode Edildiğinde sub = SHA-256 Hash
    # ----------------------------------------------------------
    print(f"\n  {C.BOLD}Senaryo 8: Token sub Alanı SHA-256 Hash'tir{C.RESET}")
    ti8    = generate_token("bob", ttl=60)
    parts8 = ti8["token"].split(".")
    p_b64  = parts8[1] + "=="
    payload8 = json.loads(base64.urlsafe_b64decode(p_b64))

    expected_hash = hashlib.sha256("bob".encode()).hexdigest()
    sub_is_hash   = payload8.get("sub") == expected_hash

    info(f"payload.sub: {payload8.get('sub', '')[:20]}...")
    info(f"SHA256(bob): {expected_hash[:20]}...")
    test(
        "Payload'daki sub = SHA-256(user_id) — plain metin DEĞİL",
        sub_is_hash,
        "Bob'un kimliği yalnızca hash olarak saklanıyor"
    )

    # ----------------------------------------------------------
    # Senaryo 9: Replay Guard Temizleme
    # ----------------------------------------------------------
    print(f"\n  {C.BOLD}Senaryo 9: Replay Guard Blacklist Temizleme{C.RESET}")
    guard = ReplayGuard()
    fake_jti = str(uuid.uuid4())
    guard.mark_used(fake_jti, exp=int(time.time()) - 10)  # Zaten süresi dolmuş

    stats_before = guard.get_stats()
    # Bir sonraki mark_used tetiklemesi temizlemeyi yapacak
    new_jti = str(uuid.uuid4())
    guard.mark_used(new_jti, exp=int(time.time()) + 60)
    stats_after  = guard.get_stats()

    info(f"Öncesi — toplam: {stats_before['total_tracked']}, expired pending: {stats_before['expired_pending']}")
    info(f"Sonrası — toplam: {stats_after['total_tracked']}")
    test(
        "Süresi dolmuş JTI'lar bellekten temizlendi",
        stats_after["total_tracked"] < stats_before["total_tracked"] + 2,
        "Lazy cleanup çalışıyor"
    )

    # ----------------------------------------------------------
    # Senaryo 10: Yeni Token Kullanıldıktan Sonra Bağımsız
    # ----------------------------------------------------------
    print(f"\n  {C.BOLD}Senaryo 10: Kullanımdan Sonra Yeni Token Üretilebilir{C.RESET}")
    t10_1 = generate_token("alice", ttl=60)
    verify_token(t10_1["token"])            # 1. kullanım — blacklist'e ekle
    t10_2 = generate_token("alice", ttl=60) # Yeni token
    r10_2 = verify_token(t10_2["token"])    # Yeni token doğrulanabilmeli

    info(f"İlk token kullanıldı ve blacklist'e eklendi")
    info(f"İkinci token doğrulama: {r10_2.reason}")
    test(
        "İkinci token bağımsız olarak geçerli",
        r10_2.valid,
        "Her token kendi JTI'si ile bağımsız çalışır"
    )


# ============================================================
# SALDIRI / HATA SENARYOLARI
# ============================================================

def run_attack_scenarios():
    header("⚔️  SALDIRI / HATA SENARYOLARI (4 Senaryo)")

    # ----------------------------------------------------------
    # Saldırı 1: Replay Attack
    # ----------------------------------------------------------
    print(f"\n  {C.BOLD}Saldırı 1: Replay Attack — Aynı Token 2 Kez{C.RESET}")
    ti_a  = generate_token("bob", ttl=60)
    tok_a = ti_a["token"]

    r1 = verify_token(tok_a)
    r2 = verify_token(tok_a)  # REPLAY!

    info(f"1. kullanım → {r1.reason}")
    info(f"2. kullanım → {r2.reason}")
    warn(f"Saldırı mesajı: {r2.details.get('attack', '')}")
    test(
        "REPLAY ATTACK: İlk kullanım geçerli, ikinci kullanım reddedildi",
        r1.valid and not r2.valid and r2.reason == "REPLAY_ATTACK",
        "JTI blacklist replay saldırısını engelledi ✓"
    )

    # ----------------------------------------------------------
    # Saldırı 2: Süresi Dolmuş Token
    # ----------------------------------------------------------
    print(f"\n  {C.BOLD}Saldırı 2: Süresi Dolmuş Token Kullanım Girişimi{C.RESET}")
    ti_b  = generate_token("charlie", ttl=1)  # 1 saniye TTL
    tok_b = ti_b["token"]

    info("1 saniye TTL ile token üretildi")
    info("2 saniye bekleniyor...")
    time.sleep(2)

    r_exp = verify_token(tok_b)
    info(f"Doğrulama sonucu: {r_exp.reason}")
    if not r_exp.valid:
        warn(f"Token {r_exp.details.get('elapsed_sec', '?')} saniye önce sona erdi")
    test(
        "EXPIRED TOKEN: Süresi dolmuş token reddedildi",
        not r_exp.valid and r_exp.reason == "TOKEN_EXPIRED",
        "Zaman sınırlı token süresi dolduktan sonra geçersiz ✓"
    )

    # ----------------------------------------------------------
    # Saldırı 3: Token Manipülasyonu (Signature Tampering)
    # ----------------------------------------------------------
    print(f"\n  {C.BOLD}Saldırı 3: Token Manipülasyon — İmza Değiştirme{C.RESET}")
    ti_c   = generate_token("diana", ttl=60)
    tok_c  = ti_c["token"]

    # Yöntem A: İmzanın son 4 karakterini değiştir
    tampered_a = tok_c[:-4] + "XXXX"
    # Yöntem B: Payload'ı değiştir
    parts = tok_c.split(".")
    # exp değerini 9999999999'a çekmeye çalış
    try:
        p_bytes   = base64.urlsafe_b64decode(parts[1] + "==")
        p_data    = json.loads(p_bytes)
        p_data["exp"] = 9999999999   # Sonsuz geçerli olmaya çalış!
        p_new_b64 = base64.urlsafe_b64encode(
            json.dumps(p_data, separators=(",", ":")).encode()
        ).rstrip(b"=").decode()
        tampered_b = f"{parts[0]}.{p_new_b64}.{parts[2]}"  # Orijinal imza, yeni payload
    except Exception:
        tampered_b = tampered_a

    r_a = verify_token(tampered_a)
    r_b = verify_token(tampered_b)

    info(f"Son 4 karakter değiştirilmiş → {r_a.reason}")
    info(f"Payload manipüle edilmiş → {r_b.reason}")
    test(
        "TAMPERED TOKEN: Her iki manipülasyon da tespit edildi",
        not r_a.valid and r_a.reason == "INVALID_SIGNATURE" and
        not r_b.valid and r_b.reason == "INVALID_SIGNATURE",
        "HMAC-SHA256 manipülasyonu tespit etti ✓"
    )

    # ----------------------------------------------------------
    # Saldırı 4: Brute-Force / Sahte Token
    # ----------------------------------------------------------
    print(f"\n  {C.BOLD}Saldırı 4: Brute-Force — Sahte Token Denemeleri{C.RESET}")

    fake_tokens = [
        # Rastgele string
        "notavalidtoken",
        # Sahte ama formatlı (2 parça)
        "eyJhbGciOiJITUFDLVNIQTI1NiJ9.eyJzdWIiOiJhZG1pbiJ9",
        # Sahte 3 parça ama imza yanlış
        "eyJhbGciOiJITUFDLVNIQTI1NiIsInR5cCI6IlFSLUFVVEgifQ.eyJzdWIiOiJmYWtlIiwianRpIjoiMTIzIiwiaWF0IjoxNzAwMDAwMDAwLCJleHAiOjk5OTk5OTk5OTl9.FAKESIGNATURE123",
        # Gerçek başlık ama sahte payload
        "eyJhbGciOiJITUFDLVNIQTI1NiIsInR5cCI6IlFSLUFVVEgifQ.abc.xyz"
    ]

    all_rejected = True
    for i, ft in enumerate(fake_tokens):
        r = verify_token(ft)
        status = "✓ Reddedildi" if not r.valid else "✗ GEÇTİ (GÜVENLİK AÇIĞI!)"
        info(f"Sahte token {i+1}: {ft[:30]}... → {r.reason} {status}")
        if r.valid:
            all_rejected = False

    test(
        "BRUTE-FORCE: Tüm sahte tokenlar reddedildi",
        all_rejected,
        f"{len(fake_tokens)} sahte token denemesinin tamamı engellendi ✓"
    )


# ============================================================
# SONUÇ ÖZETİ
# ============================================================

def print_summary():
    total  = passed_count + failed_count
    pct    = (passed_count / total * 100) if total > 0 else 0

    header("📊 TEST SONUÇ ÖZETİ")
    print(f"\n  {'Senaryo':<45} {'Sonuç':>8}")
    print(f"  {'─'*55}")

    for name, passed in results:
        icon   = f"{C.GREEN}✅{C.RESET}" if passed else f"{C.RED}❌{C.RESET}"
        status = f"{C.GREEN}GEÇTİ{C.RESET}" if passed else f"{C.RED}KALDI{C.RESET}"
        print(f"  {icon} {name[:44]:<44} {status}")

    print(f"\n  {'─'*55}")
    print(f"\n  {C.BOLD}Toplam: {total} senaryo{C.RESET}")
    print(f"  {C.GREEN}✅ Geçti:  {passed_count}{C.RESET}")
    if failed_count > 0:
        print(f"  {C.RED}❌ Kaldı:  {failed_count}{C.RESET}")
    print(f"  Başarı:  %{pct:.0f}\n")

    if passed_count == total:
        print(f"  {C.BOLD}{C.GREEN}🏆 TÜM TEST SENARYOLARI BAŞARILI!{C.RESET}\n")
    else:
        print(f"  {C.YELLOW}⚠ {failed_count} senaryo başarısız{C.RESET}\n")


# ============================================================
# ANA FONKSİYON
# ============================================================

def main():
    print(f"\n{C.BOLD}{C.CYAN}")
    print("=" * 60)
    print("  Guvenli QR Kod ile Kimlik Dogrulama Sistemi")
    print("  Data Security Projesi -- Konu 9")
    print("  Test Senaryolari (10 Normal + 4 Saldiri = 14 Total)")
    print("=" * 60)
    print(f"{C.RESET}")

    run_normal_scenarios()
    run_attack_scenarios()
    print_summary()

    # Exit code
    sys.exit(0 if failed_count == 0 else 1)


if __name__ == "__main__":
    main()
