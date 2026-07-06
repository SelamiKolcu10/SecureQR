"""
token_manager.py — Güvenli Token Üretme ve Doğrulama Modülü
============================================================

Bu modül, QR kod tabanlı kimlik doğrulama sisteminin çekirdeğini oluşturur.

Güvenlik Bileşenleri:
- HMAC-SHA256 ile token imzalama (açık veri saklanmaz)
- Zaman sınırlı token (TTL: varsayılan 120 saniye)
- UUID tabanlı JTI (JWT ID) — her token benzersizdir
- Base64URL encoding — okunabilir değil
- SHA-256 ile kullanıcı kimliği hashleme — QR'da isim/email yoktur

Token Formatı:
    BASE64URL(header) . BASE64URL(payload) . HMAC-SHA256(header.payload, secret)
"""

import hmac
import hashlib
import base64
import json
import time
import uuid
import os

from qr_auth.replay_guard import ReplayGuard


# ===========================================================================
# GLOBAL KONFİGÜRASYON
# ===========================================================================

# Gizli anahtar — production'da environment variable'dan alınmalı
SECRET_KEY = os.environ.get(
    "QR_SECRET_KEY",
    "s3cr3t-qr-k3y-hmac-sh4-256-d4t4-s3cur1ty-pr0j3ct-2025"
)

DEFAULT_TTL = 120          # saniye (2 dakika)
ALGORITHM   = "HMAC-SHA256"

# Tekrar saldırı koruma — singleton
replay_guard = ReplayGuard()


# ===========================================================================
# YARDIMCI FONKSİYONLAR
# ===========================================================================

def _b64url_encode(data: bytes) -> str:
    """Bytes'ı URL-safe Base64'e çevir (padding olmadan)."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    """URL-safe Base64'ten bytes'a çevir (padding ekle)."""
    padding = 4 - len(data) % 4
    if padding != 4:
        data += "=" * padding
    return base64.urlsafe_b64decode(data)


def _hash_user_id(user_id: str) -> str:
    """
    Kullanıcı kimliğini SHA-256 ile hashle.
    QR kodunda asla plain-text kullanıcı adı/email bulunmaz.
    """
    return hashlib.sha256(user_id.encode("utf-8")).hexdigest()


def _sign(header_b64: str, payload_b64: str) -> str:
    """
    HMAC-SHA256 imzası oluştur.
    
    Args:
        header_b64:  Base64URL encodedlı header
        payload_b64: Base64URL encodedlı payload
    
    Returns:
        Base64URL encodedlı HMAC-SHA256 imzası
    """
    message = f"{header_b64}.{payload_b64}".encode("utf-8")
    signature = hmac.new(
        SECRET_KEY.encode("utf-8"),
        message,
        hashlib.sha256
    ).digest()
    return _b64url_encode(signature)


def _verify_signature(header_b64: str, payload_b64: str, given_sig: str) -> bool:
    """
    Sabit zamanlı HMAC karşılaştırması (timing attack'a karşı).
    
    Returns:
        True — imza doğru
        False — imza manipüle edilmiş
    """
    expected_sig = _sign(header_b64, payload_b64)
    # hmac.compare_digest: timing attack'a karşı güvenli karşılaştırma
    return hmac.compare_digest(expected_sig, given_sig)


# ===========================================================================
# TOKEN ÜRETME
# ===========================================================================

def generate_token(user_id: str, ttl: int = DEFAULT_TTL) -> dict:
    """
    Güvenli, imzalı ve zaman sınırlı token üret.

    Güvenlik Özellikleri:
        1. Kullanıcı kimliği SHA-256 ile hashlendi (plain metin YOK)
        2. JTI (nonce) — her token UUID4 ile benzersiz
        3. Zaman damgası — iat (issued at) ve exp (expiry)
        4. HMAC-SHA256 imzası — manipülasyona karşı

    Args:
        user_id: Kullanıcı kimliği (email, username, vb.)
        ttl:     Token geçerlilik süresi (saniye)

    Returns:
        {
            "token": "eyJ...header.payload.signature",
            "expires_at": 1234567890,
            "jti": "uuid4-string",
            "ttl": 120
        }
    """
    now = int(time.time())

    # Header — algoritma bilgisi
    header = {
        "alg": ALGORITHM,
        "typ": "QR-AUTH"
    }

    # Payload — güvenli veri (hiçbir zaman plain user_id içermez)
    payload = {
        "sub": _hash_user_id(user_id),  # SHA-256 hashed user identity
        "jti": str(uuid.uuid4()),        # Benzersiz token ID (replay prevention)
        "iat": now,                      # Issued At
        "exp": now + ttl,                # Expiry
        "ver": "1.0"                     # Token versiyonu
    }

    # Encode
    header_b64  = _b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode())

    # İmzala
    signature = _sign(header_b64, payload_b64)

    # Birleştir: header.payload.signature
    token = f"{header_b64}.{payload_b64}.{signature}"

    return {
        "token":      token,
        "expires_at": payload["exp"],
        "jti":        payload["jti"],
        "ttl":        ttl,
        "user_hash":  payload["sub"][:12] + "..."   # Log için kısaltılmış
    }


# ===========================================================================
# TOKEN DOĞRULAMA
# ===========================================================================

class TokenVerificationResult:
    """Token doğrulama sonucu."""

    def __init__(self, valid: bool, reason: str, details: dict = None):
        self.valid   = valid
        self.reason  = reason
        self.details = details or {}

    def to_dict(self) -> dict:
        return {
            "valid":   self.valid,
            "reason":  self.reason,
            "details": self.details
        }


def verify_token(token: str) -> TokenVerificationResult:
    """
    Token'ı doğrula — 4 güvenlik katmanı:

    1. YAPI KONTROLÜ   — Token formatı geçerli mi? (3 parça: header.payload.sig)
    2. İMZA KONTROLÜ   — HMAC-SHA256 imzası eşleşiyor mu? (manipülasyon tespiti)
    3. ZAMAN KONTROLÜ  — Token süresi dolmuş mu? (replay + expiry)
    4. REPLAY KONTROLÜ — Bu JTI daha önce kullanıldı mı? (replay attack önleme)

    Args:
        token: "header.payload.signature" formatında token string

    Returns:
        TokenVerificationResult(valid, reason, details)
    """
    now = int(time.time())

    # -----------------------------------------------------------------------
    # KATMAN 1: Yapı Kontrolü
    # -----------------------------------------------------------------------
    parts = token.strip().split(".")
    if len(parts) != 3:
        return TokenVerificationResult(
            valid=False,
            reason="INVALID_FORMAT",
            details={"message": "Token formatı geçersiz (3 parça olmalı: header.payload.signature)"}
        )

    header_b64, payload_b64, given_sig = parts

    # Header decode
    try:
        header = json.loads(_b64url_decode(header_b64))
    except Exception:
        return TokenVerificationResult(
            valid=False,
            reason="INVALID_HEADER",
            details={"message": "Header decode edilemedi"}
        )

    # Payload decode
    try:
        payload = json.loads(_b64url_decode(payload_b64))
    except Exception:
        return TokenVerificationResult(
            valid=False,
            reason="INVALID_PAYLOAD",
            details={"message": "Payload decode edilemedi"}
        )

    # Zorunlu alanlar
    required = {"sub", "jti", "iat", "exp"}
    if not required.issubset(payload.keys()):
        missing = required - set(payload.keys())
        return TokenVerificationResult(
            valid=False,
            reason="MISSING_CLAIMS",
            details={"message": f"Eksik alanlar: {missing}"}
        )

    # -----------------------------------------------------------------------
    # KATMAN 2: İmza Doğrulama (HMAC-SHA256)
    # -----------------------------------------------------------------------
    if not _verify_signature(header_b64, payload_b64, given_sig):
        return TokenVerificationResult(
            valid=False,
            reason="INVALID_SIGNATURE",
            details={
                "message": "HMAC-SHA256 imzası eşleşmiyor — token manipüle edilmiş!",
                "attack":  "Muhtemel saldırı: Token içeriği değiştirilmiş"
            }
        )

    # -----------------------------------------------------------------------
    # KATMAN 3: Zaman Kontrolü
    # -----------------------------------------------------------------------
    exp = payload.get("exp", 0)
    iat = payload.get("iat", 0)
    jti = payload.get("jti", "")

    if now > exp:
        elapsed = now - exp
        return TokenVerificationResult(
            valid=False,
            reason="TOKEN_EXPIRED",
            details={
                "message":       f"Token süresi {elapsed} saniye önce dolmuş",
                "expired_at":    exp,
                "current_time":  now,
                "elapsed_sec":   elapsed,
                "attack":        "Süresi dolmuş token kullanım girişimi"
            }
        )

    remaining = exp - now

    # -----------------------------------------------------------------------
    # KATMAN 4: Replay Attack Kontrolü
    # -----------------------------------------------------------------------
    if replay_guard.is_used(jti):
        return TokenVerificationResult(
            valid=False,
            reason="REPLAY_ATTACK",
            details={
                "message": "Bu token daha önce kullanıldı — Replay Attack tespit edildi!",
                "jti":     jti,
                "attack":  "Replay Attack: Aynı token ikinci kez kullanılmaya çalışıldı"
            }
        )

    # Başarılı doğrulama — JTI'yi kullanılmış olarak işaretle
    replay_guard.mark_used(jti, exp)

    return TokenVerificationResult(
        valid=True,
        reason="SUCCESS",
        details={
            "message":       "Token doğrulandı ✓",
            "jti":           jti,
            "issued_at":     iat,
            "expires_at":    exp,
            "remaining_sec": remaining,
            "user_hash":     payload["sub"][:12] + "...",
            "algorithm":     header.get("alg", "?")
        }
    )


# ===========================================================================
# TOKEN ANALİZ (debug / eğitim amaçlı)
# ===========================================================================

def decode_token_parts(token: str) -> dict:
    """
    Token'ın parçalarını decode et (imza doğrulamadan).
    Eğitim amaçlı — QR içeriğinin okunaksız olduğunu gösterir.
    """
    parts = token.strip().split(".")
    if len(parts) != 3:
        return {"error": "Geçersiz token formatı"}

    header_b64, payload_b64, signature = parts

    try:
        header  = json.loads(_b64url_decode(header_b64))
        payload = json.loads(_b64url_decode(payload_b64))
    except Exception as e:
        return {"error": str(e)}

    return {
        "raw_token":    token[:40] + "...",
        "header":       header,
        "payload": {
            "sub_hashed": payload.get("sub", ""),  # Kullanıcı adı değil, hash!
            "jti":        payload.get("jti", ""),
            "iat":        payload.get("iat", 0),
            "exp":        payload.get("exp", 0),
            "ver":        payload.get("ver", "")
        },
        "signature":    signature[:20] + "...",
        "note":         "sub alanı SHA-256 hash — plain metin kullanıcı kimliği içermez!"
    }
