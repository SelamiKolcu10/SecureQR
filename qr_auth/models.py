"""
models.py — Kullanıcı ve Oturum Veri Modelleri
================================================

Demo kullanıcı veritabanı. Gerçek sistemde bu veriler
şifreli bir veritabanında saklanır.
"""

import hashlib
import time


# ===========================================================================
# DEMO KULLANICI VERİTABANI
# ===========================================================================

USERS = {
    "alice": {
        "user_id":    "alice",
        "name":       "Alice Yılmaz",
        "email":      "alice@example.com",
        "role":       "admin",
        "department": "Bilgi İşlem",
        "active":     True
    },
    "bob": {
        "user_id":    "bob",
        "name":       "Bob Kaya",
        "email":      "bob@example.com",
        "role":       "user",
        "department": "Muhasebe",
        "active":     True
    },
    "charlie": {
        "user_id":    "charlie",
        "name":       "Charlie Demir",
        "email":      "charlie@example.com",
        "role":       "user",
        "department": "İnsan Kaynakları",
        "active":     True
    },
    "diana": {
        "user_id":    "diana",
        "name":       "Diana Şahin",
        "email":      "diana@example.com",
        "role":       "manager",
        "department": "Ar-Ge",
        "active":     True
    },
    "eve": {
        "user_id":    "eve",
        "name":       "Eve Aktaş",
        "email":      "eve@example.com",
        "role":       "user",
        "department": "Güvenlik Testi",
        "active":     False  # Devre dışı kullanıcı (test senaryosu)
    }
}


def get_user(user_id: str) -> dict | None:
    """Kullanıcı bilgilerini getir."""
    return USERS.get(user_id)


def get_all_users() -> list:
    """Tüm kullanıcıları listele."""
    return [
        {
            "user_id":    u["user_id"],
            "name":       u["name"],
            "role":       u["role"],
            "department": u["department"],
            "active":     u["active"]
        }
        for u in USERS.values()
    ]


def find_user_by_hash(user_hash: str) -> dict | None:
    """
    Token içindeki SHA-256 hash'ten kullanıcıyı bul.
    Bu, token doğrulandıktan sonra kullanıcıya erişim sağlar.
    """
    for user in USERS.values():
        computed = hashlib.sha256(user["user_id"].encode()).hexdigest()
        if computed == user_hash:
            return user
    return None


# ===========================================================================
# AUDİT LOG
# ===========================================================================

class AuditLog:
    """Erişim ve saldırı girişimlerini kayıt altına alan audit log."""

    def __init__(self, max_entries: int = 200):
        self._log: list[dict] = []
        self._max = max_entries

    def record(self, event_type: str, details: dict) -> None:
        """
        Olay kaydı ekle.
        
        event_type örnekleri:
            QR_GENERATED, AUTH_SUCCESS, AUTH_FAILED,
            REPLAY_ATTACK, EXPIRED_TOKEN, INVALID_SIGNATURE
        """
        entry = {
            "timestamp":  int(time.time()),
            "time_str":   time.strftime("%H:%M:%S"),
            "event_type": event_type,
            "details":    details
        }
        self._log.append(entry)
        if len(self._log) > self._max:
            self._log.pop(0)

    def get_recent(self, n: int = 50) -> list:
        """Son n kaydı döndür (en yeniden en eskiye)."""
        return list(reversed(self._log[-n:]))

    def get_attacks(self) -> list:
        """Yalnızca saldırı/hata olaylarını döndür."""
        attack_types = {
            "REPLAY_ATTACK", "EXPIRED_TOKEN",
            "INVALID_SIGNATURE", "AUTH_FAILED", "INVALID_FORMAT"
        }
        return [e for e in self._log if e["event_type"] in attack_types]

    def clear(self) -> None:
        self._log.clear()


# Global audit log instance
audit_log = AuditLog()
