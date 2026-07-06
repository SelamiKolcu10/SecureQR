"""
replay_guard.py — Replay Attack Önleme Modülü
==============================================

Replay Attack: Saldırgan geçerli bir token'ı ele geçirip tekrar kullanmaya çalışır.
Bu modül, bir kez kullanılmış JTI (Token ID) değerlerini kayıt altına alır.
Aynı JTI ikinci kez geldiğinde reddeder.

Otomatik Temizleme:
    Süresi dolmuş JTI'lar bellekten temizlenir (bellek sızıntısı önleme).
"""

import time
import threading


class ReplayGuard:
    """
    Kullanılmış token JTI (JWT ID) değerlerini takip eden blacklist.

    Thread-safe implementasyon (birden fazla eş zamanlı istek güvenliği).
    """

    def __init__(self):
        # {jti: exp_timestamp} sözlüğü
        self._used: dict[str, int] = {}
        self._lock = threading.Lock()

    def is_used(self, jti: str) -> bool:
        """
        Bu JTI daha önce kullanıldı mı?

        Returns:
            True  — Daha önce kullanıldı → Replay Attack!
            False — İlk kullanım → Geçerli
        """
        with self._lock:
            return jti in self._used

    def mark_used(self, jti: str, exp: int) -> None:
        """
        JTI'yi kullanılmış olarak işaretle ve sona erme zamanını kaydet.

        Args:
            jti: Token'ın benzersiz ID'si
            exp: Token'ın sona erme Unix timestamp'i
        """
        with self._lock:
            self._used[jti] = exp
            # Her mark işleminde temizle (periyodik yerine lazy cleanup)
            self._cleanup_expired()

    def _cleanup_expired(self) -> None:
        """
        Süresi dolmuş JTI'ları bellekten temizle.
        Lock zaten alınmış olmalı.
        """
        now = int(time.time())
        expired = [jti for jti, exp in self._used.items() if now > exp]
        for jti in expired:
            del self._used[jti]

    def get_stats(self) -> dict:
        """
        Blacklist istatistiklerini döndür (debug/monitoring için).
        """
        with self._lock:
            now = int(time.time())
            total = len(self._used)
            active = sum(1 for exp in self._used.values() if now <= exp)
            return {
                "total_tracked":   total,
                "active_tokens":   active,
                "expired_pending": total - active
            }

    def clear_all(self) -> None:
        """Tüm kayıtları temizle (test senaryoları için)."""
        with self._lock:
            self._used.clear()

    def force_expire(self, jti: str) -> bool:
        """
        Belirli bir JTI'yi süresi dolmuş gibi işaretle (test için).
        
        Returns:
            True — JTI bulundu ve kaldırıldı
            False — JTI zaten yoktu
        """
        with self._lock:
            if jti in self._used:
                del self._used[jti]
                return True
            return False
