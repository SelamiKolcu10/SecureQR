"""
qr_generator.py — QR Kod Görsel Üretim Modülü
===============================================

QR içinde YALNIZCA imzalanmış, hashlenmiş token bulunur.
Plain-text kullanıcı adı, email veya herhangi bir kişisel
veri asla QR koduna eklenmez.
"""

import qrcode
from qrcode.image.styledpil import StyledPilImage
from qrcode.image.styles.moduledrawers import RoundedModuleDrawer
from qrcode.image.styles.colormasks import RadialGradiantColorMask
from PIL import Image, ImageDraw, ImageFont
import io
import os
import base64


# QR kayıt dizini
QR_OUTPUT_DIR = os.path.join(os.path.dirname(__file__), "..", "static", "qr_codes")


def _ensure_dir():
    """QR output dizinini oluştur."""
    os.makedirs(QR_OUTPUT_DIR, exist_ok=True)


def generate_qr_image(token: str, filename: str = None) -> str:
    """
    İmzalanmış token'dan QR kod görseli üret.

    Güvenlik Notu:
        QR içeriği = yalnızca token string.
        Token = base64url(header).base64url(payload).hmac_signature
        Hiçbir plain-text veri QR'da yer almaz.

    Args:
        token:    İmzalanmış token string
        filename: Kaydedilecek dosya adı (opsiyonel)

    Returns:
        Base64 encodedlı PNG verisi (data URI formatında)
    """
    _ensure_dir()

    # QR oluştur — hata düzeltme seviyesi H (en yüksek)
    qr = qrcode.QRCode(
        version=None,           # Otomatik boyut
        error_correction=qrcode.constants.ERROR_CORRECT_H,
        box_size=10,
        border=4
    )
    qr.add_data(token)
    qr.make(fit=True)

    # Stil: Koyu arka plan, yeşil modüller (güvenlik teması)
    img = qr.make_image(
        image_factory=StyledPilImage,
        module_drawer=RoundedModuleDrawer(),
        color_mask=RadialGradiantColorMask(
            back_color=(15, 23, 42),        # Koyu lacivert (arka plan)
            center_color=(16, 185, 129),    # Emerald yeşil (merkez)
            edge_color=(6, 78, 59)          # Koyu yeşil (kenar)
        )
    )

    # Base64'e çevir (web'e gömmek için)
    buffer = io.BytesIO()
    img.save(buffer, format="PNG")
    buffer.seek(0)
    img_bytes = buffer.getvalue()

    # Dosyaya da kaydet
    if filename:
        filepath = os.path.join(QR_OUTPUT_DIR, filename)
        with open(filepath, "wb") as f:
            f.write(img_bytes)

    # Base64 data URI
    b64 = base64.b64encode(img_bytes).decode("ascii")
    return f"data:image/png;base64,{b64}"


def generate_simple_qr(token: str) -> str:
    """
    Basit (stilsiz) QR üret — hızlı fallback.
    Stil kütüphanesi sorun çıkarırsa kullanılır.
    """
    _ensure_dir()

    qr = qrcode.QRCode(
        error_correction=qrcode.constants.ERROR_CORRECT_H,
        box_size=8,
        border=4
    )
    qr.add_data(token)
    qr.make(fit=True)

    img = qr.make_image(fill_color="#10b981", back_color="#0f172a")

    buffer = io.BytesIO()
    img.save(buffer, format="PNG")
    buffer.seek(0)

    b64 = base64.b64encode(buffer.getvalue()).decode("ascii")
    return f"data:image/png;base64,{b64}"


def generate_qr_safe(token: str) -> str:
    """
    QR üret — styled versiyonu dener, başarısız olursa basit versiyona geçer.
    """
    try:
        return generate_qr_image(token)
    except Exception:
        return generate_simple_qr(token)
