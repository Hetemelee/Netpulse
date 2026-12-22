import os
from pathlib import Path
from typing import Optional
from cryptography.fernet import Fernet, InvalidToken

from app.config import get_settings


class CryptoService:
    """Fernet simetrik şifreleme ile kimlik bilgilerini güvenli saklama servisi."""

    def __init__(self, key: Optional[bytes] = None):
        if key is not None:
            self._fernet = Fernet(key)
        else:
            self._fernet = Fernet(self._load_or_create_key())

    @staticmethod
    def _load_or_create_key() -> bytes:
        settings = get_settings()
        env_key = settings.fernet_key.strip() or os.environ.get("FERNET_KEY", "").strip()
        if env_key:
            return env_key.encode("utf-8")

        key_path = Path(settings.fernet_key_file)
        key_path.parent.mkdir(parents=True, exist_ok=True)
        if key_path.exists():
            raw = key_path.read_text(encoding="utf-8").strip()
            if raw:
                return raw.encode("utf-8")

        generated = Fernet.generate_key()
        key_path.write_text(generated.decode("utf-8"), encoding="utf-8")
        try:
            os.chmod(key_path, 0o600)
        except OSError:
            pass
        return generated

    def encrypt(self, plaintext: Optional[str]) -> Optional[str]:
        if plaintext is None or plaintext == "":
            return None
        token = self._fernet.encrypt(plaintext.encode("utf-8"))
        return token.decode("utf-8")

    def decrypt(self, ciphertext: Optional[str]) -> Optional[str]:
        if ciphertext is None or ciphertext == "":
            return None
        try:
            raw = self._fernet.decrypt(ciphertext.encode("utf-8"))
            return raw.decode("utf-8")
        except InvalidToken as exc:
            raise ValueError("Kimlik bilgisi çözülemedi: Fernet anahtarı eşleşmiyor veya veri bozuk.") from exc


_crypto_instance: Optional[CryptoService] = None


def get_crypto_service() -> CryptoService:
    global _crypto_instance
    if _crypto_instance is None:
        _crypto_instance = CryptoService()
    return _crypto_instance

