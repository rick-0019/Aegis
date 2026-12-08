"""
Motor criptográfico profesional para Aegis (Bóveda Zero-Knowledge DEK/KEK).

Implementa:
1. Hash de búsqueda de cuenta (email_lookup_hash) con Argon2id y salt de bóveda,
   eliminando emails en texto plano de SQLite sin romper la portabilidad del backup.
2. Hash de autenticación independiente con Argon2id (formato PHC $argon2id$...).
3. Derivación de KEK (Key Encryption Key) con Argon2id y salt único por propósito.
4. Envoltura (Key Wrapping) de la DEK (256 bits) con AES-256-GCM y AAD.
5. Recovery Key de emergencia (128 bits) con su propia KEK y segunda copia de la DEK.
6. Cifrado autenticado (AEAD) AES-256-GCM por campo con nonce único de 12 bytes y AAD.
7. Blind Index con HMAC-SHA256 usando subclaves separadas por dominio derivadas de la DEK.
8. Generador criptográfico de contraseñas seguras y limpieza (zeroize) de buffers en RAM.
"""

from __future__ import annotations

import base64
import os
import re
import secrets
import string
from dataclasses import dataclass

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hmac import HMAC

# ---------------------------------------------------------------------------
# Parámetros criptográficos (estándar OWASP / NIST)
# ---------------------------------------------------------------------------
ARGON2_TIME_COST = 3          # Iteraciones para KEK y login
ARGON2_MEMORY_COST = 65536    # 64 MiB de RAM por derivación (resistencia GPU/ASIC)
ARGON2_PARALLELISM = 4        # Hilos
ARGON2_HASH_LEN = 32          # 32 bytes = 256 bits (clave AES-256)
SALT_BYTES = 16               # 128 bits de entropía por salt
DEK_BYTES = 32                # 256 bits para la Data Encryption Key
GCM_NONCE_BYTES = 12          # 96 bits: estándar recomendado para AES-GCM
GCM_TAG_BYTES = 16            # 128 bits de tag de autenticación AEAD

# Separación de dominio (AAD y subclaves)
AAD_DEK_PASSWORD = b"boveda:v2:dek-wrap:password"
AAD_DEK_RECOVERY = b"boveda:v2:dek-wrap:recovery"
AAD_USER_EMAIL = b"boveda:v2:user-email"

# Hasher dedicado exclusivamente a la autenticación de login (PHC $argon2id$...)
_login_hasher = PasswordHasher(
    time_cost=ARGON2_TIME_COST,
    memory_cost=ARGON2_MEMORY_COST,
    parallelism=ARGON2_PARALLELISM,
    hash_len=ARGON2_HASH_LEN,
    salt_len=SALT_BYTES,
)


class CryptoAuthError(Exception):
    """Error lanzado cuando falla la verificación AEAD o la clave proporcionada es inválida."""


@dataclass(frozen=True)
class WrappedKeyBundle:
    """Contenedor de una DEK envuelta junto con el salt y nonce necesarios para abrirla."""

    salt: bytes
    nonce: bytes
    ciphertext: bytes  # Incluye los últimos 16 bytes del tag GCM


@dataclass(frozen=True)
class EncryptedField:
    """Campo cifrado con AES-256-GCM (nonce único de 12 bytes + ciphertext con tag)."""

    nonce: bytes
    ciphertext: bytes


# ---------------------------------------------------------------------------
# 1. Lookup de cuenta sin texto plano en SQLite
# ---------------------------------------------------------------------------
def normalize_email(email: str) -> str:
    """Normaliza el email/alias de acceso antes de derivar su hash de búsqueda."""
    return email.strip().lower()


def compute_email_lookup_hash(email: str, vault_lookup_salt: bytes) -> str:
    """
    Deriva un identificador de búsqueda determinístico para localizar la fila en
    `usuarios` durante el login sin almacenar el email en texto plano en SQLite.
    Usa Argon2id con el salt de la bóveda para frenar ataques de diccionario offline.
    """
    if len(vault_lookup_salt) != SALT_BYTES:
        raise ValueError(f"El salt de búsqueda debe tener {SALT_BYTES} bytes.")

    digest = hash_secret_raw(
        secret=normalize_email(email).encode("utf-8"),
        salt=vault_lookup_salt,
        time_cost=2,
        memory_cost=32768,
        parallelism=2,
        hash_len=32,
        type=Type.ID,
    )
    return digest.hex()


# ---------------------------------------------------------------------------
# 2. Autenticación de Login (totalmente separada de la KEK)
# ---------------------------------------------------------------------------
def hash_login_password(password: str) -> str:
    """Genera un hash PHC ($argon2id$...) con su propio salt aleatorio para el login."""
    return _login_hasher.hash(password)


def verify_login_password(stored_hash: str, password: str) -> bool:
    """Verifica la contraseña de login contra el hash Argon2id almacenado."""
    try:
        return _login_hasher.verify(stored_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


# ---------------------------------------------------------------------------
# 3. Generación de DEK y derivación de KEK con Argon2id
# ---------------------------------------------------------------------------
def generate_dek() -> bytes:
    """Genera una Data Encryption Key (DEK) aleatoria pura de 256 bits."""
    return os.urandom(DEK_BYTES)


def generate_salt() -> bytes:
    """Genera un salt criptográficamente seguro de 16 bytes."""
    return os.urandom(SALT_BYTES)


def derive_kek(secret: str, salt: bytes) -> bytes:
    """
    Deriva una Key Encryption Key (KEK) de 32 bytes desde un secreto (contraseña o
    recovery key) usando Argon2id crudo con un salt independiente del login.
    """
    if len(salt) != SALT_BYTES:
        raise ValueError(f"El salt debe tener exactamente {SALT_BYTES} bytes.")

    return hash_secret_raw(
        secret=secret.encode("utf-8"),
        salt=salt,
        time_cost=ARGON2_TIME_COST,
        memory_cost=ARGON2_MEMORY_COST,
        parallelism=ARGON2_PARALLELISM,
        hash_len=ARGON2_HASH_LEN,
        type=Type.ID,
    )


# ---------------------------------------------------------------------------
# 4. Envoltura (Wrapping) y Desenvoltura (Unwrapping) de la DEK
# ---------------------------------------------------------------------------
def wrap_dek_with_secret(dek: bytes, secret: str, aad: bytes) -> WrappedKeyBundle:
    """
    Deriva una KEK nueva con un salt fresco y envuelve la DEK con AES-256-GCM.
    El AAD ata el bloque cifrado a su propósito (password vs recovery).
    """
    if len(dek) != DEK_BYTES:
        raise ValueError(f"La DEK debe tener exactamente {DEK_BYTES} bytes.")

    salt = generate_salt()
    kek = derive_kek(secret, salt)
    nonce = os.urandom(GCM_NONCE_BYTES)
    ciphertext = AESGCM(kek).encrypt(nonce, dek, aad)
    return WrappedKeyBundle(salt=salt, nonce=nonce, ciphertext=ciphertext)


def unwrap_dek_with_secret(
    bundle: WrappedKeyBundle,
    secret: str,
    aad: bytes,
) -> bytes:
    """
    Re-deriva la KEK desde el secreto + salt almacenado y descifra la DEK.
    Si el secreto es incorrecto o la DB fue alterada, AES-GCM lanza InvalidTag.
    """
    kek = derive_kek(secret, bundle.salt)
    try:
        return AESGCM(kek).decrypt(bundle.nonce, bundle.ciphertext, aad)
    except InvalidTag as exc:
        raise CryptoAuthError(
            "No se pudo desenvolver la DEK: clave incorrecta o datos alterados."
        ) from exc


# ---------------------------------------------------------------------------
# 5. Recovery Key de Emergencia
# ---------------------------------------------------------------------------
def generate_recovery_key() -> str:
    """
    Genera una Recovery Key de 128 bits (32 caracteres hexadecimales) agrupada en
    bloques de 4 caracteres para copiar en papel en un lugar seguro.
    """
    raw_hex = secrets.token_hex(16).upper()
    return "-".join(raw_hex[i : i + 4] for i in range(0, len(raw_hex), 4))


def normalize_recovery_key(recovery_key: str) -> str:
    """Elimina espacios y guiones y pasa a mayúsculas para tolerar formato libre."""
    return re.sub(r"[\s-]+", "", recovery_key).upper()


def wrap_dek_for_password(dek: bytes, password: str) -> WrappedKeyBundle:
    """Envuelve la DEK usando la contraseña maestra del usuario."""
    return wrap_dek_with_secret(dek, password, AAD_DEK_PASSWORD)


def unwrap_dek_for_password(bundle: WrappedKeyBundle, password: str) -> bytes:
    """Desenvuelve la DEK usando la contraseña maestra del usuario."""
    return unwrap_dek_with_secret(bundle, password, AAD_DEK_PASSWORD)


def wrap_dek_for_recovery(dek: bytes, recovery_key: str) -> WrappedKeyBundle:
    """Envuelve la misma DEK usando la Recovery Key normalizada y su propio salt."""
    normalized = normalize_recovery_key(recovery_key)
    return wrap_dek_with_secret(dek, normalized, AAD_DEK_RECOVERY)


def unwrap_dek_for_recovery(bundle: WrappedKeyBundle, recovery_key: str) -> bytes:
    """Desenvuelve la DEK usando la Recovery Key normalizada."""
    normalized = normalize_recovery_key(recovery_key)
    return unwrap_dek_with_secret(bundle, normalized, AAD_DEK_RECOVERY)


# ---------------------------------------------------------------------------
# 6. Cifrado Autenticado (AES-256-GCM) de Campos Confidenciales
# ---------------------------------------------------------------------------
def build_field_aad(user_id: int, field_name: str) -> bytes:
    """
    Construye Associated Authenticated Data (AAD) para vincular cada ciphertext
    a su dueño y columna, impidiendo ataques de trasplante entre filas o usuarios.
    """
    return f"boveda:v2:user:{user_id}:field:{field_name}".encode("utf-8")


def encrypt_field(dek: bytes, plaintext: str, aad: bytes) -> EncryptedField:
    """Cifra un texto UTF-8 usando la DEK activa y un nonce único de 12 bytes."""
    nonce = os.urandom(GCM_NONCE_BYTES)
    ciphertext = AESGCM(dek).encrypt(nonce, plaintext.encode("utf-8"), aad)
    return EncryptedField(nonce=nonce, ciphertext=ciphertext)


def decrypt_field(dek: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> str:
    """Descifra y valida la autenticidad de un campo cifrado con AES-256-GCM."""
    try:
        plaintext_bytes = AESGCM(dek).decrypt(nonce, ciphertext, aad)
        return plaintext_bytes.decode("utf-8")
    except InvalidTag as exc:
        raise CryptoAuthError(
            "Fallo de integridad AEAD: el registro fue modificado o la DEK no coincide."
        ) from exc


# ---------------------------------------------------------------------------
# 7. Blind Index (Búsqueda exacta en SQL sin descifrar la tabla)
# ---------------------------------------------------------------------------
def derive_blind_index_key(dek: bytes, domain: str) -> bytes:
    """
    Deriva una subclave dedicada por dominio (ej. 'servicio', 'usuario') usando
    HMAC-SHA256 sobre la DEK, evitando reutilizar la clave cruda de AES-GCM.
    """
    mac = HMAC(dek, hashes.SHA256())
    mac.update(f"boveda:v2:blind-index:{domain}".encode("utf-8"))
    return mac.finalize()


def normalize_search_term(value: str) -> str:
    """
    Normaliza el término de búsqueda (minúsculas, espacios colapsados) para
    coincidencias exactas consistentes sin exponer el texto real en SQLite.
    """
    return re.sub(r"\s+", " ", value.strip().lower())


def compute_blind_index(dek: bytes, value: str, domain: str) -> str:
    """
    Calcula HMAC-SHA256(subclave_dominio, valor_normalizado) en hexadecimal.
    Permite consultas SQL indexadas (`WHERE servicio_blind_index = ?`) sin
    descifrar toda la tabla.
    """
    index_key = derive_blind_index_key(dek, domain)
    normalized = normalize_search_term(value)
    mac = HMAC(index_key, hashes.SHA256())
    mac.update(normalized.encode("utf-8"))
    return mac.finalize().hex()


# ---------------------------------------------------------------------------
# 8. Generador de Contraseñas y Utilidades de Memoria / Inspección
# ---------------------------------------------------------------------------
def generate_strong_password(length: int = 20) -> str:
    """Genera una contraseña criptográficamente aleatoria con entropía alta."""
    length = max(12, min(length, 64))
    symbols = "!@#$%^&*()-_=+[]{}"
    alphabet = string.ascii_lowercase + string.ascii_uppercase + string.digits + symbols

    required = [
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.digits),
        secrets.choice(symbols),
    ]
    remaining = [secrets.choice(alphabet) for _ in range(length - len(required))]
    chars = required + remaining
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def to_b64(data: bytes) -> str:
    """Codifica bytes en Base64 para visualización legible en el Inspector de DB."""
    return base64.b64encode(data).decode("ascii")


def split_gcm_ciphertext_and_tag(ciphertext_with_tag: bytes) -> tuple[bytes, bytes]:
    """Separa el texto cifrado puro de los últimos 16 bytes del Authentication Tag GCM."""
    if len(ciphertext_with_tag) < GCM_TAG_BYTES:
        return ciphertext_with_tag, b""
    return ciphertext_with_tag[:-GCM_TAG_BYTES], ciphertext_with_tag[-GCM_TAG_BYTES:]


def zeroize_bytearray(buf: bytearray) -> None:
    """Sobrescribe con ceros un buffer mutable en RAM al cerrar sesión o expirar."""
    for i in range(len(buf)):
        buf[i] = 0
