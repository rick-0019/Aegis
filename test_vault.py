"""Pruebas integrales de seguridad y funcionalidad para la Bóveda Personal v2."""

from __future__ import annotations

import os
import re
import sqlite3
import tempfile
import unittest

import app as vault_app


class VaultV2SecurityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        os.close(self.db_fd)
        vault_app.app.config["DATABASE"] = self.db_path
        vault_app.app.config["TESTING"] = True
        vault_app.app.config["VAULT_IDLE_TIMEOUT_SECONDS"] = 600
        vault_app._ACTIVE_DEKS.clear()
        vault_app.init_db()
        self.client = vault_app.app.test_client()

    def tearDown(self) -> None:
        vault_app._ACTIVE_DEKS.clear()
        if os.path.exists(self.db_path):
            os.remove(self.db_path)

    def _get_csrf(self, path: str = "/login") -> str:
        resp = self.client.get(path)
        html = resp.get_data(as_text=True)
        match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
        self.assertIsNotNone(match, f"No se encontró csrf_token en {path}")
        assert match is not None
        return match.group(1)

    def _extract_recovery_key(self, html: str) -> str:
        match = re.search(r"([0-9A-F]{4}(?:-[0-9A-F]{4}){7})", html)
        self.assertIsNotNone(match, "No se encontró la Recovery Key en el HTML de registro")
        assert match is not None
        return match.group(1)

    def test_csrf_blocks_unauthenticated_post(self) -> None:
        resp = self.client.post("/login", data={"email": "a@b.com", "password": "Password1234!"})
        self.assertEqual(resp.status_code, 403)

    def test_inspector_requires_login(self) -> None:
        resp = self.client.get("/inspector")
        self.assertEqual(resp.status_code, 302)

    def test_full_personal_vault_lifecycle(self) -> None:
        # 1. Registro con email cifrado y Recovery Key de única vez
        csrf = self._get_csrf("/registro")
        resp = self.client.post(
            "/registro",
            data={
                "csrf_token": csrf,
                "email": "mi_cuenta_secreta@hotmail.com",
                "password": "MiFraseMaestra#2026!",
                "confirm_password": "MiFraseMaestra#2026!",
            },
        )
        self.assertEqual(resp.status_code, 200)
        recovery_key = self._extract_recovery_key(resp.get_data(as_text=True))
        self.assertEqual(vault_app.count_active_deks_in_ram(), 1)

        # Cabeceras de seguridad presentes
        self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
        self.assertIn("no-store", resp.headers.get("Cache-Control", ""))

        # 2. Generador de contraseñas seguras
        gen_resp = self.client.get("/api/generar-password?length=24")
        self.assertEqual(gen_resp.status_code, 200)
        generated_pwd = gen_resp.get_json()["password"]
        self.assertEqual(len(generated_pwd), 24)

        # 3. Alta de credencial cifrada
        csrf = self._get_csrf("/dashboard")
        resp = self.client.post(
            "/credenciales/nueva",
            data={
                "csrf_token": csrf,
                "servicio": "Banco Galicia",
                "usuario": "mi_cuit_20351234567",
                "password": generated_pwd,
                "url": "https://onlinebanking.bancogalicia.com.ar",
                "nota": "PIN cajero: 4829",
            },
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        body = resp.get_data(as_text=True)
        self.assertIn("Banco Galicia", body)
        self.assertIn("mi_cuit_20351234567", body)
        self.assertIn("PIN cajero: 4829", body)

        # Verificar CERO TEXTO PLANO en SQLite (ni siquiera el email de login!)
        with open(self.db_path, "rb") as f:
            raw_db = f.read()
        for secret_bytes in (
            b"mi_cuenta_secreta@hotmail.com",
            b"Banco Galicia",
            b"mi_cuit_20351234567",
            generated_pwd.encode("utf-8"),
            b"PIN cajero: 4829",
            recovery_key.encode("ascii"),
        ):
            self.assertNotIn(secret_bytes, raw_db)

        # 4. Búsqueda por Blind Index (servicio y usuario)
        self.assertIn(
            "mi_cuit_20351234567",
            self.client.get("/dashboard?tipo=servicio&buscar=banco%20galicia").get_data(as_text=True),
        )
        self.assertIn(
            "mi_cuit_20351234567",
            self.client.get("/dashboard?tipo=usuario&buscar=MI_CUIT_20351234567").get_data(as_text=True),
        )
        self.assertNotIn(
            "mi_cuit_20351234567",
            self.client.get("/dashboard?tipo=servicio&buscar=OtroBanco").get_data(as_text=True),
        )

        # 5. Edición de credencial genera nuevos nonces
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cred_before = conn.execute("SELECT * FROM credenciales").fetchone()
        csrf = self._get_csrf("/dashboard")
        resp = self.client.post(
            f"/credenciales/{cred_before['id']}/editar",
            data={
                "csrf_token": csrf,
                "servicio": "Banco Galicia",
                "usuario": "mi_cuit_20351234567",
                "password": "NuevaClaveBancaria!99",
                "url": "https://onlinebanking.bancogalicia.com.ar",
                "nota": "Actualizada 2026",
            },
            follow_redirects=True,
        )
        self.assertIn("Actualizada 2026", resp.get_data(as_text=True))
        cred_after = conn.execute("SELECT * FROM credenciales").fetchone()
        self.assertNotEqual(cred_before["nonce_password"], cred_after["nonce_password"])

        # 6. Descarga de Backup en caliente (SQLite válido y sin texto plano)
        csrf = self._get_csrf("/dashboard")
        backup_resp = self.client.post("/backup/descargar", data={"csrf_token": csrf})
        self.assertEqual(backup_resp.status_code, 200)
        self.assertTrue(backup_resp.data.startswith(b"SQLite format 3\x00"))
        self.assertNotIn(b"NuevaClaveBancaria!99", backup_resp.data)
        self.assertNotIn(b"mi_cuenta_secreta@hotmail.com", backup_resp.data)

        # 7. Cambio de contraseña maestra O(1) sin tocar credenciales
        user_before = conn.execute("SELECT * FROM usuarios").fetchone()
        csrf = self._get_csrf("/cambiar-password")
        resp = self.client.post(
            "/cambiar-password",
            data={
                "csrf_token": csrf,
                "current_password": "MiFraseMaestra#2026!",
                "new_password": "OtraFraseMaestra$9999",
                "confirm_password": "OtraFraseMaestra$9999",
            },
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        user_after = conn.execute("SELECT * FROM usuarios").fetchone()
        cred_after_pwd_change = conn.execute("SELECT * FROM credenciales").fetchone()
        self.assertNotEqual(user_before["salt_kek"], user_after["salt_kek"])
        self.assertEqual(dict(cred_after), dict(cred_after_pwd_change))

        # 8. Auto-bloqueo por inactividad limpia la DEK de RAM
        for entry in vault_app._ACTIVE_DEKS.values():
            entry["last_activity"] -= 9999
        resp_expired = self.client.get("/dashboard")
        self.assertEqual(resp_expired.status_code, 302)
        self.assertEqual(vault_app.count_active_deks_in_ram(), 0)

        # 9. Recuperación con Recovery Key y login posterior
        csrf = self._get_csrf("/recuperar")
        resp = self.client.post(
            "/recuperar",
            data={
                "csrf_token": csrf,
                "email": "mi_cuenta_secreta@hotmail.com",
                "recovery_key": recovery_key.replace("-", "").lower(),
                "new_password": "FraseRecuperada!2027",
                "confirm_password": "FraseRecuperada!2027",
            },
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)

        csrf = self._get_csrf("/login")
        resp = self.client.post(
            "/login",
            data={
                "csrf_token": csrf,
                "email": "mi_cuenta_secreta@hotmail.com",
                "password": "FraseRecuperada!2027",
            },
            follow_redirects=True,
        )
        self.assertIn("Actualizada 2026", resp.get_data(as_text=True))

        # 10. Inspector autenticado muestra hashes y 0 texto plano
        insp_resp = self.client.get("/inspector")
        self.assertEqual(insp_resp.status_code, 200)
        self.assertIn(user_after["email_lookup_hash"], insp_resp.get_data(as_text=True))

        # 11. Detección de alteración AEAD (bit-flip en SQLite)
        tampered = bytearray(cred_after["password_cifrada"])
        tampered[0] ^= 0x01
        conn.execute(
            "UPDATE credenciales SET password_cifrada = ? WHERE id = ?",
            (bytes(tampered), cred_after["id"]),
        )
        conn.commit()
        conn.close()

        resp_tamper = self.client.get("/dashboard")
        self.assertIn("ERROR DE INTEGRIDAD AEAD", resp_tamper.get_data(as_text=True))


if __name__ == "__main__":
    unittest.main(verbosity=2)
