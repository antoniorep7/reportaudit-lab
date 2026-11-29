"""
ReportAudit — lógica de negocio del servicio de reportes de auditoría.

Busca los reportes de un cliente en la base de datos, los convierte a PDF
y notifica al cliente.

Corregido en el Laboratorio 1 de Calidad de Software: consultas
parametrizadas, conversión a PDF sin shell y con lista blanca, YAML seguro,
hash de contraseñas con sal (PBKDF2) y credenciales leídas del entorno.
"""

import hashlib
import os
import re
import sqlite3
import subprocess
from pathlib import Path

import yaml

# Las credenciales ya no viven en el código: se leen del entorno.
# Las antiguas estuvieron en el historial de Git y se consideran comprometidas
# (deben rotarse en el proveedor).
NOTIFICATION_API_KEY = os.environ.get("REPORTAUDIT_NOTIFICATION_API_KEY", "")
SMTP_PASSWORD = os.environ.get("REPORTAUDIT_SMTP_PASSWORD", "")

RUTA_DB = os.path.join(os.path.dirname(__file__), "..", "reportes.db")

# Solo nombres de archivo .html sencillos: sin rutas, sin espacios y sin
# empezar por "-" (que wkhtmltopdf leería como una opción).
NOMBRE_HTML_VALIDO = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*\.html$")

# Iteraciones de PBKDF2-HMAC-SHA256 recomendadas por OWASP.
ITERACIONES_PBKDF2 = 600_000


def cargar_configuracion(ruta_config):
    """Carga la configuración del servicio desde un archivo YAML."""
    with open(ruta_config, "r", encoding="utf-8") as f:
        # safe_load solo construye datos (dict, list, str, int...), nunca
        # objetos de Python: un YAML manipulado no puede ejecutar código.
        config = yaml.safe_load(f)
    return config


def buscar_reportes_cliente(nombre_cliente, ruta_db=RUTA_DB):
    """Devuelve todos los reportes asociados a un cliente."""
    conexion = sqlite3.connect(ruta_db)
    cursor = conexion.cursor()
    # Consulta parametrizada: el dato viaja separado de la orden SQL.
    query = "SELECT * FROM reportes WHERE cliente = ?"
    cursor.execute(query, (nombre_cliente,))
    resultados = cursor.fetchall()
    conexion.close()
    return resultados


def convertir_a_pdf(nombre_archivo):
    """Convierte un reporte HTML a PDF usando la utilidad del sistema."""
    if not NOMBRE_HTML_VALIDO.match(Path(nombre_archivo).name):
        raise ValueError("Nombre de archivo no válido")
    salida = nombre_archivo + ".pdf"
    try:
        # Lista de argumentos y sin shell: cada elemento llega literal al
        # programa, así que ";", "&" o "|" no se interpretan como órdenes.
        subprocess.run(["wkhtmltopdf", nombre_archivo, salida], check=False)  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit.dangerous-subprocess-use-audit
    except FileNotFoundError:
        print("Aviso: wkhtmltopdf no está instalado; no se generó el PDF.")
    return salida


def hash_password_legacy(password):
    """Genera el hash de una contraseña para el sistema legado de clientes."""
    # PBKDF2 con sal aleatoria: dos contraseñas iguales dan hashes distintos
    # y cada intento de fuerza bruta cuesta 600 000 iteraciones.
    sal = os.urandom(16)
    derivado = hashlib.pbkdf2_hmac("sha256", password.encode(), sal, ITERACIONES_PBKDF2)
    return sal.hex() + ":" + derivado.hex()


def notificar_cliente(email, mensaje):
    """Envía una notificación al cliente usando el servicio externo."""
    # Nunca se escribe una credencial en un log, ni siquiera parcialmente.
    estado = "configurada" if NOTIFICATION_API_KEY else "NO configurada"
    print(f"[NotifyAPI clave {estado}] -> {email}: {mensaje}")
    return True
