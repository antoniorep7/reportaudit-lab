# Laboratorio 1 — Bitácora de auditoría de la cadena de suministro

- **Autor/a:** Antonio López Raja
- **Repositorio:** https://github.com/antoniorep7/reportaudit-lab
- **Sistema operativo y versión de Python usados:** Windows 11 + WSL2 (Ubuntu 24.04 LTS), Python 3.12.3
- **Revisor de los PRs:** antoniorep17 (mi segunda cuenta de GitHub). Hago la práctica sin pareja y el
  profesor nos permitió en clase revisar con una cuenta secundaria; por eso el simulacro de la Parte Q
  también lo hago con esa cuenta en el papel de investigador.

> Completa cada sección en el momento en que la guía te lo pide, no al final.
> Una bitácora escrita "de memoria" al terminar no sirve como evidencia.

---

## Parte B — Auditoría manual (antes de usar ninguna herramienta)

| # | Función | Línea | Qué sospechas | Dato de entrada (*source*) | Destino peligroso (*sink*) |
|---|---|---|---|---|---|
| 1 | `buscar_reportes_cliente` | 42 | Inyección SQL: el nombre del cliente se pega con `+` dentro de la consulta | Parámetro `cliente` de `GET /reportes` (`request.args`) | `cursor.execute(query)` |
| 2 | `convertir_a_pdf` | 51 | Inyección de comandos: el nombre de archivo se concatena en una orden de shell | Parámetro `archivo` de `GET /convertir` | `os.system(comando)` |
| 3 | `cargar_configuracion` | 33 | Deserialización insegura: `yaml.load` con `yaml.Loader` puede crear objetos de Python | Contenido de `config.yaml` | `yaml.load(f, Loader=yaml.Loader)` |
| 4 | `hash_password_legacy` | 57 | MD5 sin sal para contraseñas: rápido de romper por fuerza bruta o tablas precalculadas | Contraseña del cliente | `hashlib.md5(...)` |
| 5 | (nivel de módulo) y `notificar_cliente` | 21, 22 y 62 | Credenciales escritas en el código (API key y contraseña SMTP) y parte de la clave impresa en el log | Constantes del código | El repositorio de Git y la salida estándar |

**Impacto en el negocio:**
1. Cualquiera que llame a `/reportes` podría leer los reportes de todos los clientes, no solo los suyos
   (con `' OR '1'='1`). Es una fuga de datos de auditoría de terceros.
2. Ejecución de órdenes en el servidor con los permisos del servicio: robo de la base de datos,
   de las credenciales o del propio equipo.
3. Quien pueda modificar `config.yaml` podría ejecutar código al arrancar el servicio.
4. Si se filtra la tabla de usuarios, las contraseñas MD5 sin sal se recuperan en minutos.
5. Las dos credenciales quedan al alcance de cualquiera que vea el repositorio (es público), y con
   ellas se puede enviar correo o notificaciones en nombre de ReportAudit.

Síntoma observado en la Parte B: `/reportes?cliente=o'brien_ltd` devolvía un error 500, porque el
apóstrofe del nombre cerraba la cadena SQL antes de tiempo.

---

## Matriz de detección (se completa a lo largo del laboratorio)

| Hallazgo | Manual (B) | SonarQube for IDE sin conexión (D) | SonarQube for IDE en Connected Mode (E) | SonarQube Cloud (F) | CodeQL (F) | Semgrep (G) | Trivy (K) |
|---|---|---|---|---|---|---|---|
| H1 Inyección SQL en `buscar_reportes_cliente` | ✓ | ✗ | ✓ `pythonsecurity:S3649` (sincronizada del servidor) | ✓ `pythonsecurity:S3649` | ✓ `py/sql-injection` | ✗ | n/a |
| H2 Inyección de comandos en `convertir_a_pdf` | ✓ | ✗ | ✓ `pythonsecurity:S2076` (sincronizada del servidor) | ✓ `pythonsecurity:S2076` | ✓ `py/command-line-injection` | ✗ | n/a |
| H3 Deserialización YAML insegura en `cargar_configuracion` | ✓ | ✗ | ✗ | ✗ | ✗ | ✓ `avoid-pyyaml-load` | n/a |
| H4 Hash MD5 en `hash_password_legacy` | ✓ | ✓ `python:S4790` | ✓ `python:S4790` | ✓ `python:S4790` | ✓ `py/weak-sensitive-data-hashing` | ✓ `insecure-hash-algorithm-md5`, `md5-used-as-password` | n/a |
| H5 Clave de API escrita en el código | ✓ | ✗ | ✗ | ✗ | ✓ parcial: `py/clear-text-logging-sensitive-data` (detecta que se imprime en el log, no que esté escrita en el código) | ✗ | ✗ |
| H6 Contraseña SMTP escrita en el código | ✓ | ✓ `python:S2068` | ✓ `python:S2068` | ✓ `python:S2068`, `secrets:S7552` | ✗ | ✗ | ✗ |

Además, SonarQube Cloud marcó `python:S4502` (CSRF desactivado) en `servicio.py:25`. Lo revisé: el
servicio solo tiene endpoints GET de lectura, sin cookies de sesión ni formularios, así que lo marqué
como falso positivo con su justificación.

**Conclusión de la matriz:** ninguna herramienta lo detectó todo. El YAML solo lo vio Semgrep, la
inyección de comandos y la SQL solo las ven los análisis con seguimiento de datos (CodeQL y SonarQube
Cloud), y la clave de API no la reconoció como secreto ninguna herramienta, porque no tiene el formato
de ningún proveedor. Depender de una sola herramienta habría dejado fuera entre dos y cuatro de los seis
hallazgos. Por eso el pipeline combina varias y la revisión manual sigue haciendo falta.

---

## Parte J — SBOM: el iceberg medido

| Dato | Valor |
|---|---|
| Dependencias directas (`requirements.in`) | 2: `flask` y `pyyaml` |
| Componentes Python en el SBOM | 9: blinker, click, colorama, flask, itsdangerous, jinja2, markupsafe, pyyaml y werkzeug |
| Otros componentes que aparezcan en el SBOM (si los hay) y de dónde salen | 4 componentes `github-action` (actions/checkout, SonarSource/sonarqube-scan-action, github/codeql-action/init y /analyze), sacados por Syft de `.github/workflows/cadena-suministro.yml`, y 2 componentes de tipo `file` (los manifiestos analizados) |
| Formato y versión de especificación del SBOM (`bomFormat`, `specVersion`) | `CycloneDX`, `1.7` |

Con 2 dependencias directas se instalan 9 paquetes de Python: 7 de ellos son transitivos y nadie del
equipo los eligió.

---

## Parte J — Triage de vulnerabilidades de dependencias (Grype)

| Paquete | Versión | ¿Directa o transitiva? (usa `# via`) | CVE / GHSA | Severidad | Corregida en | ¿Explotable en ReportAudit? ¿Por qué? | Decisión |
|---|---|---|---|---|---|---|---|
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | GHSA-2g68-c3qc-8985 (CVE-2024-34069) | High | 3.0.3 | No: afecta al depurador interactivo y el servicio arranca con `debug=False` | VEX `not_affected` y actualizar igualmente |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | GHSA-q34m-jh98-gwm2 | Medium | 3.0.6 | Poco probable (consumo de recursos con formularios multipart; la API no los usa) | Actualizar |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | GHSA-f9vj-2wh5-fj8j | Medium | 3.0.6 | No (`safe_join` en Windows; el servicio no sirve archivos) | Actualizar |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | GHSA-hgf8-39gv-g3f2 | Medium | 3.1.4 | No probado; se corrige sin análisis adicional | Actualizar |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | GHSA-29vq-49wr-vm6x | Medium | 3.1.6 | No probado; se corrige sin análisis adicional | Actualizar |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | GHSA-87hc-h4r5-73f7 | Medium | 3.1.5 | No probado; se corrige sin análisis adicional | Actualizar |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | GHSA-g6x2-hccm-hh4m | Medium | 3.1.9 | No probado; se corrige sin análisis adicional | Actualizar |
| jinja2 | 3.1.2 | Transitiva (`# via flask`) | GHSA-h5c8-rqwp-cp95 | Medium | 3.1.3 | No: el servicio devuelve JSON y no renderiza plantillas con datos del usuario | Actualizar |
| jinja2 | 3.1.2 | Transitiva (`# via flask`) | GHSA-h75v-3vvj-5mfj | Medium | 3.1.4 | No, mismo motivo | Actualizar |
| jinja2 | 3.1.2 | Transitiva (`# via flask`) | GHSA-q2x7-8rv6-6q7h | Medium | 3.1.5 | No (escape del sandbox; no se usa el sandbox) | Actualizar |
| jinja2 | 3.1.2 | Transitiva (`# via flask`) | GHSA-gmj6-6f8f-6699 | Medium | 3.1.5 | No, mismo motivo | Actualizar |
| jinja2 | 3.1.2 | Transitiva (`# via flask`) | GHSA-cpwx-vrp4-4pq7 | Medium | 3.1.6 | No, mismo motivo | Actualizar |
| flask | 3.0.0 | Directa (`# via -r requirements.in`) | GHSA-68rp-wp8r-4726 | Low | 3.1.3 | Poco probable: no usamos sesiones | Actualizar |

**Comparación con Dependabot:** en mi repositorio Dependabot no llegó a generar ninguna alerta de pip
(alertas abiertas 0, cerradas 0), aunque las alertas, las actualizaciones de seguridad y el grafo de
dependencias estaban activados y el grafo listaba los 13 componentes. Grype sí encontró 13
vulnerabilidades sobre el SBOM. Como el PR agrupado de Dependabot no apareció, hice la misma
actualización a mano en el PR de dependencias (#21) y lo comprobé con pip-audit, que en la Parte P pasa
a ser obligatorio. La lección es que una herramienta que «no avisa» no prueba que no haya nada: por eso
contrasté con Grype y Trivy.

**Documento VEX:** [`docs/evidencias/reportaudit.openvex.json`](evidencias/reportaudit.openvex.json).
Declara `not_affected` para GHSA-2g68-c3qc-8985 en `pkg:pypi/werkzeug@3.0.1` con la justificación
`vulnerable_code_not_in_execute_path`: la vulnerabilidad está en el depurador de Werkzeug y
`servicio.py` arranca siempre con `debug=False`.

---

## Parte L y M — Antes y después

| Medida | Antes | Después |
|---|---|---|
| Hallazgos de Semgrep en `app/` | 3 (YAML línea 33, MD5 línea 57 dos veces) | 0 (`pre-commit run --all-files` en Passed) |
| Alertas abiertas de CodeQL (Security → Code scanning) | 4 (#1 log de la clave, #2 comandos, #3 SQL, #4 MD5) | 0 (cerradas como Fixed al fusionar el PR #20) |
| Vulnerabilidades en SonarQube Cloud (rama main) | 6 (S2068, S7552, S3649, S2076, S4790 y S4502) | 0 (S4502 revisada y marcada como falso positivo) |
| Security Hotspots por revisar en SonarQube Cloud | 0 en main; en el PR #20 apareció S6350 (argumentos de `subprocess`) | 0 (S6350 revisado: lo cubre la lista blanca) |
| Vulnerabilidades de Grype sobre el SBOM | 13 (1 High, 11 Medium, 1 Low) | Ver `docs/evidencias/grype-despues.txt` (0 tras el PR #21) |
| Alertas abiertas de Dependabot | 0 (no llegó a generarlas) | 0 |

---

## Backlog del laboratorio

| Issue | Título | Cerrado por |
|---|---|---|
| #1 | Adopt an international pull request template | PR #14 |
| #2 | Run SAST (SonarQube Cloud and CodeQL) on every pull request | PR #15 |
| #3 | Block insecure commits with a Semgrep pre-commit hook | PR #17 |
| #4 | Enable Dependabot alerts and security updates | PR #16 + cierre manual |
| #5 | Remediate the findings of the security audit | PR #20 |
| #6 | Upgrade the vulnerable dependencies | PR #21 |
| #7 | Publish the audit log and the before/after evidence | PR de esta bitácora |
| #8 | Detect ReportAudit credentials in the whole Git history | PR de Gitleaks |
| #9 | Make SCA and secret scanning required checks on main | PR de las puertas + cierre manual |
| #10 | Publish a security policy and a private vulnerability reporting channel | PR de SECURITY.md + cierre manual |
| #11 | Release v1.0.0 with an SBOM and signed provenance | PR del workflow + cierre manual |
| #12 | Measure supply-chain maturity with OpenSSF Scorecard | PR de Scorecard |
| #13 | Build the CRA evidence index | PR del expediente |

---

## Preguntas de comprobación (Sección 7 de la guía)

1. En Windows solo está la interfaz: VS Code (con la extensión WSL) y el navegador. En Ubuntu (WSL2)
   está todo lo que se ejecuta: Python 3.12 y el venv, Git, `gh`, las herramientas de `tools/` (Syft,
   Grype, Trivy, Gitleaks), el hook de Semgrep y el propio repositorio en `~/reportaudit-lab`. En GitHub
   están el repositorio remoto, la protección de `main`, los Issues, los PRs, Actions (SonarQube Cloud,
   CodeQL, pip-audit, Gitleaks) y la seguridad del repositorio. Se trabaja en Ubuntu porque es el mismo
   sistema que usan los runners del pipeline (ubuntu-latest), las herramientas se distribuyen para
   Linux y el disco de Linux es mucho más rápido que `/mnt/c`.
2. Una dependencia directa es la que elegimos nosotros y aparece en `requirements.in`; una transitiva
   llega porque la necesita una directa. En mi `sbom.cyclonedx.json` aparecen `flask` (directa,
   `# via -r requirements.in`) y `werkzeug` (transitiva, `# via flask`). La mayoría de las
   vulnerabilidades de Grype estaban precisamente en transitivas (werkzeug y jinja2) que nadie eligió.
3. El *source* es el punto por donde entra un dato que controla el usuario y el *sink* la operación
   peligrosa que lo usa. Ejemplo: `request.args.get("cliente")` en `servicio.py` (source) viaja como
   argumento a `buscar_reportes_cliente` en `reporte_auditoria.py` y acaba en `cursor.execute(query)`
   (sink). CodeQL dibuja exactamente ese camino en *Show paths*.
4. El apóstrofe de `o'brien_ltd` cerraba la cadena de texto de la consulta y lo que venía detrás
   (`brien_ltd'`) se interpretaba como SQL, lo que daba un error de sintaxis y un 500. Si un nombre
   normal cambia la estructura de la consulta, un atacante puede escribir uno que la cambie a su
   favor (`' OR '1'='1`): el dato se trata como código, y eso es una inyección SQL.
5. El hook actúa en mi equipo antes de que el commit exista, así que el código inseguro ni siquiera
   llega al historial ni al servidor. SonarQube Cloud y CodeQL avisan después, en el PR. Pero el hook
   solo no basta: se puede saltar con `--no-verify` o no tenerlo instalado, solo aplica reglas por
   patrones (no siguió el flujo de datos de la inyección SQL) y no es un control obligatorio. Por eso
   las puertas de verdad están en el pipeline y en la protección de `main`.
6. No es un error de ninguna herramienta: cada una usa una técnica distinta. CodeQL y SonarQube Cloud
   hacen análisis de flujo (taint), por eso ven SQL y comandos; Semgrep busca patrones, por eso ve
   el YAML y el MD5 pero no las inyecciones; Trivy busca secretos con formato de proveedor y las
   credenciales de ReportAudit no lo tienen. La matriz muestra que se complementan: juntas cubren los
   seis hallazgos y ninguna por separado pasa de cuatro.
7. Porque miden cosas distintas. Las alertas de Dependabot (SCA) dependen de las versiones de
   `requirements.txt`, y mi PR de código no las tocó. Las alertas de CodeQL (SAST) dependen del código
   de `app/`, y el PR de dependencias no cambió ni una línea de código. Cada alerta se cierra cuando
   cambia lo que la provoca.
8. Borrar el secreto del código solo evita que siga en la versión actual, pero sigue en el commit de
   importación para siempre y cualquiera puede verlo con `git log -p`. Corregir de verdad es rotar la
   credencial en el proveedor (la antigua deja de servir), leer la nueva del entorno y añadir una regla
   para que no vuelva a entrar ninguna.
9. Ignorar la alerta no deja rastro de por qué, ni sirve a nadie más. Un VEX es un documento estándar
   y legible por máquinas que dice qué vulnerabilidad, en qué producto, con qué estado y con qué
   justificación, y quién lo afirma. El mío declara GHSA-2g68-c3qc-8985 en werkzeug 3.0.1 como
   `not_affected` porque el código vulnerable (el depurador) nunca se ejecuta: `debug=False`.
10. Comprueba que el SHA-256 del archivo descargado coincide con el publicado por el proyecto en la
    misma release; si no coincide, no lo descomprime ni lo ejecuta. Eso detecta descargas corruptas o
    cambiadas en tránsito, pero no garantiza que el binario sea legítimo si el atacante controla la
    propia publicación, que es lo que pasó con Trivy en 2026: si se compromete el proceso de release,
    el binario malicioso y su suma publicada coinciden. Para eso hacen falta firmas y procedencia
    verificables (lo que se hace en la Parte R).
11. (Se responde en el bloque final, Parte O.)
12. (Se responde en el bloque final, Parte P.)
13. (Se responde en el bloque final, Parte Q.)
14. (Se responde en el bloque final, Parte R.)
15. (Se responde en el bloque final, Parte R.)
16. (Se responde en el bloque final, Parte S.)
17. (Se responde en el bloque final, Parte T.)

---

## Bloque final — Publicar y demostrar (Partes O–T)

### O. Secretos en el historial (Gitleaks)

| Escaneo | Comando | N.º de hallazgos | Commit(s) donde aparecen |
|---|---|---|---|
| Código actual, reglas por defecto | `gitleaks dir app` | | |
| Historial, reglas por defecto | `gitleaks git .` | | |
| Historial, con regla propia | `gitleaks git . -c .gitleaks.toml` | | |
| Historial, tras .gitleaksignore | `gitleaks git . -c .gitleaks.toml` | | |

¿Por qué el código actual está limpio y el historial no? ¿Qué medida de la Parte M cierra el riesgo
y cuál no lo cierra?

### P. Puertas obligatorias en main

| Check | ¿Exigido en main? | Resultado en el PR de prueba (test/puerta-sca) |
|---|---|---|
| SAST - SonarQube Cloud | | |
| SAST - CodeQL | | |
| SCA - pip-audit | | |
| Secretos - Gitleaks | | |

### Q. Divulgación coordinada (simulacro)

- Informe recibido de (usuario de GitHub):
- Identificador del borrador de aviso (GHSA-…):
- Severidad y vector CVSS:
- CWE:
- Versiones afectadas / versión corregida:

### R. Versión 1.0.0 verificable

| Comprobación | Comando | Resultado |
|---|---|---|
| Huellas SHA-256 | `sha256sum -c SHA256SUMS` | |
| Procedencia (SLSA) | `gh attestation verify reportaudit-1.0.0.tar.gz --repo …` | |
| SBOM atestado | `gh attestation verify … --predicate-type https://cyclonedx.org/bom` | |
| Archivo alterado | `gh attestation verify alterado.tar.gz --repo …` | |

### S. Madurez (OpenSSF Scorecard)

| Check | Puntuación (0–10) | Qué la explica |
|---|---|---|
| Puntuación global | | |
| | | |
| | | |
| | | |
| | | |
| | | |

### T. Expediente de evidencias

Ver `docs/cra/expediente-evidencias.md`.

Compara el expediente con tu respuesta B5 de la Práctica 2: ¿qué evidencia imaginaste que ahora
existe de verdad, y cuál sigue sin existir?
