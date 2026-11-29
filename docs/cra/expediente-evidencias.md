# Expediente de evidencias — ReportAudit 1.0.0

- Repositorio: https://github.com/antoniorep7/reportaudit-lab
- Versión: v1.0.0
- Fecha: 2026-11-29
- Responsable: Antonio López Raja

> Índice de evidencias frente a la Cyber Resilience Act (Reglamento (UE) 2024/2847).
> No es una declaración de conformidad: dice qué está demostrado y cómo comprobarlo.

| # | Requisito | Referencia | Evidencia en ReportAudit | Enlace | Cómo lo verifica un tercero |
|---|---|---|---|---|---|
| 1 | Sin vulnerabilidades explotables conocidas al publicar | Anexo I, Parte I, 2.a | Checks SAST y SCA en verde en el commit de v1.0.0; Grype y Trivy «después»; VEX | https://github.com/antoniorep7/reportaudit-lab/actions/workflows/cadena-suministro.yml · https://github.com/antoniorep7/reportaudit-lab/blob/main/docs/evidencias/grype-despues.txt · https://github.com/antoniorep7/reportaudit-lab/blob/main/docs/evidencias/reportaudit.openvex.json | Abrir la última ejecución de «Cadena de suministro segura» en main (4 checks en verde) o ejecutar `pip-audit -r requirements.txt` sobre la etiqueta v1.0.0 |
| 2 | Configuración segura por defecto | Anexo I, Parte I, 2.b | PR de auditoría (yaml.safe_load, secretos fuera del código); hotspots revisados | https://github.com/antoniorep7/reportaudit-lab/pull/20 | Revisar el diff de `app/reporte_auditoria.py` en el PR #20 y el panel de SonarQube Cloud (0 vulnerabilidades y 0 hotspots en main) |
| 3 | Protección frente a accesos no autorizados | Anexo I, Parte I, 2.d | Credenciales en variables de entorno; regla propia de Gitleaks; push protection | https://github.com/antoniorep7/reportaudit-lab/pull/22 · https://github.com/antoniorep7/reportaudit-lab/blob/main/.gitleaks.toml | `gitleaks git . -c .gitleaks.toml` sobre un clon del repositorio: «no leaks found» |
| 4 | Identificar y documentar los componentes (SBOM) | Anexo I, Parte II, 1 | SBOM CycloneDX atestado en la Release v1.0.0 | https://github.com/antoniorep7/reportaudit-lab/releases/tag/v1.0.0 | `gh attestation verify reportaudit-1.0.0.tar.gz --repo antoniorep7/reportaudit-lab --predicate-type https://cyclonedx.org/bom` |
| 5 | Corregir las vulnerabilidades sin demora | Anexo I, Parte II, 2 | Dependabot activo; PR de dependencias fusionado; puerta SCA obligatoria | https://github.com/antoniorep7/reportaudit-lab/pull/21 · https://github.com/antoniorep7/reportaudit-lab/pull/28 | Ver el PR #21 (versiones corregidas) y el PR de prueba #28, cerrado sin fusionar con «SCA - pip-audit» en rojo |
| 6 | Pruebas y revisiones periódicas | Anexo I, Parte II, 3 | Pipeline en cada PR; Scorecard semanal | https://github.com/antoniorep7/reportaudit-lab/actions · https://scorecard.dev/viewer/?uri=github.com/antoniorep7/reportaudit-lab | Abrir la pestaña Actions y el visor de Scorecard; el workflow `scorecard.yml` tiene un cron semanal |
| 7 | Información sobre vulnerabilidades corregidas | Anexo I, Parte II, 4 | Borrador de aviso del simulacro (en un caso real, se publicaría con la versión corregida) | https://github.com/antoniorep7/reportaudit-lab/security/advisories/GHSA-xxwx-hq56-h8f2 (visible solo para colaboradores) | Un colaborador abre Security → Advisories y ve el borrador con CWE-89, CVSS 7.5 y versión corregida 1.0.0 |
| 8 | Política de divulgación coordinada | Anexo I, Parte II, 5 | SECURITY.md y canal privado activado | https://github.com/antoniorep7/reportaudit-lab/security/policy | Abrir Security → Policy y comprobar el plazo de 90 días y el safe harbour |
| 9 | Dirección de contacto para vulnerabilidades | Anexo I, Parte II, 6 | SECURITY.md → Report a vulnerability | https://github.com/antoniorep7/reportaudit-lab/security/advisories/new | Abrir el enlace con cualquier cuenta de GitHub: aparece el formulario privado de informe |
| 10 | Distribución segura de las actualizaciones | Anexo I, Parte II, 7 | Release firmada: SHA256SUMS y procedencia Sigstore | https://github.com/antoniorep7/reportaudit-lab/releases/tag/v1.0.0 | `sha256sum -c SHA256SUMS` y `gh attestation verify reportaudit-1.0.0.tar.gz --repo antoniorep7/reportaudit-lab` |
| 11 | Período de soporte declarado | Art. 13.8 | SECURITY.md → Supported versions | https://github.com/antoniorep7/reportaudit-lab/blob/main/SECURITY.md | Leer la tabla: versión 1.x con soporte de seguridad hasta 2031-10-31 (5 años) |
| 12 | Trazabilidad: cada cambio nace de un Issue y entra por un PR revisado | Buena práctica (no es un requisito literal) | Milestone «Lab 1 - Secure supply chain» con sus Issues cerrados; PRs aprobados; protección de main | https://github.com/antoniorep7/reportaudit-lab/milestones?state=closed · https://github.com/antoniorep7/reportaudit-lab/pulls?q=is%3Apr+is%3Aclosed | Abrir el milestone (13/13 Issues cerrados) y la regla de main en Settings → Branches (PR, 1 aprobación y 4 checks) |

## Lo que este expediente todavía no incluye

La evaluación de riesgos documentada, la documentación técnica completa del Anexo VII, la declaración UE
de conformidad y el marcado CE. Los estudiaste en la Práctica 2.
