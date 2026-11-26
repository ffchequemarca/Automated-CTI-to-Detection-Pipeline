# Guía de Contribución (CONTRIBUTING)

¡Gracias por tu interés en contribuir a **Automated-CTI-to-Detection-Pipeline**!

## Código de Conducta y Licencia

* Este proyecto se distribuye bajo la licencia **MIT** ([LICENSE](LICENSE)). Toda contribución y nueva dependencia debe ser compatible con licencias permisivas (MIT, BSD, Apache 2.0, LGPL en librerías dinámicas si aplica).
* Mantén una comunicación respetuosa, constructiva y enfocada en evidencia técnica.

## Flujo de Contribución

1. Revisa la documentación base en `Docs/` (`A`–`G` y [`Docs/openapi.yaml`](Docs/openapi.yaml)) antes de proponer cambios de arquitectura o contratos.
2. Abre un *Issue* describiendo el problema, mejora o historia de usuario (`HU-xx`) que deseas abordar.
3. Crea una rama desde `main` (`feat/...`, `fix/...`, `docs/...`).
4. Aplica cambios acotados y acompañados de pruebas automatizadas (unitarias, seguridad y conformidad con `Docs/openapi.yaml`).
5. Abre un *Pull Request* referenciando el *Issue* y verificando la *Definition of Done* (`Docs/G - Backlog de Tareas e Historias de Usuario.md`).

## Reglas Obligatorias de Seguridad en Código

* Prohibido el uso de `shell=True`, `os.system`, `eval`, `exec` y `yaml.load` inseguro (usar `yaml.safe_load`).
* Nunca incluir credenciales, claves API ni reportes CTI reales confidenciales en commits, pruebas o logs.
* Toda modificación de endpoints debe actualizar [`Docs/openapi.yaml`](Docs/openapi.yaml) y `Docs/E - Contratos de API.md` en el mismo PR.
