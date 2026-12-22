# middleware/ — capa de procesamiento

Código Python del sistema: colectores OSINT, catálogo ATT&CK, modelo de lenguaje con RAG, carga en Elasticsearch, alertas y correlación. Usa solo la biblioteca estándar de Python 3.12; `pytest` y sus dependencias, fijadas por su resumen SHA-256 en `requirements-dev.txt`, solo se usan en las pruebas.

## Instalación en la máquina SOC

El código se ejecuta en `/opt/tfg/middleware` con un usuario de sistema propio, `tfg-middleware`, sin *shell* ni directorio personal. Código, entorno virtual y datos pertenecen a `root:tfg-middleware` (directorios 0750 y ficheros 0640): el usuario del *middleware* lee y ejecuta, pero no escribe en el código.

```
/opt/tfg/middleware/
├── .venv/                 entorno virtual (root)
├── src/ tests/ tablas/ indices/ kibana/ systemd/ scripts/
├── secretos/              claves de las API y contraseñas (root:tfg-middleware 0750; ficheros 0440)
├── certs/                 CA del indexador de Wazuh
└── datos/                 fuera del repositorio
    ├── attack/            catálogo ATT&CK Enterprise 19.2 (STIX)
    ├── fuentes/           reglas de Wazuh, mitre.db y ET Open congeladas, con su manifiesto
    ├── referencias/       DB-IP, IANA, rangos de CDN y Tranco congelados, con MANIFIESTO.sha256
    ├── osint/             brutos y JSONL de los colectores, con su manifiesto
    ├── entrada/cisa/      avisos de CISA descargados a mano (solo lectura para el middleware)
    ├── rag/               índice de embeddings de las técnicas
    ├── evaluacion/        resultados de la evaluación del modelo
    └── registro/          fallos de los temporizadores
```

Antes del primer despliegue, en el SOC, se crean el usuario y las carpetas:

```bash
sudo useradd --system --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin tfg-middleware
sudo install -d -o root -g tfg-middleware -m 0750 /opt/tfg/middleware /opt/tfg/middleware/datos /opt/tfg/middleware/datos/attack
sudo install -d -o tfg-middleware -g tfg-middleware -m 0750 /opt/tfg/middleware/datos/osint
```

Desde el anfitrión, con la clave SSH y el usuario del SOC en el entorno:

```bash
TFG_CLAVE_SSH=~/.ssh/<clave> TFG_SOC_USUARIO=<usuario> bash scripts/desplegar.sh
```

En el SOC:

```bash
sudo sh -c 'umask 027 && python3 -m venv /opt/tfg/middleware/.venv'
sudo sh -c 'umask 027 && /opt/tfg/middleware/.venv/bin/pip install --require-hashes --no-deps --only-binary=:all: -r /opt/tfg/middleware/requirements-dev.txt'
sudo chgrp -R tfg-middleware /opt/tfg/middleware/.venv

sudo bash /opt/tfg/middleware/scripts/obtener_catalogo_attack.sh     # se detiene si el SHA-256 no coincide
sudo bash /opt/tfg/middleware/scripts/obtener_referencias.sh verificar     # sobre la copia congelada; «congelar» descarga una nueva, con otro manifiesto
sudo bash /opt/tfg/middleware/scripts/guardar_clave.sh threatfox     # también: otx, tfg_middleware, tfg_middleware_ro
sudo bash /opt/tfg/middleware/scripts/crear_indices.sh
sudo bash /opt/tfg/middleware/scripts/kibana.sh importar

cd /opt/tfg/middleware && sudo -u tfg-middleware env PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -p no:cacheprovider
```

`guardar_clave.sh` pide cada clave sin eco y comprueba su formato. Las claves nunca aparecen en la línea de órdenes, en variables de entorno ni en los registros. Las rutas se pueden cambiar con las variables de `.env.example`; el código no lee ficheros `.env`, sino el entorno que fija cada unidad de systemd.

## Módulos

Todas las órdenes se lanzan en el SOC, desde `/opt/tfg/middleware`, como el usuario del *middleware*. En la tabla, `PY` abrevia `sudo -u tfg-middleware env PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src .venv/bin/python -m`.

| Módulo | Qué hace | Orden |
|---|---|---|
| `catalogo` | Carga el STIX oficial de ATT&CK 19.2 (comprobando su SHA-256) y traduce cualquier identificador a la técnica vigente siguiendo `revoked-by` | — |
| `equivalencias` | Técnicas de las reglas de Wazuh y de las firmas ET Open frente al catálogo; genera `tablas/equivalencias_attack_19.2.csv` | `PY tfg_middleware.equivalencias --salida <dir>/equivalencias_attack_19.2.csv` |
| `equivalencias.subtecnicas` | Técnicas de Wazuh que perdieron subtécnicas hacia otro padre; genera `tablas/perdidas_subtecnicas_attack_19.2.csv` | `PY tfg_middleware.equivalencias.subtecnicas --salida <dir>/…csv` |
| `colectores.threatfox` | Indicadores de `get_iocs` normalizados a ECS | `PY tfg_middleware.colectores.threatfox --dias 2` |
| `colectores.otx` | Pulsos del usuario `AlienVault`: indicadores, técnicas del pulso y textos para el LLM | `PY tfg_middleware.colectores.otx --desde-ultima --dias 2` |
| `colectores.cisa` | Avisos AA descargados a mano: texto limpio sin tablas ni identificadores de ATT&CK, referencias de técnicas e IoC, y detección de avisos nuevos por RSS | `PY tfg_middleware.colectores.cisa procesar --carpeta <entrada>/<sello>` · `… rss` |
| `colectores.instantanea` | Los últimos N días de ThreatFox (exportación completa) y OTX de una vez, para caracterizar los *feeds* | `PY tfg_middleware.colectores.instantanea --dias-atras 30` |
| `feeds` | Tabla de *feeds* sobre la instantánea: volumen, valores distintos, solapamiento, % con país y % con técnica | `PY tfg_middleware.feeds --salida <dir>` |
| `carga` | Indicadores y descartes a `tfg-indicadores` y `tfg-descartes`, con `_id` determinista | `PY tfg_middleware.carga [--ultimas-horas 24]` |
| `alertas` | Lectura incremental de las alertas de Wazuh y Suricata y normalización a `tfg-alertas` | `PY tfg_middleware.alertas` |
| `correlacion` | Coincidencias por IP, dominio y *hash* entre alertas de 24 h e indicadores vigentes, en `tfg-correlaciones` | `PY tfg_middleware.correlacion` |
| `latencia` | Tramos evento → Wazuh → `tfg-alertas` → correlación de las coincidencias de una ventana | `PY tfg_middleware.latencia --desde <ISO> [--csv <fichero>]` |
| `llm` | Cliente de Ollama: chat con salida por esquema JSON (temperatura 0) y *embeddings* | `PY tfg_middleware.llm` |
| `rag` | Índice de *embeddings* de las 697 técnicas vigentes y 10 candidatas por fragmento | `PY tfg_middleware.rag construir` · `… probar` |
| `extraccion` | Técnicas, familia y actor de un texto con el LLM, validados contra el catálogo; IoC por expresiones regulares | `PY tfg_middleware.extraccion --aviso <AA> [--sin-rag]` |
| `evaluacion` | Evaluación sobre los 16 avisos de CISA con tabla Enterprise, con y sin RAG | `PY tfg_middleware.evaluacion --salida datos/evaluacion/<dir>` |
| `texto_indice` | Técnicas del LLM para los pulsos de OTX sin técnica, IoC de CISA por patrones y prueba de inyección | `PY tfg_middleware.texto_indice otx` · `… cargar --salida <dir>` · `… inyeccion` |

Los colectores no escriben en Elasticsearch: dejan ficheros JSONL en `datos/osint/` con un manifiesto SHA-256 y nunca sobrescriben una recogida anterior. Los textos de OTX llevan la marca `origen = otx` y solo se envían al modelo local.

## Temporizadores

Las unidades de `systemd/` se instalan con `scripts/instalar_temporizadores.sh`, que no las activa salvo con `--activar`.

| Temporizador | Cuándo | Qué lanza |
|---|---|---|
| `tfg-middleware-ciclo.timer` | cada 60 s | `alertas` y, si termina bien, `correlacion` |
| `tfg-osint-threatfox.timer` | cada hora, a y 10 | `colectores.threatfox --dias 2` |
| `tfg-osint-otx.timer` | cada hora, a y 25 | `colectores.otx --desde-ultima --dias 2` |
| `tfg-middleware-carga.timer` | cada hora, a y 45 | `carga --ultimas-horas 24` |
| `tfg-osint-cisa-rss.timer` | a diario, 20:40 (Europe/Madrid) | `colectores.cisa rss` |

Los servicios de recogida se ejecutan como `tfg-middleware` con endurecimiento de systemd: solo pueden escribir en `datos/osint`, sin capacidades, sin acceso a los directorios de Wazuh, Elastic y Suricata, con filtro de llamadas al sistema y `MemoryMax=1G` (`systemd-analyze security`: 1,2). Si uno falla, `tfg-osint-fallo@.service` añade una línea a `datos/registro/fallos.jsonl`. Un ciclo que falla se repite en el siguiente sin perder ni duplicar nada, gracias a la marca de lectura y a los `_id` deterministas.

## Índices y panel

| Índice | Contenido |
|---|---|
| `tfg-alertas` | Alertas de Wazuh y Suricata normalizadas, con sus observables en `related.*` y la técnica traducida al catálogo 19.2 |
| `tfg-indicadores` | Indicadores de ThreatFox y OTX, y los obtenidos del texto (`Enriquecimiento.metodo` = `feed`, `llm` o `patron`) |
| `tfg-correlaciones` | Un documento por pareja alerta–indicador, con la estructura `threat.enrichments` de ECS |
| `tfg-descartes` | Lo que no se indexa como indicador, con su motivo |

Los mapeos están en `indices/`. Los objetos de Kibana (tres vistas de datos, dos mapas, gráficos, tablas y el panel `tfg-panel`) están en `kibana/objetos.ndjson`; `scripts/kibana.sh importar` los carga y `exportar` los vuelve a guardar. Importar de nuevo sobrescribe, no duplica.
