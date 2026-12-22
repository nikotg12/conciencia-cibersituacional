# Sistema de conciencia cibersituacional

Código y configuración del Trabajo Fin de Grado *«Diseño y desarrollo de un sistema de conciencia cibersituacional para visualización de amenazas en tiempo real a partir de sistemas Red team y Blue team»*, de Nicolás Tsingos Gallego (Escuela Técnica Superior de Ingenieros de Telecomunicación, Universidad Politécnica de Madrid, 2027).

El repositorio recoge el sistema en el estado con el que se obtuvieron los resultados del capítulo 6 de la memoria. La descripción completa, el diseño y la evaluación están en la memoria; las versiones exactas del *software*, en su anexo C. Documenta el sistema evaluado; no es un instalador: montarlo desde cero exige además el laboratorio del capítulo 5.

![Panel de conciencia cibersituacional en Kibana](docs/panel.png)

## Qué hace

El sistema une en un mismo panel lo que ocurre en un laboratorio de pruebas y la inteligencia de amenazas pública:

- **Telemetría del laboratorio.** Una víctima Windows 11 con Sysmon y el agente de Wazuh, un equipo atacante y una máquina SOC (Ubuntu Server 24.04) con Wazuh 4.14 y Suricata 8.0. Los escenarios se emulan con Atomic Red Team.
- **Fuentes OSINT.** Colectores para ThreatFox, AlienVault OTX y los avisos AA de CISA, que normalizan los indicadores al esquema ECS y los geolocalizan por país (DB-IP).
- **Modelo de lenguaje local.** Un modelo servido con Ollama extrae de los textos no estructurados técnicas de MITRE ATT&CK, familia y actor, con recuperación de técnicas candidatas (RAG) sobre el catálogo ATT&CK 19.2 y validación de la salida contra el catálogo.
- **Correlación y visualización.** Las alertas de Wazuh y Suricata se cruzan cada 60 s con los indicadores por IP, dominio y *hash*; alertas, indicadores y coincidencias se indexan en Elasticsearch y se muestran en un panel de Kibana con mapa (Elastic Maps).

## Estructura

```
middleware/            procesamiento en Python 3.12 (solo biblioteca estándar)
  src/tfg_middleware/  colectores, catálogo ATT&CK, LLM y RAG, carga, alertas, correlación
  tests/               pruebas con pytest
  indices/             mapeos de los índices propios de Elasticsearch
  kibana/              objetos de Kibana exportados (vistas, mapas, gráficos y panel)
  systemd/             servicios y temporizadores del SOC
  scripts/             despliegue, claves, catálogo, referencias e índices
  tablas/              equivalencias de técnicas de Wazuh y ET Open con ATT&CK 19.2
  referencias/         manifiesto SHA-256 de las referencias congeladas
lab/
  soc/                 configuración de la máquina SOC: Wazuh, Suricata, Elastic, usuarios, SSH, cortafuegos
  victima/             configuración de Sysmon de la víctima
  medidas/             registros de las medidas de la memoria (índice en lab/medidas/README.md)
  resumenes-sha256.md  resúmenes de las imágenes, las referencias y los ficheros de configuración
docs/                  capturas del panel y del mapa
```

## Pruebas del middleware

```bash
cd middleware
python3 -m venv .venv
.venv/bin/pip install --require-hashes --no-deps --only-binary=:all: -r requirements-dev.txt
.venv/bin/python -m pytest
```

Las pruebas no necesitan red. Las que usan datos reales se omiten si estos no están en `/opt/tfg/middleware/datos/`:

- el catálogo ATT&CK, que descarga y comprueba `scripts/obtener_catalogo_attack.sh`;
- las referencias congeladas (DB-IP e IANA). `scripts/obtener_referencias.sh verificar` comprueba la copia original; una descarga nueva no reproduce su manifiesto, porque algunas listas cambian con el tiempo;
- las reglas de Wazuh, `mitre.db` y el paquete de ET Open, que se copiaron de la instalación y no tienen guion de descarga.

## Despliegue

El *middleware* se ejecuta en la máquina SOC, en `/opt/tfg/middleware`, con un usuario de sistema propio y sin privilegios de escritura sobre el código. El orden es el de la memoria (capítulo 5): Wazuh y Suricata, Elasticsearch y Kibana, usuarios y roles (`lab/soc/usuarios/`), índices (`middleware/scripts/crear_indices.sh`), objetos de Kibana (`middleware/scripts/kibana.sh`) y temporizadores de systemd (`middleware/scripts/instalar_temporizadores.sh`). El modelo de lenguaje se sirve con Ollama fuera de la máquina SOC; su dirección se fija con `TFG_OLLAMA_URL`.

## Datos y secretos

- El repositorio no contiene contraseñas ni claves. Los ficheros que las necesitan se publican como plantillas sin valores (`.env.example`, `*.plantilla`); las claves de las API de ThreatFox y OTX se guardan en el SOC con `middleware/scripts/guardar_clave.sh`.
- Tampoco contiene los datos brutos de los *feeds*, cuyas condiciones de uso no permiten redistribuirlos, ni el catálogo ATT&CK, la base de DB-IP o los avisos de CISA. El catálogo lo descarga y lo comprueba un guion; los avisos de CISA se descargan a mano desde el navegador y `middleware/scripts/subir_cisa.sh` los copia a la máquina SOC con su resumen.
