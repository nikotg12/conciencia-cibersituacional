"""Colectores OSINT (ThreatFox, OTX y avisos AA de CISA) y su base común.

Módulos de la base común:
- `configuracion`: rutas (variables `TFG_*`) y `User-Agent` del middleware;
- `secretos`: lectura y validación de las claves (`<secretos>/<fuente>_clave`);
- `http`: cliente HTTPS con reintentos, sin redirecciones y sin registrar cabeceras;
- `almacen`: brutos, metadatos y JSONL con manifiesto SHA256, sin sobrescribir;
- `confianza`: escala None/Low/Med/High de STIX 2.1 (apéndice A).

Los colectores no escriben en Elasticsearch: la salida son ficheros JSONL en `datos/osint/`.
Este `__init__` no importa los submódulos para no cargar nada que no se use.
"""
