# lab/medidas/ — registros de las medidas

Salidas de las pruebas tal como se obtuvieron en la máquina SOC, sin editar. Las horas están en UTC. Cada carpeta remite a la sección de la memoria que usa sus cifras.

| Carpeta | Contenido | En la memoria |
|---|---|---|
| `reposo/` | Recuentos al principio y al final de la ventana de observación sin actividad: documentos por índice, alertas de fondo por regla y estado de los temporizadores | 6.1, Planteamiento y escenarios |
| `escenario-1/` | Recuento de la ventana y lista de alertas con sus tramos de tiempo | 6.2, Funcionamiento de extremo a extremo |
| `escenario-2/` | Recuento de la ventana y latencia de cada coincidencia | 6.2 y 6.3, Latencia |
| `escenario-3/` | Recuento, alertas y latencia | 6.2 y 6.3 |
| `latencia/ensayo-c2.csv` | Ensayo previo del escenario de mando y control: tramos evento → Wazuh → índice → correlación de cada coincidencia | 6.3 |
| `llm/` | Evaluación del modelo sobre los avisos de CISA (`tecnicas.csv`, `iocs.csv`, `resumen.json`), cobertura del RAG (`rag-cobertura.csv`), prueba de inyección (`inyeccion.csv`) y técnicas asignadas a los pulsos de OTX sin técnica (`otx.jsonl`, `otx-resumen.json`) | 6.4, Evaluación del módulo LLM |
| `indice/` | Cargas en `tfg-indicadores` de los documentos obtenidos del texto (`metodo = llm` y `metodo = patron`): `carga-inicial.json`, con 1 501 IoC por patrones, y `carga-final.txt`, con 1 488 tras excluir 13 valores que no son indicadores | 5.4 y 6.4 |
| `feeds/tabla-feeds.csv` | Tabla de caracterización de los *feeds* sobre la instantánea de 30 días | 5.3, Ingesta de fuentes OSINT |
| `guiones/` | `recuento.sh` y `alertas_ventana.sh`, de solo lectura, que generan los recuentos y las listas de alertas de cada ventana | — |

Las direcciones IP públicas que aparecen en los escenarios son indicadores de ThreatFox que el escenario de mando y control usa solo como destinos de conexión desde la víctima.
