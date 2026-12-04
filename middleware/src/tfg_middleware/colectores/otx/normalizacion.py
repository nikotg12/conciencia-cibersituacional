"""Normalización de los pulsos de AlienVault OTX al modelo común sobre ECS 9.5.

Cada pulso de `/api/v1/pulses/subscribed` da tres cosas:
1. **un documento por indicador** (par pulso–indicador), con el mismo modelo que ThreatFox;
2. **un texto** (título y descripción) para la extracción con el LLM, con
   `origen = "otx"`: solo puede ir al modelo local (Ollama);
3. los **descartes**, con un motivo fijo, para el JSONL de descartes.

Correspondencia de tipos (`type` de OTX → ECS):

| OTX                                   | `threat.indicator.type`   | Campos                                   |
|---------------------------------------|---------------------------|------------------------------------------|
| `IPv4` / `IPv6`                       | `ipv4-addr` / `ipv6-addr` | `ip`, `geo.country_iso_code` (DB-IP)     |
| `domain`, `hostname`                  | `domain-name`             | `url.domain`                             |
| `URL`                                 | `url`                     | `url.*` (y país del anfitrión IP)        |
| `FileHash-MD5` / `-SHA1` / `-SHA256`  | `file`                    | `file.hash.md5` / `sha1` / `sha256`      |

Los demás tipos (`CVE`, `CIDR`, `email`, `YARA`, `FilePath`…) se descartan con `tipo_no_admitido`.

Otras reglas:
- **Solo pulsos públicos del usuario `AlienVault`**. Los de
  otros autores se descartan con `autor_no_admitido` sin copiar el nombre del autor; los no
  públicos, con `pulso_no_publico` (el EULA prohíbe compartir indicadores privados).
- **Técnicas:** los `attack_ids` del pulso se traducen al catálogo 19.2 por `revoked-by`
  (`traducir_identificadores`); los que no tienen traducción (p. ej., los de ATT&CK Mobile) se
  quitan y se registran. Cada indicador hereda las técnicas de su pulso en `threat.technique.*`
  (la técnica padre en `id` y la subtécnica en `subtechnique.id`) y las tácticas del catálogo,
  con `Enriquecimiento.tecnica_nivel = "pulso"`. `expiration` se guarda, pero no es la
  ventana de validez.
- **Fechas:** OTX las da sin zona (`2026-11-09T12:55:34.126000`); se toman como UTC.
  `first_seen` = `created` del indicador; `modified_at` = `modified` del pulso. `expiration`
  (solo en las IP) queda en `Enriquecimiento.otx.expiration`.
- **Confianza:** OTX no la declara → `Not Specified`.
- **Geolocalización:** igual que ThreatFox; solo IP literales, sin resolver dominios.
- Los indicadores estructurados no pasan al LLM (`Enriquecimiento.excluido_llm = true`); los
  textos sí, pero solo al modelo local (`origen = "otx"`).
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from tfg_middleware.catalogo import Catalogo, ResultadoTraduccion, tecnica_padre, traducir_identificadores
from tfg_middleware.colectores.confianza import NO_ESPECIFICADA
from tfg_middleware.colectores.threatfox.normalizacion import (
    FUENTE_GEO,
    GEO_ANFITRION_URL,
    GEO_CON_PAIS,
    GEO_INDICADOR_IP,
    GEO_IP_OFUSCADA,
    GEO_SIN_PAIS,
    GEO_USO_ESPECIAL,
    MOTIVO_CAMPO,
    MOTIVO_DUPLICADO,
    MOTIVO_FECHA,
    MOTIVO_TIPO,
    MOTIVO_VALOR,
    Direccion,
    anfitrion_ip,
    campos_url,
    normalizar_dominio,
)
from tfg_middleware.referencias.dbip import Geolocalizador
from tfg_middleware.referencias.uso_especial import UsoEspecial

FUENTE = "otx"
ORIGEN_TEXTO = "otx"  # marca: estos textos solo van al modelo local
AUTOR_ADMITIDO = "AlienVault"
NOMBRE_FEED = "AlienVault OTX"
URL_FEED = "https://otx.alienvault.com/"
URL_PULSO = "https://otx.alienvault.com/pulse/{id}"
DATASET = "otx.pulses"
LONGITUD_CORTE = 1024  # OTX corta las descripciones a 1 024 caracteres
NIVEL_TECNICA = "pulso"  # `Enriquecimiento.tecnica_nivel` de las técnicas heredadas del pulso

# Motivos propios de OTX (los comunes vienen de ThreatFox, para contarlos igual).
MOTIVO_AUTOR = "autor_no_admitido"
MOTIVO_NO_PUBLICO = "pulso_no_publico"
MOTIVO_PULSO = "pulso_no_valido"
MOTIVO_PULSO_DUPLICADO = "pulso_duplicado"

_PATRON_ID_PULSO = re.compile(r"[0-9a-f]{24}")
_PATRON_FECHA = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?(Z|\+00:00)?")
_PATRON_HEX = re.compile(r"[0-9a-f]+")
_HASHES = {"FileHash-MD5": ("md5", 32), "FileHash-SHA1": ("sha1", 40), "FileHash-SHA256": ("sha256", 64)}
_TLP = {"white": "WHITE", "clear": "CLEAR", "green": "GREEN", "amber": "AMBER",
        "amber+strict": "AMBER+STRICT", "red": "RED"}


@dataclass(frozen=True, slots=True)
class Contexto:
    """Datos de la recogida que comparten todos los documentos."""

    recogida: datetime  # UTC
    catalogo: Catalogo
    geo: Geolocalizador | None = None
    uso_especial: UsoEspecial | None = None  # sin él, no se filtra (solo en pruebas)


@dataclass(frozen=True, slots=True)
class Bruto:
    """Fichero bruto (página de la API) del que sale un pulso."""

    fichero: str
    sha256: str

    def como_dict(self) -> dict[str, str]:
        return {"fichero": self.fichero, "sha256": self.sha256}


@dataclass(frozen=True, slots=True)
class Descarte:
    motivo: str
    detalle: str
    id_fuente: str | None  # id del indicador, o del pulso si se descarta el pulso entero
    pulso_id: str | None
    tipo_fuente: str | None

    def como_documento(self, ctx: Contexto, bruto: Bruto) -> dict[str, Any]:
        return {
            "@timestamp": _iso(ctx.recogida),
            "event": {"kind": "enrichment", "category": ["threat"], "type": ["indicator"],
                      "dataset": DATASET, "outcome": "failure"},
            "Enriquecimiento": {
                "metodo": "feed",
                "fuente": FUENTE,
                "id_fuente": self.id_fuente,
                "motivo_descarte": self.motivo,
                "detalle_descarte": self.detalle,
                "bruto": bruto.como_dict(),
                "otx": {k: v for k, v in (("pulso_id", self.pulso_id), ("tipo", self.tipo_fuente)) if v is not None},
            },
        }


@dataclass(frozen=True, slots=True)
class Pulso:
    """Pulso ya validado, con sus técnicas traducidas y los campos que heredan sus indicadores."""

    id: str
    nombre: str
    descripcion: str
    creado: str  # ISO 8601 UTC
    modificado: str
    tlp: str | None  # etiqueta de ECS (WHITE, CLEAR…)
    adversario: str | None
    familias: tuple[str, ...]
    etiquetas: tuple[str, ...]
    paises_objetivo: tuple[str, ...]
    sectores: tuple[str, ...]
    referencias: tuple[str, ...]
    attack_ids: tuple[str, ...]  # tal como llegan
    traduccion: ResultadoTraduccion
    campos_attack: Mapping[str, Any]  # threat.technique / threat.tactic (puede estar vacío)
    indicadores: tuple[Mapping[str, Any], ...]
    bruto: Bruto


# --- Utilidades ------------------------------------------------------------------------------

def _iso(instante: datetime) -> str:
    """ISO 8601 en UTC con «Z» y milisegundos (como `@timestamp` en Elasticsearch)."""
    return instante.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def fecha_otx(valor: object) -> str | None:
    """`2026-11-09T12:55:34.126000` (UTC sin zona) → `2026-11-09T12:55:34.126Z`.

    `None` → `None`. Se admite «Z» o «+00:00»; cualquier otra zona u otro formato → ValueError.
    """
    if valor is None:
        return None
    if not isinstance(valor, str) or not _PATRON_FECHA.fullmatch(valor.strip()):
        raise ValueError(f"fecha con formato desconocido: {valor!r}")
    instante = datetime.fromisoformat(valor.strip())
    if instante.tzinfo is None:
        instante = instante.replace(tzinfo=UTC)
    return _iso(instante)


def _texto(registro: Mapping[str, Any], campo: str) -> str | None:
    valor = registro.get(campo)
    return valor.strip() if isinstance(valor, str) and valor.strip() else None


def _lista_de_textos(valor: object, *claves_dict: str) -> tuple[str, ...]:
    """Lista de OTX → textos sin repetir. Admite cadenas o diccionarios (`display_name`, `id`…)."""
    if not isinstance(valor, list):
        return ()
    salida: list[str] = []
    for elemento in valor:
        texto: object = elemento
        if isinstance(elemento, dict):
            texto = next((elemento[c] for c in claves_dict if isinstance(elemento.get(c), str)), None)
        if isinstance(texto, str) and texto.strip() and texto.strip() not in salida:
            salida.append(texto.strip())
    return tuple(salida)


def identificadores_attack(valor: object) -> tuple[str, ...]:
    """`attack_ids` del pulso: cadenas (lo observado) u objetos con `id`. Lo demás va como texto,
    para que la traducción lo marque como mal formado y quede registrado."""
    if not isinstance(valor, list):
        return ()
    salida: list[str] = []
    for elemento in valor:
        if isinstance(elemento, dict):
            elemento = elemento.get("id")
        salida.append(elemento.strip() if isinstance(elemento, str) else repr(elemento))
    return tuple(salida)


def campos_attack(catalogo: Catalogo, resultado: ResultadoTraduccion) -> dict[str, Any]:
    """`threat.technique.*` y `threat.tactic.*` (ECS) de las técnicas ya traducidas.

    ECS pone la técnica padre en `technique.id` y la subtécnica en `technique.subtechnique.id`;
    los nombres van en listas paralelas, ordenadas por identificador. Las tácticas salen del
    catálogo (nunca de OTX), en el orden de la matriz.
    """
    tecnicas: dict[str, str] = {}
    subtecnicas: dict[str, str] = {}
    tacticas: set[str] = set()
    for traduccion in resultado.traducidas:
        assert traduccion.tecnica is not None
        tecnica = catalogo.buscar(traduccion.tecnica)
        assert tecnica is not None  # traducir solo devuelve técnicas del catálogo
        padre = tecnica_padre(catalogo, traduccion.tecnica)
        if padre != traduccion.tecnica:
            subtecnicas[traduccion.tecnica] = tecnica.nombre
            tecnica_p = catalogo.buscar(padre)
            tecnicas.setdefault(padre, tecnica_p.nombre if tecnica_p is not None else padre)
        else:
            tecnicas.setdefault(traduccion.tecnica, tecnica.nombre)
        tacticas.update(traduccion.tacticas)
    if not tecnicas:
        return {}
    ids = sorted(tecnicas)
    tecnica_ecs: dict[str, Any] = {"id": ids, "name": [tecnicas[i] for i in ids]}
    if subtecnicas:
        ids_sub = sorted(subtecnicas)
        tecnica_ecs["subtechnique"] = {"id": ids_sub, "name": [subtecnicas[i] for i in ids_sub]}
    campos: dict[str, Any] = {"technique": tecnica_ecs}
    ordenadas = [t for nombre, t in catalogo.tacticas.items() if nombre in tacticas]
    if ordenadas:
        campos["tactic"] = {"id": [t.id_externo for t in ordenadas], "name": [t.nombre for t in ordenadas]}
    return campos


def geolocalizar(ip: Direccion, ctx: Contexto) -> tuple[str, str | None]:
    """(geo_resultado, país) de una IP literal; primero se excluyen las de uso especial."""
    assert ctx.geo is not None
    if ctx.uso_especial is not None and ctx.uso_especial.es_especial(ip):
        return GEO_USO_ESPECIAL, None
    pais = ctx.geo.pais(ip)
    return (GEO_CON_PAIS, pais) if pais is not None else (GEO_SIN_PAIS, None)


# --- Pulsos ----------------------------------------------------------------------------------

def analizar_pulso(registro: Mapping[str, Any], ctx: Contexto, bruto: Bruto) -> Pulso | Descarte:
    """Valida un elemento de `results` y traduce sus técnicas, o lo descarta entero."""
    id_pulso = _texto(registro, "id")
    if id_pulso is None or not _PATRON_ID_PULSO.fullmatch(id_pulso):
        return Descarte(MOTIVO_PULSO, "falta id de pulso (24 hexadecimales)", None, None, None)
    if registro.get("author_name") != AUTOR_ADMITIDO:
        # No se copia el nombre del autor: no hace falta y es un dato de otra persona.
        return Descarte(MOTIVO_AUTOR, f"autor distinto de {AUTOR_ADMITIDO}", id_pulso, id_pulso, None)
    if registro.get("public") not in (1, True):
        return Descarte(MOTIVO_NO_PUBLICO, "el pulso no es público", id_pulso, id_pulso, None)
    nombre = _texto(registro, "name")
    descripcion = registro.get("description")
    indicadores = registro.get("indicators")
    if nombre is None or not isinstance(descripcion, str) or not isinstance(indicadores, list):
        return Descarte(MOTIVO_PULSO, "falta name, description o la lista indicators", id_pulso, id_pulso, None)
    try:
        creado = fecha_otx(registro.get("created"))
        modificado = fecha_otx(registro.get("modified"))
    except ValueError as error:
        return Descarte(MOTIVO_FECHA, str(error)[:300], id_pulso, id_pulso, None)
    if creado is None or modificado is None:
        return Descarte(MOTIVO_FECHA, "falta created o modified del pulso", id_pulso, id_pulso, None)

    attack_ids = identificadores_attack(registro.get("attack_ids"))
    traduccion = traducir_identificadores(ctx.catalogo, attack_ids, contexto=f"pulso OTX {id_pulso}")
    tlp = _texto(registro, "tlp") or _texto(registro, "TLP")
    return Pulso(
        id=id_pulso,
        nombre=nombre,
        descripcion=descripcion.strip(),
        creado=creado,
        modificado=modificado,
        tlp=_TLP.get(tlp.lower()) if tlp else None,
        adversario=_texto(registro, "adversary"),
        familias=_lista_de_textos(registro.get("malware_families"), "display_name", "id"),
        etiquetas=tuple(sorted(set(_lista_de_textos(registro.get("tags"))))),
        paises_objetivo=_lista_de_textos(registro.get("targeted_countries"), "name", "id"),
        sectores=_lista_de_textos(registro.get("industries"), "name", "id"),
        referencias=_lista_de_textos(registro.get("references")),
        attack_ids=attack_ids,
        traduccion=traduccion,
        campos_attack=campos_attack(ctx.catalogo, traduccion),
        indicadores=tuple(i for i in indicadores),
        bruto=bruto,
    )


def _enriquecimiento_attack(pulso: Pulso, ctx: Contexto) -> dict[str, Any]:
    return {
        "version_attack": ctx.catalogo.version,
        "tecnicas_origen": list(pulso.attack_ids),
        "tecnicas_sin_traduccion": [t.tecnica_original for t in pulso.traduccion.sin_traduccion],
    }


def documento_texto(pulso: Pulso, ctx: Contexto) -> dict[str, Any]:
    """Texto del pulso para el LLM, con la marca `origen = otx` (solo al modelo local)."""
    return {
        "@timestamp": _iso(ctx.recogida),
        "origen": ORIGEN_TEXTO,
        "texto": {
            "id": f"{FUENTE}:{pulso.id}",
            "titulo": pulso.nombre,
            "contenido": pulso.descripcion,
            "caracteres": len(pulso.descripcion),
            "posible_corte": len(pulso.descripcion) >= LONGITUD_CORTE,
        },
        "otx": {
            "pulso_id": pulso.id,
            "created": pulso.creado,
            "modified": pulso.modificado,
            "tlp": pulso.tlp,
            "adversary": pulso.adversario,
            "malware_families": list(pulso.familias),
            "targeted_countries": list(pulso.paises_objetivo),
            "industries": list(pulso.sectores),
            "references": list(pulso.referencias),
            "tags": list(pulso.etiquetas),
            "indicadores": len(pulso.indicadores),
        },
        "Enriquecimiento": {
            "fuente": FUENTE,
            **_enriquecimiento_attack(pulso, ctx),
            "tecnicas": list(pulso.traduccion.tecnicas),
            "bruto": pulso.bruto.como_dict(),
        },
    }


# --- Indicadores -----------------------------------------------------------------------------

def normalizar_indicador(registro: Mapping[str, Any], pulso: Pulso, ctx: Contexto) -> dict[str, Any] | Descarte:
    """Convierte un indicador del pulso en un documento del modelo común, o en un `Descarte`."""
    id_crudo = registro.get("id")
    id_fuente = str(id_crudo) if isinstance(id_crudo, (str, int)) and not isinstance(id_crudo, bool) else None
    tipo = _texto(registro, "type")
    valor = _texto(registro, "indicator")
    if id_fuente is None or not id_fuente.isdigit() or tipo is None or valor is None:
        return Descarte(MOTIVO_CAMPO, "falta id numérico, indicator o type", id_fuente, pulso.id, tipo)

    indicador: dict[str, Any] = {}
    geo_origen: str | None = None
    geo_resultado: str | None = None
    try:
        if tipo in ("IPv4", "IPv6"):
            ip = ipaddress.ip_address(valor)
            if f"IPv{ip.version}" != tipo:
                raise ValueError(f"{valor!r} no es una dirección {tipo}")
            indicador = {"type": f"ipv{ip.version}-addr", "ip": str(ip)}
            if ctx.geo is not None:
                geo_origen = GEO_INDICADOR_IP
                geo_resultado, pais = geolocalizar(ip, ctx)
                if pais is not None:
                    indicador["geo"] = {"country_iso_code": pais}
        elif tipo in ("domain", "hostname"):
            indicador = {"type": "domain-name", "url": {"domain": normalizar_dominio(valor)}}
        elif tipo == "URL":
            indicador = {"type": "url", "url": campos_url(valor)}
            ip_url, ofuscada = anfitrion_ip(indicador["url"]["domain"].strip("[]"))
            if ctx.geo is not None and (ip_url is not None or ofuscada):
                geo_origen = GEO_ANFITRION_URL
                if ip_url is None:
                    geo_resultado, pais = GEO_IP_OFUSCADA, None
                else:
                    geo_resultado, pais = geolocalizar(ip_url, ctx)
                if pais is not None:
                    indicador["geo"] = {"country_iso_code": pais}
        elif tipo in _HASHES:
            algoritmo, longitud = _HASHES[tipo]
            resumen = valor.lower()
            if len(resumen) != longitud or not _PATRON_HEX.fullmatch(resumen):
                raise ValueError(f"{algoritmo} no válido: longitud {len(resumen)}")
            indicador = {"type": "file", "file": {"hash": {algoritmo: resumen}}}
        else:
            return Descarte(MOTIVO_TIPO, f"type {tipo!r} sin correspondencia", id_fuente, pulso.id, tipo)
    except ValueError as error:
        return Descarte(MOTIVO_VALOR, str(error)[:300], id_fuente, pulso.id, tipo)

    try:
        primera = fecha_otx(registro.get("created"))
        caducidad = fecha_otx(registro.get("expiration"))
    except ValueError as error:
        return Descarte(MOTIVO_FECHA, str(error)[:300], id_fuente, pulso.id, tipo)
    if primera is None:
        return Descarte(MOTIVO_FECHA, "falta created del indicador", id_fuente, pulso.id, tipo)

    indicador["first_seen"] = primera
    indicador["modified_at"] = pulso.modificado
    indicador["confidence"] = NO_ESPECIFICADA
    indicador["description"] = pulso.nombre
    indicador["reference"] = URL_PULSO.format(id=pulso.id)
    if pulso.tlp is not None:
        indicador["marking"] = {"tlp": pulso.tlp}

    amenaza: dict[str, Any] = {"feed": {"name": NOMBRE_FEED, "reference": URL_FEED}, "indicator": indicador}
    if pulso.familias:
        amenaza["software"] = {"name": list(pulso.familias)}
    if pulso.adversario is not None:
        amenaza["group"] = {"name": pulso.adversario}
    amenaza.update(pulso.campos_attack)

    activo = registro.get("is_active")
    propios: dict[str, Any] = {
        "pulso_id": pulso.id,
        "tipo": tipo,
        "expiration": caducidad,
        "is_active": bool(activo) if isinstance(activo, (bool, int)) else None,
    }
    documento: dict[str, Any] = {
        "@timestamp": _iso(ctx.recogida),
        "event": {"kind": "enrichment", "category": ["threat"], "type": ["indicator"],
                  "dataset": DATASET, "created": _iso(ctx.recogida)},
        "threat": amenaza,
        "Enriquecimiento": {
            "metodo": "feed",
            "fuente": FUENTE,
            "id_fuente": id_fuente,
            "confianza_fuente": None,
            "excluido_llm": True,
            **_enriquecimiento_attack(pulso, ctx),
            "bruto": pulso.bruto.como_dict(),
            "otx": {k: v for k, v in propios.items() if v is not None},
        },
    }
    if pulso.campos_attack:
        # La técnica es del pulso, no del indicador; en la correlación por técnica
        # se cuenta por pulso (documento), no por indicador.
        documento["Enriquecimiento"]["tecnica_nivel"] = NIVEL_TECNICA
    if geo_origen is not None:
        enr = documento["Enriquecimiento"]
        enr["geo_origen"] = geo_origen
        enr["geo_resultado"] = geo_resultado
        if "geo" in indicador:
            enr["geo_fuente"] = FUENTE_GEO
    if pulso.etiquetas:
        documento["tags"] = list(pulso.etiquetas)
    return documento


def normalizar_pulsos(pulsos: Sequence[tuple[Mapping[str, Any], Bruto]], ctx: Contexto,
                      ) -> tuple[list[dict[str, Any]], list[tuple[Descarte, Bruto]], list[dict[str, Any]], list[Pulso]]:
    """Normaliza todos los pulsos: (indicadores, descartes con su bruto, textos, pulsos válidos).

    No se repite un pulso (la paginación puede devolverlo dos veces si cambia mientras se pide)
    ni un indicador dentro de un pulso. El mismo indicador en dos pulsos da dos documentos, cada
    uno con el contexto de su pulso.
    """
    documentos: list[dict[str, Any]] = []
    descartes: list[tuple[Descarte, Bruto]] = []
    textos: list[dict[str, Any]] = []
    validos: list[Pulso] = []
    vistos: set[str] = set()
    for registro, bruto in pulsos:
        pulso = analizar_pulso(registro, ctx, bruto)
        if isinstance(pulso, Descarte):
            descartes.append((pulso, bruto))
            continue
        if pulso.id in vistos:
            descartes.append((Descarte(MOTIVO_PULSO_DUPLICADO, f"pulso {pulso.id} repetido en la respuesta",
                                       pulso.id, pulso.id, None), bruto))
            continue
        vistos.add(pulso.id)
        validos.append(pulso)
        if pulso.descripcion:
            textos.append(documento_texto(pulso, ctx))
        indicadores_vistos: set[str] = set()
        for elemento in pulso.indicadores:
            if not isinstance(elemento, Mapping):
                descartes.append((Descarte(MOTIVO_CAMPO, "indicador que no es un objeto", None, pulso.id, None), bruto))
                continue
            resultado = normalizar_indicador(elemento, pulso, ctx)
            if isinstance(resultado, Descarte):
                descartes.append((resultado, bruto))
                continue
            id_fuente = resultado["Enriquecimiento"]["id_fuente"]
            if id_fuente in indicadores_vistos:
                descartes.append((Descarte(MOTIVO_DUPLICADO, f"indicador {id_fuente} repetido en el pulso",
                                           id_fuente, pulso.id, resultado["Enriquecimiento"]["otx"]["tipo"]), bruto))
                continue
            indicadores_vistos.add(id_fuente)
            documentos.append(resultado)
    return documentos, descartes, textos, validos
