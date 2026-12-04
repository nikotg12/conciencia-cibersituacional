"""Excepciones del catálogo."""


class ErrorCatalogo(Exception):
    """El fichero STIX no se puede usar como catálogo: resumen distinto, estructura o datos incoherentes.

    El catálogo es la referencia única del sistema; ante cualquier incoherencia se prefiere
    detenerse con un error explícito antes que trabajar con un catálogo dudoso.
    """
