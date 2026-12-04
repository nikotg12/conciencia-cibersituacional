"""Excepciones de los colectores OSINT."""


class ErrorColector(Exception):
    """Fallo de un colector que impide completar la recogida (configuración, red, fuente o disco).

    Los mensajes nunca contienen claves de API: se construyen solo con rutas, códigos HTTP y
    descripciones propias.
    """


class ErrorSecreto(ErrorColector):
    """La clave de una fuente no existe, no se puede leer o no tiene el formato esperado."""


class ErrorHttp(ErrorColector):
    """La petición HTTP falló tras los reintentos permitidos o con un error no recuperable."""

    def __init__(self, mensaje: str, *, estado: int | None = None) -> None:
        super().__init__(mensaje)
        self.estado = estado  # código HTTP, si llegó a haber respuesta


class ErrorFuente(ErrorColector):
    """La fuente respondió, pero con un contenido que no se puede usar (p. ej., `query_status` ≠ ok)."""
