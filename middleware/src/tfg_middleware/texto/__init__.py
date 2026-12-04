"""Utilidades de texto comunes a CISA y a la extracción con el LLM: *refang*, normalización y presencia literal."""

from tfg_middleware.texto.refang import normalizar, presente, refang

__all__ = ["normalizar", "presente", "refang"]
