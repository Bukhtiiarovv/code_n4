"""Навчальна реалізація блокового шифру DES, режиму CBC та CBC-MAC."""

from .keys import generate_subkeys, validate_and_parse_key

__all__ = [
    "generate_subkeys",
    "validate_and_parse_key"
]