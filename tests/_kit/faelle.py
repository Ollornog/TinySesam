"""Fallzahl je Prüfung (Stufe 3, M-1) — ein eigenes Modul, damit `hygiene` und `manifest` einander nicht importieren.

Diese Datei wird von `repokit sync` hierher kopiert — nicht von Hand ändern.

WARUM (kit 0.92.0): `manifest` holte `mit_fallzahl`/`zaehle_fall` aus `hygiene`, und `hygiene` lud (seit 0.90.0) `manifest`
in einer Funktion nach — ein Importzyklus, den CodeQL als „Cyclic import“ meldet. Der Zähler hängt von nichts ab; beide
Module importieren ihn von hier, und es gibt keinen Zyklus mehr (`tests/test_importzyklen.py` prüft es am Kit selbst).
Der Zähler wird hier definiert und in `hygiene` unter denselben Namen wieder angeboten (dasselbe Objekt, kein Abbild).
"""
from __future__ import annotations

import functools

GESEHEN: dict[str, list[int]] = {}       # Prüfung → Fallzahl je Aufruf, in diesem Prozess
LEER_IST_AUSSAGE: set[str] = set()       # Prüfungen, bei denen „null Fälle" eine WAHRE Aussage ist
_LAUFEND: list[list] = []                # Stapel [Name, Zähler] der gerade laufenden Prüfungen


def zaehle_fall(n: int = 1) -> None:
    """Der laufenden Prüfung `n` angesehene Fälle gutschreiben (außerhalb einer Prüfung: nichts)."""
    if _LAUFEND:
        _LAUFEND[-1][1] += n


def mit_fallzahl(name: str, fn):
    """Hülle um eine Prüfung: legt je Aufruf die Fallzahl in `GESEHEN` ab.

    Die Rückgabe bleibt unverändert, die Prüfung bleibt also in `assert not …` wie in
    `r.check(…)` verwendbar. Verschachtelte Prüfungen zählen je für sich.
    """
    @functools.wraps(fn)
    def huelle(*args, **kwargs):
        _LAUFEND.append([name, 0])
        try:
            return fn(*args, **kwargs)
        finally:
            _, n = _LAUFEND.pop()
            GESEHEN.setdefault(name, []).append(n)
    huelle.__fallzahl__ = name
    return huelle
