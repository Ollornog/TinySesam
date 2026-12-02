# Aufruf zum Review

<a href="../docs/call-for-review.md">English</a> · <b>Deutsch</b>
<br /><br />

**Gesucht: ein unabhängiges Review von TinySesam.** TinySesam ist eine Authentifizierungs-Bibliothek für FastAPI, die
auch als Forward-Auth-Gateway vor anderen Anwendungen läuft. Andere Projekte vertrauen ihr ihre Haustür an. Jede
Prüfung bisher war die des Projekts selbst — drei Runden, ein Bedrohungsmodell mit einem Test hinter jedem Versprechen,
Fuzz-Ziele, Mutationsbelege — und genau das ist die Grenze: Geprüft haben die, die es gebaut haben. Die README sagt das
(„gehärtet, nicht unabhängig geprüft“), bis jemand von außen hingesehen hat.

Für ein bezahltes Audit gibt es kein Budget. Deshalb diese Bitte an die Community: Wer Authentifizierungs-Code,
OAuth-Server, Reverse-Proxy-Aufbauten oder Python-Webanwendungen prüft, hilft hier am meisten.

## Was anzusehen ist

Die Karte ist das [Review-Briefing](../docs/review-brief.md) (Englisch): der Umfang je Bereich mit seinem Einstieg im
Code, eine Probe-Installation (die Bibliothek in einer Python-Shell, der Quickstart mit und ohne Mandanten, die
Test-Identitätsanbieter), wie die Suiten und die Fuzz-Ziele laufen. Am Anfang steht das
[Bedrohungsmodell](../docs/threat-model.md) (Englisch): Ein Befund, der eines seiner Versprechen bricht oder ein
fehlendes Versprechen zeigt, ist das, wofür dieses Review da ist.

Niemand muss alles abdecken. Ein genauer Blick auf einen Bereich ist willkommen — ein paar gut belegte Befunde in der
Anmeldung sind mehr wert als ein Überfliegen des ganzen Baums.

## Was als Review zählt

Für die Akte des Projekts ([T-123](../backlog/T-123-independent-review-external-penetration-test-or-human.md)) ist ein
Review ein **schriftlicher Bericht**, der

- mindestens **Anmeldung und Step-up**, **das Gate und Forward-Auth** und **den OAuth-Autorisierungsserver** abdeckt
  (die erste, vierte und dritte Zeile der Umfangstabelle im Briefing) — mehr ist willkommen;
- die geprüfte Version oder den Commit nennt, die Methode (Code-Review, Black-Box-Test, beides) und den Zeitaufwand;
- jeden Befund mit den Schritten zum Nachstellen aufführt oder sagt, dass der Bereich gehalten hat und was versucht
  wurde.

Kleinere Beiträge sind ebenso willkommen und werden genauso genannt — ein einzelner Befund, das Review eines Bereichs,
eine Frage, die eine Lücke im Bedrohungsmodell zeigt. Allein ändern sie das Etikett der README nicht.

## Wie melden

- **Sicherheitsbefunde vertraulich**, nie in einem öffentlichen Issue: über GitHubs vertrauliche Schwachstellenmeldung
  oder per Mail, wie [SECURITY](SECURITY.de.md#schwachstellen-melden) es beschreibt — mit seinen Fristen
  (Eingangsbestätigung binnen 7 Tagen, erste Einschätzung binnen 14, ein behobenes Release oder eine Warnung binnen 90).
- **Der Bericht selbst**, sobald die Sicherheitsbefunde behoben sind oder es keine gibt: vertraulich auf demselben
  Weg, oder als Issue mit der Vorlage „Review report (non-security)“ für alles, was keine Schwachstelle ist
  (Härtungsideen, unklare Doku, Lücken in den Tests).

Jeder Befund wird ein `B-`-Eintrag in [`backlog/`](../backlog/) mit seiner Behebung und einem Test, der ohne sie
fehlschlägt, oder ein angenommenes Risiko mit Begründung. Der Bericht oder seine Zusammenfassung wird mit den
Behebungen veröffentlicht — mit deiner Zustimmung.

## Nennung

Mit deiner Zustimmung wird jede Prüferin und jeder Prüfer im CHANGELOG-Eintrag des Releases mit den Behebungen und in
der Liste unten genannt, mit Umfang und geprüfter Version. Wer lieber anonym bleibt, sagt es: Die Befunde werden dann
„einer unabhängigen Prüferin / einem unabhängigen Prüfer“ zugeschrieben.

## Prüferinnen und Prüfer

Noch niemand — die Liste wächst mit dem ersten Bericht ([englische Fassung](../docs/call-for-review.md#reviewers)).
