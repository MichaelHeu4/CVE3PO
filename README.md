# CVE3PO

[![Django](https://img.shields.io/badge/Framework-Django%205.2-092e20?logo=django)](https://www.djangoproject.com/)
[![Tailwind CSS](https://img.shields.io/badge/Design-Tailwind%20CSS-06b6d4?logo=tailwind-css)](https://tailwindcss.com/)
[![SQLite](https://img.shields.io/badge/Database-SQLite-003b57?logo=sqlite)](https://www.sqlite.org/)

**CVE3PO** ist eine kompakte Vulnerability-Management-Plattform für Infrastruktur, Software-Inventar und Supply-Chain-Risiken.

## Features

### CTI Inbox und Benachrichtigungsregeln

- Das CTI-Modul ruft konfigurierte öffentliche HTTPS-RSS-/Atom-Feeds regelmäßig ab. Heise Security Alerts und Security News sind voreingestellt. Unter „Modules → CTI Inbox“ können Admins das Modul sowie einzelne Feeds aktivieren, eigene Feeds hinzufügen und bearbeiten und einen Abruf manuell anstoßen. Deaktivieren des Moduls pausiert Abrufe und CTI-Benachrichtigungen; die gespeicherten Daten bleiben erhalten. Die Inbox speichert Titel, Feed-Anrisstext und den Link zum Originalartikel.
- Meldungen können ohne CVE vorliegen. Produktnamen und vorhandene CVE-Findings liefern Vorschläge für den Inventarabgleich; Produktnamen allein bestätigen keine Betroffenheit oder Version. Die Oberfläche erlaubt das Prüfen, Verwerfen und explizite Erstellen bzw. Verknüpfen eines Findings. Ein Wrike-Ticket wird ausschließlich über die vorhandene manuelle Ticketfunktion erstellt.
- Unter „Notification Rules“ können Admins Regeln für CTI-Inventartreffer, neue oder wieder eröffnete Findings, neu im KEV-Katalog gelistete CVEs und morgen fällige SLAs anlegen. Bedingungen umfassen Severity sowie kritische und internetexponierte Hosts; beide Hostbedingungen beziehen sich auf denselben Host. Severity gilt für Finding-Ereignisse, nicht für reine CTI-Meldungen.
- Ziel ist eine E-Mail-Adresse, eine Webhook-URL oder beides. E-Mail benötigt eine konfigurierte SMTP-Verbindung. Zustellstatus und Fehler stehen bei den Regeln; fehlgeschlagene Zustellungen werden bis zu fünfmal versucht. Webhook-Nachrichten enthalten eine stabile `delivery_id`, mit der Empfänger Wiederholungen erkennen können. Regeln greifen nur für neue Ereignisse; beim Deaktivieren oder Ändern werden ausstehende Zustellungen abgebrochen. Die älteren SLA-Erinnerungen funktionieren unabhängig davon und sollten bei Bedarf abgeschaltet werden, um Doppelbenachrichtigungen zu vermeiden.
- Der eingebaute Scheduler prüft aktive Feeds stündlich und Benachrichtigungen ungefähr alle fünf Minuten, solange die Anwendung läuft. Inventar-Vorschläge beruhen auf CVE-, Debian-Quellpaket- und exakten Produktnamen; ein Namens-Treffer allein bestätigt keine Betroffenheit.
- Die CTI-Detailansicht bewertet Debian-Pakete zusätzlich je Host anhand der Debian-Security-Tracker-Daten und der Debian-Versionsreihenfolge, einschließlich Epoch und Backport-Suffixen. Dafür benötigt sie eine CVE oder ein eindeutig zugeordnetes Debian-Advisory, ein identifiziertes Debian-Release sowie Quellpaket und Quellversion aus einem aktuellen CVE3PO-Agent-Snapshot. Andere Distributionen, ältere Agenten und fehlende oder über 48 Stunden alte Tracker-Daten bleiben „Unknown“. „At or above Debian fix“ ist ein Versionsvergleich, keine Garantie für den Zustand einer abweichenden Paketquelle. Findings und Tickets werden weiterhin nicht automatisch erstellt oder geschlossen.
- Debian-Advisory-IDs (DSA/DLA) werden mit den offiziellen Debian-Advisory-Listen abgeglichen, auch wenn der Feed keine CVEs nennt. Zugehörige CVEs und Fix-Versionen pro Release und Quellpaket werden automatisch ergänzt; bestehende CTI-Einträge werden nachträglich angereichert. Ein frischer, eindeutig passender Advisory-Eintrag kann auch direkt für die Host-Bewertung verwendet werden. Fehlende Quellpaketdaten oder veraltete Quelldaten bleiben „Unknown“.
- Der Tracker-Snapshot wird bei aktivem CTI-Modul und vorhandenen Debian-Agent-Paketdaten in der Regel täglich sowie bei neuen Quellpaketen abgerufen. Die komprimierte Übertragung ist deutlich kleiner als der entpackte Datenbestand; der Import verarbeitet sie als Stream und speichert nur die für das Inventar relevanten Quellpakete. Nach einem Update muss der Agent neu gebaut und auf den Hosts aktualisiert werden; das Docker-Image baut den Agent beim Image-Build. Ein bereits vorhandenes lokales Agent-Binary wird nicht automatisch aktualisiert.

### Scanner & Imports
- Nmap
- Nuclei
- OpenVAS
- Semgrep (SAST)
- OSV + NVD Enrichment
- CycloneDX / Syft (SBOM JSON)
- Wazuh Webhook Feed
- Shodan Port-/Exposure-Lookup

### Asset- & Vulnerability-Management
- Host-/Port-/Software-Inventar
- Vulnerability-Lifecycle (Open, In Progress, Fixed, Risk Accepted, False Positive)
- Severity- und Suchfilter in den wichtigsten Ansichten
- Scan-Diff zwischen Scans gleichen Typs
- Manuelle Vulnerability-Erfassung + CVE-Enrichment
- Host-Metadaten inkl. Criticality und Exposed-Flag

### Automatisierung & Module
- CVE3PO Agent API (Snapshot-Sync für Software-Inventar)
- Auto Enrichment (wiederkehrender Scheduler: OSV/NVD/KEV/EPSS + optional Shodan)
- Shodan Modul (Port-Discovery, automatisches Setzen von Internet Exposure)
- AI Triage (OpenRouter oder Azure)
- Wrike Integration
- Email Reporting (PDF Report Versand)
- Passwort-Reset Flows

### Reporting & Dashboard
- KPI Dashboard (u. a. Remediation/Exposure/SLA)
- KI Dashboard
- PDF Export

### Workflows und Datenqualität

- Laufende KI-Triage-Jobs lassen sich im AI Dashboard abbrechen. Bereits laufende externe Anfragen können noch zurückkehren; danach werden keine weiteren Prüfschritte für den Lauf gestartet. Die Vulnerability-Liste zeigt das vorhandene KI-Triage-Ergebnis oder „Not triaged“ pro Finding.
- Im AI Dashboard beziehen sich die laufend aktualisierten Zähler auf aktive Findings; behobene Findings, False Positives und Risikoakzeptanzen sind ausgeschlossen. Ein Triage-Lauf zählt dagegen nur die bei seinem Start ausgewählten Findings, darunter auch bereits bewertete Findings zur erneuten Prüfung. Die angezeigte Finding-Liste wird beim Neuladen aktualisiert.

- Im Wazuh-Modul können Staff-Nutzer die HTTPS-API-Adresse, den API-Benutzernamen und das Passwort konfigurieren und Port- und Prozess-Snapshots für alle zugeordneten Hosts abrufen. Das Passwort bleibt beim Speichern eines leeren Passwortfeldes erhalten und wird wie andere Modulzugangsdaten in der Anwendungsdatenbank gespeichert. Solange keine Werte im Modul gespeichert sind, dienen die bisherigen Umgebungsvariablen `WAZUH_CONTEXT_API_URL`, `WAZUH_CONTEXT_API_USER` und `WAZUH_CONTEXT_API_PASSWORD` als Fallback; für den Wechsel zur Modulkonfiguration muss das Passwort erneut eingegeben werden. Bei aktivem Auto Enrichment läuft der Abruf auch beim Enrichment mit. Die Zuordnung verwendet eine eindeutige registrierte Host-IP oder bei Wazuh-Agenten ohne feste IP einen eindeutigen, exakt passenden Hostnamen; nicht zuordenbare oder mehrdeutige Hosts und Fehler stehen im Laufstatus. Ein exakter Prozess-/Softwarename ergibt einen gekennzeichneten Zuordnungsvorschlag; ein fehlender Eintrag beweist keine Nichtnutzung. Die Beobachtungen stehen unter Ports sowie auf Host-, Software- und Finding-Seiten. Der API-Benutzer benötigt lesenden Zugriff auf Agentenliste und Syscollector. Bei aktivierter Zertifikatsprüfung muss das TLS-Zertifikat vertrauenswürdig sein. Prozessargumente werden nicht gespeichert.
- Die Zertifikatsprüfung der Wazuh-API ist standardmäßig aktiviert und kann im Modul über „Verify TLS certificate“ ausgeschaltet werden. Ohne Prüfung wird das Serverzertifikat nicht validiert.
- Die Wazuh-Ansichten unter „Ports“ und „Host → Infrastructure“ trennen lauschende Ports, Verbindungen, UDP-Sockets ohne Status und nicht zuordenbare Zustände. Prozessnamen und bekannte Zuordnungen wie `sshd` zu `openssh-server` liefern nachvollziehbare, ungeprüfte Softwarehinweise. Docker-Proxys werden als solche gekennzeichnet; die Anwendung im Container bleibt unbekannt. Ein eindeutiger ausführbarer Pfad aus Wazuh wird nur ohne Prozessargumente gespeichert. Diese Angaben bestätigen keinen Paketbesitz. Bereits gespeicherte Snapshots werden bei der Anzeige neu zugeordnet; zusätzliche Pfade sind erst nach einem erneuten Wazuh-Abruf verfügbar.

- In der Vulnerability-Detailansicht können Verantwortliche, Team, Fälligkeit, Behebungs- und Verifikationsnachweise gepflegt werden. Kritische und hohe neue Findings erhalten standardmäßig eine Fälligkeit nach den konfigurierten SLA-Tagen; sie kann angepasst werden.
- Die Vulnerability-Liste bietet Arbeitsfilter für eigene, überfällige und bald fällige Findings sowie zur Prüfung anstehende Ausnahmen. „Verification Pending“ steht auch auf dem Kanban-Board zur Verfügung.
- Wenn ein aktualisierter Agent eine zuvor inventarisierte dpkg- oder RPM-Installation in zwei aufeinanderfolgenden vollständigen Snapshots derselben Quelle nicht mehr meldet, wird diese Installation vom Host getrennt. Hostbezogene Findings werden geschlossen; softwarebezogene Findings bleiben offen, solange dieselbe Installation auf einem anderen Host vorhanden ist. Ursache und Nachweis stehen im Audit-Trail. Ältere Agenten und andere Paketquellen liefern vorerst keine ausreichende Vollständigkeitsbestätigung und schließen keine Findings automatisch. Das neue Agent-Binary muss gebaut und auf den Hosts aktualisiert werden.
- Die Aufbewahrungsfrist für solche geschlossenen Findings ist unter „Users → Inventory finding retention“ einstellbar (Standard 90 Tage). Danach werden sie täglich gelöscht, sofern die jeweilige Installation weiterhin fehlt. Das allgemeine Modul „Auto Delete Fixed“ verändert diese Frist nicht. Manuelles Löschen von Software schließt Findings nicht automatisch.
- In der CTI-Detailansicht sind bereits behobene Findings standardmäßig ausgeblendet; über „Behobene anzeigen“ lassen sie sich anzeigen. Advisory-CVEs bleiben sichtbar.
- Die Asset-Bewertungen in der CTI-Detailansicht sind nach Host oder Paketversion gruppierbar. Suche, Statusfilter, Sortierung und seitenweise Anzeige berücksichtigen den vollständigen Bestand; die Host-Zähler zeigen jeweils die Gesamtzahl vor Anwendung der Suche. Ein Host mit unterschiedlichen Paketbewertungen erhält den dringendsten Status.
- Für Risikoakzeptanz und False Positives kann ein Prüf-/Ablaufdatum gesetzt werden. Unveränderte erneute Meldungen behalten die Entscheidung; nach Ablauf öffnet der Scheduler das Finding wieder. Ohne Datum läuft eine Ausnahme nicht automatisch ab.
- „Coverage“ zeigt Agent-Kontakte ab Installation dieser Version, fehlende Softwareversionen und verfügbare Informationen über Scan- und Feed-Läufe. Ein fehlender Agent-Kontakt bedeutet nicht zwingend, dass ein Host einen Agent benötigt.
- Die Detailansicht zeigt lokal gespeicherte KEV-/EPSS-Daten. EPSS-Werte werden bei einem Feed-Lauf nach einem Tag erneuert; die Coverage-Seite zeigt KEV-/EPSS-Läufe und Importfehler.
- Neue Quellen mit derselben CVE und exakt derselben Softwareversion, demselben Host und Port werden nur bei einem eindeutigen offenen Treffer automatisch zusammengeführt. Andere identische Ziele können nach Prüfung manuell zusammengeführt werden; widersprüchliche Status, Bearbeitungsdaten und doppelte Quellen verhindern die Zusammenführung. Beobachtungen und Audit-Ereignisse bleiben erhalten.
- Findings, die nach erfolgreicher Feed-Abfrage nicht mehr gemeldet werden, gehen in die Verifikation; eine ausbleibende Meldung allein ist kein Beleg für eine Behebung. Bei mehreren Quellen wird nicht automatisch geschlossen.
- Unter „Users“ können tägliche E-Mail-Erinnerungen und eine Eskalation an zusätzliche Empfänger aktiviert werden. Dafür müssen SMTP und die E-Mail-Adresse der zuständigen Person konfiguriert sein; die Funktion ist standardmäßig aus.

Nach einem Update müssen die Django-Migrationen ausgeführt werden (`python manage.py migrate`); beim Container-Start geschieht dies automatisch.

## Betrieb mit GHCR Image

Image:
```bash
docker pull ghcr.io/michaelheu4/cve3po:latest
```

### Variante 1: Docker Run
```bash
docker run -d \
  --name cve3po \
  -p 8000:8000 \
  -e DJANGO_SECRET_KEY='change-me' \
  -e DEBUG='False' \
  -e DJANGO_ALLOWED_HOSTS='localhost 127.0.0.1' \
  -e CSRF_TRUSTED_ORIGINS='http://localhost:8000' \
  -e DISABLE_REGISTER='False' \
  -e DATABASE_PATH='/app/data/db.sqlite3' \
  -v cve3po-data:/app/data \
  -v cve3po-media:/app/media \
  ghcr.io/michaelheu4/cve3po:latest
```

### Variante 2: Docker Compose
```yaml
services:
  cve3po:
    image: ghcr.io/michaelheu4/cve3po:latest
    container_name: cve3po
    ports:
      - "8000:8000"
    environment:
      DJANGO_SECRET_KEY: ${DJANGO_SECRET_KEY}
      DEBUG: ${DEBUG:-False}
      DJANGO_ALLOWED_HOSTS: ${DJANGO_ALLOWED_HOSTS:-localhost 127.0.0.1}
      CSRF_TRUSTED_ORIGINS: ${CSRF_TRUSTED_ORIGINS:-http://localhost:8000}
      DISABLE_REGISTER: ${DISABLE_REGISTER:-False}
      DATABASE_PATH: /app/data/db.sqlite3
    volumes:
      - cve3po-data:/app/data
      - cve3po-media:/app/media

volumes:
  cve3po-data:
  cve3po-media:
```

Start:
```bash
docker compose up -d
```

## Erste Inbetriebnahme

1. Anwendung öffnen: `http://localhost:8000`
2. Account erstellen über `/register` (falls `DISABLE_REGISTER=False`)
3. Optional Module unter `/modules` aktivieren (Agent, Wazuh, AI, Email, Wrike, Auto Enrichment, Shodan)

### Auto Enrichment & Shodan

- **Auto Enrichment**: Unter `/modules` aktivieren und ein Intervall (Stunden, Default 24) setzen. Ein interner Scheduler prüft dann wiederkehrend das gesamte Software-Inventar gegen OSV/NVD und aktualisiert CISA KEV + EPSS, damit neue CVEs automatisch erkannt werden. Mit „Run Enrichment Now" lässt sich ein Lauf sofort anstoßen. Alternativ extern per Cron: `python manage.py enrich_feeds`.
- **Shodan**: Modul aktivieren und den Shodan API Key hinterlegen. „Scan All Hosts Now" prüft alle Hosts, auf der Host-Detailseite gibt es „Fetch ports from Shodan" pro Host. Wird ein Host bei Shodan gefunden, werden dessen Ports importiert und `Internet Exposure` automatisch auf True gesetzt. Bei aktivem Shodan-Modul läuft der Shodan-Refresh auch im Auto-Enrichment-Task mit.

Hinweis: Beim Container-Start werden Migrationen automatisch ausgeführt.

## Optionale Konfiguration

- `NVD_API_KEY`: Höhere Limits bei NVD Enrichment
- SMTP für Passwort-Reset / Email Reporting:
  - `EMAIL_BACKEND`
  - `EMAIL_HOST`
  - `EMAIL_PORT`
  - `EMAIL_HOST_USER`
  - `EMAIL_HOST_PASSWORD`
  - `EMAIL_USE_TLS`
  - `DEFAULT_FROM_EMAIL`

## Agent Artefakte

Wenn das Agent-Modul aktiv ist, sind die Agent-Dateien verfügbar unter:
- `/agent/latest/install.sh`
- `/agent/latest/cve3po-agent-linux-amd64`
- `/agent/latest/cve3po-agent-linux-amd64.sha256`
- `/agent/latest/cve3po-agent-windows-amd64.exe`
- `/agent/latest/cve3po-agent-windows-amd64.exe.sha256`
- `/agent/latest/agent.env.example`

Das Docker-Image baut beide Agenten beim Image-Build. Die Agent-Installationsseite in der Anwendung enthält die Installationsschritte für Linux und Windows.
