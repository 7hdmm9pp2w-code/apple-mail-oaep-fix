# apple-mail-oaep-fix

[![CI](https://github.com/7hdmm9pp2w-code/apple-mail-oaep-fix/actions/workflows/ci.yml/badge.svg)](https://github.com/7hdmm9pp2w-code/apple-mail-oaep-fix/actions/workflows/ci.yml)

[English](README.md) · **Deutsch**

`smime-rewrap` macht S/MIME-Mails wieder lesbar, die Apple Mail nicht
entschlüsseln kann: Mails, deren Schlüssel mit **RSAES-OAEP** transportiert
wird, wie sie zum Beispiel **SEPPmail**-Gateways verschicken. Das Tool
verpackt sie direkt im IMAP-Postfach um. Danach sind sie auf jedem Mac,
iPhone und iPad lesbar, der das Postfach nutzt. Die Mails bleiben auf dem
Server verschlüsselt, und die Signatur des Absenders bleibt gültig.

Außerdem packt es verschlüsselte Mails aus, die der Mailserver des
Absenders zusammen mit seinem Disclaimer in eine neue Mail gesteckt hat und
von denen Apple Mail deshalb nur den Disclaimer zeigt.

Eine einzelne Python-Datei (nur Standardbibliothek) plus OpenSSL 3. macOS.

## Einfach erklärt

Stellen Sie sich eine verschlüsselte E-Mail als verschlossene Kiste vor, in
der der Brief liegt. Der Schlüssel zur Kiste reist mit, in einem kleinen
versiegelten Umschlag, den nur Sie öffnen können. Das Programm des
Absenders kann diesen Umschlag auf zwei Arten versiegeln: auf eine ältere
Art, die jedes Mailprogramm versteht, und auf eine neuere, etwas robustere
Art. Apple Mail versteht nur die ältere.

Manche Absender verwenden ausschließlich die neuere Art, meist Unternehmen
mit einem zentralen Verschlüsselungs-Gateway. Apple Mail kommt dann nicht
an den Schlüssel, und die Mail bleibt zu. Das passiert, obwohl sie für Sie
bestimmt ist und Ihr Schlüssel passen würde.

`smime-rewrap` öffnet solche Mails einmal, auf Ihrem eigenen Mac. Es legt
den unveränderten Brief in eine neue verschlossene Kiste und versiegelt den
Schlüssel so, wie Apple Mail es versteht. Die neue Kopie kommt zurück ins
Postfach, weiterhin verschlüsselt. Das Original bleibt in einem eigenen
Ordner erhalten. Ab dann lässt sich die Mail auf Mac, iPhone und iPad ganz
normal lesen.

Ein zweiter, verwandter Fall: Die Mailserver mancher Unternehmen hängen an
jede ausgehende Mail einen rechtlichen Hinweis an, einen Disclaimer. Eine
verschlüsselte Mail lässt sich nicht verändern. Also steckt der Server die
ganze verschlossene Kiste in einen neuen, offenen Umschlag und schreibt den
Disclaimer darauf. Apple Mail zeigt Ihnen nur diesen Umschlag.
`smime-rewrap` nimmt die Kiste heraus und legt sie so ins Postfach, wie sie
verschickt wurde. Der Umschlag mit dem Disclaimer kommt in den eigenen
Ordner.

## Inhalt

- [Einfach erklärt](#einfach-erklärt)
- [Das Problem](#das-problem)
- [Funktionsweise](#funktionsweise)
- [Installation](#installation)
- [Deinstallation](#deinstallation)
- [Konfiguration](#konfiguration)
- [Sicherheit](#sicherheit)
- [Fehlersuche und FAQ](#fehlersuche-und-faq)
- [Bekannte Grenzen](#bekannte-grenzen)
- [Entwicklung](#entwicklung)

## Das Problem

Eine S/MIME-verschlüsselte Mail enthält den Inhalt, verschlüsselt mit einem
zufälligen Sitzungsschlüssel (meist AES). Dieser Sitzungsschlüssel ist
seinerseits für jeden Empfänger mit dessen Zertifikat verschlüsselt
(„Schlüsseltransport“). Dafür gibt es zwei RSA-Varianten:

- **RSA PKCS#1 v1.5**: die klassische, die jeder Client versteht.
- **RSAES-OAEP** (RFC 3560): die neuere, robustere.

Apple Mail auf macOS und iOS kann Mails nicht entschlüsseln, deren
Sitzungsschlüssel **nur** per RSAES-OAEP transportiert wird. Der Inhalt
selbst ist dabei ganz normales AES. Der passende private Schlüssel kann im
Schlüsselbund liegen, und Mail kann die Nachricht trotzdem nicht öffnen.

Häufigste Quelle in der Praxis ist das Verschlüsselungs-Gateway
**SEPPmail**. In seppmail.cloud heißt die Option *„Avoid RSA-OAEP for S/MIME
encryption“*. Sie ist ab Werk aus, OAEP ist also aktiv
([SEPPmail-Dokumentation](https://docs.seppmail.com/en/09_ht_encryption_applemail-smime-rsaes-oaep.html)).
Auch Outlook kann OAEP senden.

**Die eigentliche Lösung liegt beim Absender:** Er aktiviert die genannte
SEPPmail-Option oder die entsprechende Einstellung seiner Software. Wenn
sich der Absender darauf einlässt, brauchen Sie dieses Tool nicht. In der
Praxis stellen Absender das oft nicht um, auch nicht auf Nachfrage. Für
diesen Fall gibt es `smime-rewrap`.

### Betrifft Sie das?

Wählen Sie die Mail in Apple Mail aus und speichern Sie sie über
*Ablage › Sichern unter…* im Format *Rohdatenquelle*. Dann mit OpenSSL 3
aus Homebrew:

```bash
"$(brew --prefix openssl@3)/bin/openssl" cms -cmsout -print -inform SMIME -in message.eml | grep -A1 keyEncryptionAlgorithm
```

Steht dort `rsaesOaep (1.2.840.113549.1.1.7)` (typischerweise mit
SHA-256/MGF1-SHA-256), und gibt es für Ihr eigenes Zertifikat keinen
Eintrag mit `rsaEncryption`, dann betrifft Sie das Problem.

### Verschlüsselte Mail hinter einem Disclaimer

Manche Organisationen hängen per Serverregel an jede ausgehende Mail einen
Disclaimer an, zum Beispiel mit einer Disclaimer-Regel in Microsoft
Exchange. Eine verschlüsselte Mail lässt sich nicht verändern. Mit der
Ersatzaktion „Wrap“ (Umschließen) erzeugt der Server dann eine neue,
unverschlüsselte Mail. Sie hat denselben Absender, denselben Betreff und
dieselbe Message-ID, den Disclaimer als Text und das unveränderte,
verschlüsselte Original als angehängte Nachricht (`message/rfc822`). Apple
Mail zeigt nur den Disclaimer, der verschlüsselte Inhalt scheint zu fehlen.

`smime-rewrap` erkennt solche Hüllen und ersetzt sie durch das enthaltene
Original (siehe [Funktionsweise](#funktionsweise)). Auch hier liegt die
eigentliche Lösung beim Absender: Seine Disclaimer-Regel sollte
verschlüsselte Mails auslassen.

## Funktionsweise

`smime-rewrap` läuft als LaunchAgent alle 5 Minuten und arbeitet per IMAP
direkt im Postfach:

1. **Suchen:** In den konfigurierten Ordnern sucht es S/MIME-verschlüsselte
   Mails der letzten 30 Tage, die es noch nicht angesehen hat
   (IMAP-Keywords `$SmimeChecked` und `$SmimeFailed`).
2. **Prüfen:** Ein kleiner eingebauter DER/BER-Parser liest die
   Empfängerliste jeder Mail und gleicht sie mit Ihren Zertifikaten ab, über
   Seriennummer oder Subject Key Identifier.
3. **Entscheiden:** Ist die Mail nicht an Sie verschlüsselt, oder gibt es
   für Sie einen PKCS#1-v1.5-Eintrag, den Apple Mail lesen kann, wird sie
   nur als geprüft markiert.
4. **Entschlüsseln:** Gibt es für Sie nur OAEP-Einträge, wird die Mail lokal
   mit OpenSSL 3 entschlüsselt, in einem privaten temporären Verzeichnis.
   Die Passphrase des Schlüssels kommt aus dem macOS-Schlüsselbund.
5. **Neu verschlüsseln:** Die unveränderte innere Nachricht wird erneut an
   Ihr aktuelles Zertifikat verschlüsselt, mit PKCS#1-v1.5-Schlüsseltransport
   und AES-256-CBC.
6. **Gegenprobe:** Das neue Objekt muss einen PKCS#1-v1.5-Eintrag für Ihr
   Zertifikat enthalten und sich byte-genau zum selben Inhalt entschlüsseln
   lassen. Sonst bleibt alles unverändert.
7. **Kopie ablegen:** Die umverpackte Kopie kommt in denselben Ordner, mit
   den Original-Kopfzeilen, Markierungen und dem Original-Eingangsdatum.
   Dazu kommen eine Kopfzeile `X-Smime-Rewrap` und die Keywords
   `$SmimeRewrapped $SmimeChecked`.
8. **Original archivieren:** Das Original wird in den Archivordner
   `SMIME-Originals` verschoben. Gelöscht wird nichts. Schlägt ein Schritt
   fehl, bekommt die Mail `$SmimeFailed`, und eine macOS-Mitteilung
   erscheint. Ein neuer Versuch folgt erst, wenn Sie das Keyword mit
   `--retry-failed` entfernen.

Weil die innere Nachricht byte-genau erhalten bleibt, zeigt Apple Mail die
S/MIME-Signatur des Absenders weiterhin als gültig an.

**Disclaimer-Hüllen** werden im selben Lauf behandelt. Als Hülle gilt eine
Mail nur, wenn alles zutrifft:

- Sie ist `multipart/mixed`.
- Sie enthält außer genau einer angehängten Nachricht nur Text, den
  Disclaimer.
- Die angehängte Nachricht ist S/MIME-verschlüsselt, und zwar an eines
  Ihrer Zertifikate.
- Absender und Message-ID stimmen innen und außen überein.

Eine Mail, die jemand als Anhang weiterleitet, hat eine eigene Message-ID
und bleibt unangetastet.

Das enthaltene Original tritt dann an die Stelle der Hülle, mit deren
Markierungen und Eingangsdatum. Sein verschlüsselter Inhalt bleibt
unverändert. Nutzt es nur OAEP, wird es wie oben beschrieben umverpackt.
Sonst prüft smime-rewrap nur, dass Ihr Schlüssel es öffnet. Die Hülle samt
Disclaimer kommt in den Archivordner.

Damit nicht jede Mail mit Anhang heruntergeladen werden muss, fragt
smime-rewrap beim Server zuerst nur die Struktur der Mail ab
(`BODYSTRUCTURE`). In einer kleinen Statusdatei merkt es sich pro Ordner,
bis zu welcher Mail es schon nachgesehen hat. Mit `unwrap = no` lässt sich
das abschalten.

## Installation

### Voraussetzungen

- macOS (Schlüsselbund, launchd und Mitteilungen werden genutzt)
- Python 3.9 oder neuer; das `python3` der Xcode Command Line Tools genügt
- OpenSSL 3 aus Homebrew. Das mit macOS gelieferte LibreSSL kann kein OAEP.
- Ein App-Passwort Ihres Mailkontos mit IMAP-Zugriff
- Ihr privater S/MIME-Schlüssel und Ihr Zertifikat als PEM-Dateien auf dem
  Mac, auf dem das Tool läuft

### 1. OpenSSL 3 und smime-rewrap installieren

```bash
brew install openssl@3
```

Dann entweder mit pipx installieren, das einen Befehl `smime-rewrap`
bereitstellt:

```bash
pipx install git+https://github.com/7hdmm9pp2w-code/apple-mail-oaep-fix
```

oder nur die einzelne Datei laden und mit `python3 smime_rewrap.py …`
aufrufen:

```bash
mkdir -p ~/bin && curl -fsSL -o ~/bin/smime_rewrap.py https://raw.githubusercontent.com/7hdmm9pp2w-code/apple-mail-oaep-fix/v0.3.0/smime_rewrap.py
```

Die Beispiele unten verwenden `smime-rewrap`; mit der Einzeldatei steht dort
stattdessen `python3 ~/bin/smime_rewrap.py`.

### 2. S/MIME-Identität exportieren

Öffnen Sie in der *Schlüsselbundverwaltung* den Bereich *Meine
Zertifikate* und wählen Sie Ihre S/MIME-Identität aus, also das Zertifikat
mit seinem privaten Schlüssel. Wählen Sie *Ablage › Objekte exportieren…*,
dann das Format *Privater Informationsaustausch (.p12)*, und vergeben Sie
ein Export-Passwort. Erhalten Sie noch Mails, die an eine ältere Identität
verschlüsselt sind (etwa mit abgelaufenem Zertifikat), exportieren Sie
diese ebenfalls, jede in eine eigene `.p12`-Datei.

Halten Sie das App-Passwort Ihres Mailkontos bereit. Legen Sie es in den
Einstellungen Ihres Anbieters mit IMAP-Zugriff an.

### 3. Einrichtungsassistent starten

```bash
smime-rewrap --init
```

Der Assistent fragt nach IMAP-Server, Login-Name und Ordnern. Für jede
Identität fragt er nach der `.p12`-Datei oder nach vorhandenem PEM-Schlüssel
und Zertifikat. Danach:

- entpackt er Schlüssel und Zertifikat aus der `.p12` nach
  `~/.config/smime-rewrap/keys/<name>/`. Der Schlüssel wird dort mit einer
  neuen, von Ihnen gewählten Passphrase AES-256-verschlüsselt abgelegt.
  Export-Passwort und neue Passphrase gehen per Pipe an OpenSSL, nie über
  die Befehlszeile oder auf die Festplatte.
- schreibt er `~/.config/smime-rewrap/config.ini` (Rechte 0600).
- lässt er das macOS-Werkzeug `security` das IMAP-App-Passwort und die
  Passphrasen im Schlüsselbund speichern. Sie tippen sie direkt in
  `security` ein, die neue Passphrase also dort noch einmal.
- führt er den Selbsttest aus.

Anschließend können Sie die exportierten `.p12`-Dateien löschen; Ihre
Identitäten bleiben im Schlüsselbund. Wer lieber alles von Hand einrichtet,
findet die Schritte unter
[Manuelle Einrichtung](#manuelle-einrichtung-ohne---init).

### 4. Prüfen, ausprobieren, ausführen, installieren

```bash
smime-rewrap --selftest
```

Das prüft OpenSSL, jede Identität (Schlüssel lesbar, Schlüssel passt zum
Zertifikat, Ablaufdatum), die IMAP-Anmeldung, die Ordner und ob der Server
eigene Keywords erlaubt. `--init` hat ihn bereits einmal ausgeführt;
wiederholen Sie ihn nach jeder Änderung. Beheben Sie zuerst jede
`FAIL`-Zeile (siehe [Fehlersuche](#fehlersuche-und-faq)).

```bash
smime-rewrap --dry-run
```

Das zeigt, welche Mails umverpackt würden, und ändert nichts. Einmalig
weiter zurück oder in anderen Ordnern suchen:

```bash
smime-rewrap --dry-run --days 365 --folder INBOX --folder Archive
```

Dann einmal echt ausführen und zum Schluss den LaunchAgent installieren
(alle 5 Minuten):

```bash
smime-rewrap --run
```

```bash
smime-rewrap --install
```

Das Log steht in `~/Library/Logs/smime-rewrap.log`.

Eine einzelne gespeicherte Mail offline umverpacken, ohne IMAP:

```bash
smime-rewrap --file message.eml -o message-rewrapped.eml
```

### Manuelle Einrichtung (ohne `--init`)

Statt Schritt 3 können Sie alles auch von Hand erledigen.

#### a) Schlüssel und Zertifikat als PEM exportieren

Öffnen Sie in der *Schlüsselbundverwaltung* den Bereich *Meine Zertifikate*.
Wählen Sie Ihre S/MIME-Identität aus (das Zertifikat mit seinem privaten
Schlüssel) und exportieren Sie sie als `.p12`-Datei. Dann:

```bash
mkdir -p ~/.config/smime-rewrap/keys/current
chmod -R go= ~/.config/smime-rewrap
cd ~/.config/smime-rewrap/keys/current
OPENSSL="$(brew --prefix openssl@3)/bin/openssl"
"$OPENSSL" pkcs12 -in ~/Desktop/identity.p12 -clcerts -nokeys -out cert.pem
"$OPENSSL" pkcs12 -in ~/Desktop/identity.p12 -nocerts -out privatekey.pem
chmod 600 privatekey.pem
rm ~/Desktop/identity.p12
```

Der zweite `pkcs12`-Befehl fragt nach einer neuen Passphrase für
`privatekey.pem`. Merken Sie sie sich; sie kommt in Schritt c) in den
Schlüsselbund. Meldet OpenSSL einen nicht unterstützten Algorithmus,
ergänzen Sie bei beiden `pkcs12`-Befehlen `-legacy`.

Ältere Identitäten (etwa mit abgelaufenem Zertifikat) behalten Sie als
weitere `[identity:…]`-Abschnitte, solange noch Mails an sie verschlüsselt
eintreffen.

#### b) Konfiguration anlegen

```bash
curl -fsSL -o ~/.config/smime-rewrap/config.ini https://raw.githubusercontent.com/7hdmm9pp2w-code/apple-mail-oaep-fix/v0.3.0/examples/config.example.ini
open -e ~/.config/smime-rewrap/config.ini
```

Setzen Sie mindestens `[imap] host`, `user` und `folders` sowie die Pfade in
`[identity:current]`. Siehe [Konfiguration](#konfiguration).

**Schreiben Sie niemals Passwörter oder Passphrasen in die
Konfigurationsdatei.**

#### c) Geheimnisse im Schlüsselbund ablegen

Legen Sie in den Einstellungen Ihres Mailanbieters ein App-Passwort mit
IMAP-Zugriff an. Speichern Sie es im Schlüsselbund. Der Account (`-a`) muss
genau dem `[imap] user` aus der Konfiguration entsprechen:

```bash
security add-generic-password -U -a 'you@example.com' -s smime-rewrap-imap -T /usr/bin/security -w
```

Hat Ihr privater Schlüssel eine Passphrase, speichern Sie sie unter dem
`keychain_account` der Identität:

```bash
security add-generic-password -U -a smime-current -s smime-rewrap-key -T /usr/bin/security -w
```

Durch `-w` am Ende fragt `security` das Geheimnis ab, es landet also nicht
in der Shell-Historie. `-T /usr/bin/security` erlaubt dem Befehl
`security`, den Eintrag ohne Rückfrage zu lesen. Das braucht der
Hintergrunddienst.

## Deinstallation

```bash
smime-rewrap --uninstall
```

```bash
security delete-generic-password -s smime-rewrap-imap -a 'you@example.com'
```

```bash
security delete-generic-password -s smime-rewrap-key -a smime-current
```

```bash
pipx uninstall smime-rewrap
```

Löschen Sie zuletzt `~/.config/smime-rewrap` (darin liegen Ihre privaten
Schlüssel) und bei Bedarf die Logdatei. Die umverpackten Kopien bleiben im
Postfach lesbar, die Originale bleiben im Archivordner. Die IMAP-Keywords
sind harmlos und in Apple Mail unsichtbar.

Um ein einzelnes Umverpacken rückgängig zu machen, verschieben Sie das
Original aus dem Archivordner zurück und löschen die Kopie.

## Konfiguration

Die Konfiguration ist eine INI-Datei, standardmäßig
`~/.config/smime-rewrap/config.ini`, geschrieben von `smime-rewrap --init`
oder von Hand. Eine andere Datei wählen Sie mit
`--config DATEI` oder der Umgebungsvariable `SMIME_REWRAP_CONFIG`. Relative
Pfade gelten relativ zum Verzeichnis der Konfigurationsdatei. Ein
kommentiertes Beispiel liegt in
[`examples/config.example.ini`](examples/config.example.ini).

| Abschnitt | Option | Standard | Bedeutung |
|---|---|---|---|
| `[imap]` | `host` | (Pflicht) | IMAP-Server |
| | `port` | `993` | |
| | `ssl` | `yes` | TLS von Beginn an |
| | `user` | (Pflicht) | Login-Name; zugleich Schlüsselbund-Account des IMAP-Passworts |
| | `folders` | `INBOX` | zu durchsuchende Ordner, durch Kommas getrennt |
| | `archive_folder` | `SMIME-Originals` | Ziel für die Originale |
| | `lookback_days` | `30` | nur Mails der letzten N Tage |
| | `keychain_service` | `smime-rewrap-imap` | Schlüsselbund-Dienst des IMAP-Passworts |
| `[general]` | `rewrap_identity` | erste Identität | Identität, an die neu verschlüsselt wird |
| | `key_keychain_service` | `smime-rewrap-key` | Schlüsselbund-Dienst der Passphrasen |
| | `legacy_rewrap_headers` | (leer) | weitere Kennzeichnungs-Kopfzeilen einer früheren Einrichtung |
| | `unwrap` | `yes` | verschlüsselte Mails aus Disclaimer-Hüllen auspacken |
| | `openssl` | automatisch | Pfad zu OpenSSL 3 |
| | `log_file` | `~/Library/Logs/smime-rewrap.log` | |
| | `lock_file` | `~/Library/Caches/smime-rewrap.lock` | |
| | `state_file` | `~/Library/Caches/smime-rewrap.state.json` | welche Mails schon auf Hüllen geprüft sind; darf gelöscht werden |
| | `notify` | `yes` | macOS-Mitteilungen |
| `[launchd]` | `label` | `io.github.7hdmm9pp2w-code.smime-rewrap` | Label des LaunchAgent |
| | `interval` | `300` | Sekunden zwischen zwei Läufen |
| `[identity:NAME]` | `key` | (Pflicht) | privater Schlüssel, PEM |
| | `cert` | (Pflicht) | Zertifikat, PEM |
| | `keychain_account` | (leer) | Schlüsselbund-Account der Passphrase; leer bei Schlüsseln ohne Passphrase |

Wenn Sie von einer früheren, anders benannten Einrichtung umsteigen, können
Sie diese unverändert weiterverwenden. Tragen Sie bei `keychain_service`,
`key_keychain_service`, `keychain_account`, `archive_folder` und dem `label`
des LaunchAgent die bestehenden Namen ein. Die alte Kennzeichnungs-Kopfzeile
gehört nach `legacy_rewrap_headers`.

## Sicherheit

Bitte lesen Sie das, bevor Sie das Tool einsetzen.

- **Klartext bleibt lokal.** Entschlüsselt wird nur auf Ihrem Mac, in einem
  temporären Verzeichnis mit Rechten 0700, das direkt danach gelöscht wird.
  Nichts verlässt den Rechner außer dem neu verschlüsselten Objekt, das
  zurück ins Postfach geschrieben wird.
- **Die Kopie nutzt einen schwächeren Schlüsseltransport.** Die umverpackte
  Kopie verwendet RSA PKCS#1 v1.5, das ist schwächer als OAEP. Angriffe der
  Bleichenbacher-Klasse brauchen ein Entschlüsselungsorakel, also einen
  Dienst, der vom Angreifer gelieferte Nachrichten entschlüsselt und
  verrät, ob das Padding gültig war. Bei einer gespeicherten Kopie, die nur
  Ihr eigener Mailclient entschlüsselt, ist das praktische Risiko gering.
  Es bleibt aber eine bewusste Herabstufung zugunsten der Lesbarkeit.
- **Inhaltsverschlüsselung** der Kopie ist AES-256-CBC, gewählt für
  größtmögliche Kompatibilität. Das Original kann AES-GCM oder einen anderen
  Modus verwendet haben.
- **Das Original bleibt** unverändert im Archivordner erhalten.
- **DKIM:** Die DKIM-Signatur der Kopie ist nicht mehr gültig, weil sich
  der Body geändert hat. Der `Authentication-Results`-Header des Anbieters
  vom Zustellzeitpunkt bleibt erhalten. Die S/MIME-Signatur des Absenders
  in der Nachricht bleibt gültig.
- **Schlüssel und Geheimnisse:** Der private Schlüssel muss auf dem Mac
  liegen, auf dem das Tool läuft. Passphrasen und das IMAP-App-Passwort
  liegen im macOS-Schlüsselbund. Weil die Einträge `/usr/bin/security` das
  Lesen ohne Rückfrage erlauben, kann das auch jedes andere Programm, das
  unter Ihrem Benutzer läuft. Verwenden Sie ein eigenes App-Passwort, das
  Sie jederzeit widerrufen können.
- **Log und Mitteilungen** enthalten Absendernamen und Betreffzeilen
  (niemals Inhalte). Der Betreff einer S/MIME-Mail ist ohnehin nicht
  verschlüsselt.

## Fehlersuche und FAQ

Beginnen Sie mit `smime-rewrap --selftest`. Die typischen `FAIL`-Zeilen:

#### `OpenSSL 3 not found; the LibreSSL shipped with macOS cannot handle RSA-OAEP`

Führen Sie `brew install openssl@3` aus. Das Tool sucht zuerst an den
Homebrew- und MacPorts-Orten. Einen anderen Pfad setzen Sie mit
`[general] openssl`.

#### `IMAP login as … failed`

- **Falscher Benutzername:** Viele Anbieter erwarten den Login-Namen des
  Kontos (oft die Hauptadresse), keinen Alias.
- **App-Passwort ohne IMAP-Recht:** Bei manchen Anbietern lassen sich
  App-Passwörter auf bestimmte Protokolle beschränken.
- Das normale Kontopasswort funktioniert bei aktivierter
  Zwei-Faktor-Anmeldung meist nicht.

#### `IMAP password not found in the keychain (service …, account …)`

Der Schlüsselbund-Eintrag fehlt, oder sein Account entspricht nicht genau
`[imap] user`. Prüfen mit:

```bash
security find-generic-password -s smime-rewrap-imap -a 'you@example.com'
```

#### `private key not readable: no keychain item for service …, account …`

Der Schlüssel hat eine Passphrase, aber dafür gibt es keinen
Schlüsselbund-Eintrag. Legen Sie ihn mit dem `security`-Befehl aus der manuellen
Einrichtung an (Schritt c).

#### `private key not readable: key has a passphrase, but keychain_account is not set`

Ergänzen Sie `keychain_account = …` im Abschnitt `[identity:…]` und legen
Sie den Schlüsselbund-Eintrag an.

#### `private key not readable: wrong passphrase in keychain …?`

Speichern Sie die Passphrase erneut; `-U` überschreibt den Eintrag.

#### `private key does not match the certificate`

Schlüssel und Zertifikat gehören zu verschiedenen Identitäten. Exportieren
Sie beide erneut aus derselben `.p12`.

#### `folder … not found`

Verwenden Sie den Ordnernamen genau so, wie der Server ihn zeigt;
Unterordner brauchen oft `/` oder `.` als Trennzeichen. Ordnernamen mit
Umlauten und anderen Nicht-ASCII-Zeichen werden noch nicht unterstützt.

#### `server does not allow custom keywords`

`smime-rewrap` braucht IMAP-Keywords, um sich zu merken, was es schon
erledigt hat. Ohne sie würde es dieselben Mails bei jedem Lauf erneut
verarbeiten; solche Ordner werden deshalb übersprungen.

#### Eine Mail wurde mit `$SmimeFailed` markiert

Der Grund steht im Log. Nach der Behebung führen Sie
`smime-rewrap --retry-failed` aus. Der nächste Lauf versucht diese Mails
dann erneut.

#### Ich sehe die Mail doppelt in einem Thread

Kopie und archiviertes Original haben dieselbe Message-ID. Manche Clients
zeigen beide im selben Thread.

#### Wo ist der Disclaimer geblieben?

Packt smime-rewrap eine Disclaimer-Hülle aus, bleibt der Disclaimer mit der
Hülle im Archivordner. Im Posteingang liegt die Mail, die der Absender
geschrieben hat.

#### Funktioniert die Kopie auch in Outlook, Thunderbird und anderen?

Ja, sie ist eine gewöhnliche S/MIME-Mail, die jeder S/MIME-Client lesen
kann. Nötig ist das Tool aber nur für Apple Mail.

## Bekannte Grenzen

- Nur S/MIME auf oberster MIME-Ebene oder in einer Disclaimer-Hülle. Eine
  `.p7m`, die jemand als Anhang weiterleitet, wird nicht behandelt.
- Ordnernamen mit Nicht-ASCII-Zeichen (IMAP modified UTF-7) werden nicht
  unterstützt.
- AuthEnvelopedData (AES-GCM, RFC 5083) und KeyAgreeRecipientInfo (ECDH)
  werden nicht behandelt.
- Empfänger werden nur über Seriennummer oder Subject Key Identifier
  abgeglichen. Die Aussteller-Namen werden nicht verglichen. Das ist in der
  Praxis eindeutig, ließe sich aber ergänzen.
- Das Postfach wird alle 5 Minuten abgefragt (IMAP IDLE wäre möglich), und
  nur, solange der Mac wach ist.
- Kopie und archiviertes Original haben dieselbe Message-ID (siehe FAQ).
- Nur macOS (Schlüsselbund, launchd, Mitteilungen). Linux mit
  `secret-tool` und systemd-Timer wäre eine mögliche Erweiterung.

## Entwicklung

```bash
python3 tests/test_smime_rewrap.py -v
```

Die Tests erzeugen bei jedem Lauf eigene CA, Schlüssel, Zertifikate und
Mails; echte Daten werden weder verwendet noch gebraucht. Ist Dovecot
installiert (`apt-get install dovecot-imapd`), laufen zusätzlich die
vollständigen IMAP-Abläufe gegen eine temporäre Dovecot-Instanz, sonst
werden diese Tests übersprungen. Die CI läuft auf Ubuntu (Python 3.9 und
3.12, mit Dovecot) und macOS (Offline-Tests).

Nur für Tests ersetzt die Umgebungsvariable `SMIME_REWRAP_TEST_SECRETS`
(ein JSON-Objekt `{"dienst|account": "geheimnis"}`) den Schlüsselbund.
Verwenden Sie sie nicht für echte Geheimnisse.

## Lizenz

[MIT](LICENSE)
