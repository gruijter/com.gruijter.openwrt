Anwesenheitserkennung, Netzwerksteuerung, Energieüberwachung

- Anwesenheitserkennung basierend auf Smartphone-WLAN- oder Ethernet-Verbindung
- Überwachen und steuern Sie Ihr(e) WLAN-Netzwerk(e) und die verbundenen Geräte
- Blockieren Sie das WLAN Ihrer Kinder nach dem Abendessen
- Überwachen Sie den Energieverbrauch Ihrer Netzwerkgeräte, z. B. des Fernsehers

Sehen und protokollieren:
- Status der Internetverbindung, Upload-/Download-Geschwindigkeit und Paketfehler
- CPU- und Speicherauslastung des Routers
- Verbindungsstatus der angeschlossenen Geräte
- WLAN-Qualität (Signal, SNR, MCS, Kanalbreite), Bandbreite pro Gerät
- Energieverbrauch pro Gerät

Reagieren auf:
- Gerät kommt online oder geht offline (Anwesenheit)
- Änderung der Gerätebandbreite oder WLAN-Verbindung
- Erkennung eines unbekannten Geräts, das sich mit dem Netzwerk verbindet
- Alarm, wenn die Internetverbindung unterbrochen wird
- Änderung der Internet-Upload-/Download-Geschwindigkeit

Tun:
- Senden Sie WakeOnLan (WOL) an eine MAC-Adresse
- Blockieren und Zulassen eines angeschlossenen Geräts per MAC-Adresse
- Gast-WLAN aktivieren und deaktivieren
- Router neu starten


Einrichtung des Router-Geräts in Homey:
Die App ist für OpenWRT-Router gedacht, die im Router-Modus arbeiten. Sie können OpenWRT-Router hinzufügen, die im Access Point (AP)-Modus konfiguriert sind, um eine bessere/schnellere Erkennung von WLAN-Geräten in Ihrem Haus zu ermöglichen. Ihr Homey sollte im LAN-Teil des Routers angeschlossen sein, nicht von außen (WAN). Homey kann die Pakete nlbwmon und etherwake für Verkehrsstatistiken (Upload-/Download-Geschwindigkeit) installieren, wenn Sie dies beim Hinzufügen des Routers oder in dessen Einstellungen erlauben.

Anwesenheitserkennung:
Nachdem Sie Ihren Router zu Homey hinzugefügt haben, können Sie mobile oder feste Geräte hinzufügen, die Sie auf Anwesenheit überwachen möchten.

Energieüberwachung:
Nachdem Sie Ihren Router zu Homey hinzugefügt haben, können Sie weitere Geräte hinzufügen, deren Stromverbrauch Sie überwachen möchten, z. B. Ihren Fernseher oder Drucker. Geben Sie in den erweiterten Geräteeinstellungen den geschätzten / durchschnittlichen Stromverbrauch des Geräts ein, wenn es AUS oder EIN ist. Wenn Sie nun Ihren Fernseher einschalten, sehen Sie, dass der geschätzte Stromverbrauch im Homey Energie-Tab enthalten ist. Ist das Gerät von Energie ausgeschlossen, schließen Sie es zuerst in den Einstellungen ein.

Unterstützte Router:
Diese App wurde auf Netgear R7800 Routern mit aktuellen OpenWRT-Versionen (22.03 und neuer) entwickelt und getestet. Sie sollte mit den meisten Routern kompatibel sein, auf denen OpenWRT-Firmware 21.02 oder höher läuft.