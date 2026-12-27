Wykrywanie obecności, sterowanie siecią, monitorowanie energii

- Wykrywanie obecności na podstawie połączenia WiFi smartfona lub ethernet
- Monitoruj i steruj swoją siecią (sieciami) wifi i podłączonymi urządzeniami
- Zablokuj WiFi dzieciom po kolacji
- Monitoruj zużycie energii przez urządzenia sieciowe, np. telewizor.

Zobacz i rejestruj:
- status połączenia internetowego, prędkość wysyłania/pobierania i błędy pakietów
- wykorzystanie procesora i pamięci routera
- status połączenia podłączonych urządzeń
- jakość WiFi (Sygnał, SNR, MCS, Szerokość kanału), przepustowość na urządzenie
- zużycie energii na urządzenie

Reaguj na:
- pojawienie się urządzenia online lub przejście w tryb offline (obecność)
- zmianę przepustowości urządzenia lub łącza wifi
- wykrycie nieznanego urządzenia łączącego się z siecią
- alarm, gdy połączenie internetowe zostanie przerwane
- zmianę prędkości wysyłania/pobierania danych z internetu

Wykonaj:
- wyślij WakeOnLan (WOL) na adres MAC
- zablokuj i zezwól na podłączone urządzenie według adresu MAC
- włącz i wyłącz WiFi dla gości
- zrestartuj router

Konfiguracja urządzenia routera w Homey:
Aplikacja jest przeznaczona dla routerów OpenWRT działających w trybie Routera. Możesz dodać routery OpenWRT skonfigurowane w trybie Punktu Dostępu (AP) dla lepszego/szybszego wykrywania urządzeń wifi w całym domu. Twój Homey powinien być podłączony wewnątrz części LAN routera, a nie z zewnątrz (WAN). Homey może zainstalować pakiety nlbwmon i etherwake do statystyk ruchu (prędkość wysyłania/pobierania), jeśli zezwolisz na to podczas dodawania routera lub w jego ustawieniach.

Wykrywanie obecności:
Po dodaniu routera do Homey możesz zacząć dodawać urządzenia mobilne lub stacjonarne, które chcesz śledzić pod kątem obecności.

Monitorowanie energii:
Po dodaniu routera do Homey możesz dodać dodatkowe urządzenia, które chcesz monitorować pod kątem zużycia energii, np. telewizor lub drukarkę. W zaawansowanych ustawieniach urządzenia wprowadź szacowane / średnie zużycie energii przez urządzenie, gdy jest WYŁĄCZONE lub WŁĄCZONE. Teraz, gdy włączysz telewizor, zobaczysz, że szacowana moc jest uwzględniona w zakładce Energia Homey. Jeśli urządzenie jest wykluczone z Energii, najpierw uwzględnij je w jego ustawieniach.

Obsługiwane routery:
Ta aplikacja została opracowana i przetestowana na routerach Netgear R7800 z nowszymi wersjami OpenWRT (22.03 i nowsze). Powinna być kompatybilna z większością routerów z oprogramowaniem OpenWRT 21.02 lub nowszym.