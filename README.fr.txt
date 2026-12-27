Détection de présence, Contrôle réseau, Surveillance énergétique

- Détection de présence basée sur la connexion WiFi ou Ethernet du smartphone
- Surveillez et contrôlez votre/vos réseau(x) WiFi et ses appareils connectés
- Bloquez le WiFi de vos enfants après le dîner
- Surveillez la consommation d'énergie de vos appareils réseau, par ex. la TV

Voir et journaliser :
- statut de la connexion internet, vitesse de téléchargement/envoi et erreurs de paquets
- utilisation du CPU et de la mémoire du routeur
- statut de connexion des appareils connectés
- qualité WiFi (Signal, SNR, MCS, Largeur de canal), bande passante par appareil
- consommation d'énergie par appareil

Agir sur :
- appareil se connectant ou se déconnectant (présence)
- changement de bande passante ou de lien wifi d'un appareil
- détection d'un appareil inconnu se connectant au réseau
- alarme lorsque la connexion internet est coupée
- changement de vitesse de téléchargement/envoi internet

Faire :
- envoyer WakeOnLan (WOL) à une adresse MAC
- bloquer et autoriser un appareil connecté par adresse MAC
- activer et désactiver le WiFi invité
- redémarrer le routeur

Configuration du routeur dans Homey :
L'application est destinée aux routeurs OpenWRT fonctionnant en mode Routeur. Vous pouvez ajouter des routeurs OpenWRT configurés en mode Point d'Accès (AP) pour une meilleure/plus rapide détection des appareils wifi dans toute votre maison. Votre Homey doit être connecté à l'intérieur de la partie LAN du routeur, et non de l'extérieur (WAN). Homey peut installer les paquets nlbwmon et etherwake pour les statistiques de trafic (vitesse de téléchargement/envoi) si vous l'autorisez lors de l'ajout du routeur ou dans ses paramètres.

Détection de présence :
Après avoir ajouté votre routeur à Homey, vous pouvez commencer à ajouter les appareils mobiles ou fixes que vous souhaitez suivre pour la présence.

Surveillance énergétique :
Après avoir ajouté votre routeur à Homey, vous pouvez ajouter des appareils supplémentaires que vous souhaitez surveiller pour la consommation, par ex. votre TV ou imprimante. Dans les paramètres avancés de l'appareil, entrez la consommation électrique estimée / moyenne de l'appareil lorsqu'il est ÉTEINT ou ALLUMÉ. Maintenant, lorsque vous allumez votre TV, vous verrez que la puissance estimée est incluse dans l'onglet Énergie de Homey. Si l'appareil est exclu d'Énergie, incluez-le d'abord dans ses paramètres.

Routeurs supportés :
Cette application a été développée et testée sur des routeurs Netgear R7800 exécutant des versions récentes d'OpenWRT (22.03 et plus récentes). Elle devrait être compatible avec la plupart des routeurs exécutant le firmware OpenWRT 21.02 ou supérieur.