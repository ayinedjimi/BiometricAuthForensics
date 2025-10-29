# 🚀 BiometricAuthForensics


## 📋 Description

**BiometricAuthForensics** est un outil d'analyse forensique des authentifications **Windows Hello** par biométrie (empreintes digitales, reconnaissance faciale, iris).

Parse les **Event Logs biométriques**, énumère les **databases** et **templates** (métadonnées uniquement), analyse les **tentatives ratées**, et calcule les **taux d'échec** par utilisateur.

- --


## ✨ Fonctionnalités

### Analyse Event Logs

- **Canal** : `Microsoft-Windows-Biometrics/Operational`
- **Event IDs** :
  - **4104** : Enrollment réussi (inscription nouveau template)
  - **4105** : Identification réussie (authentification)
  - **4106** : Identification échouée (rejet biométrique)
- **Extraction métadonnées** :
  - Username
  - Type biométrie (empreinte/visage/iris)
  - Database ID
  - Timestamp
  - Success/Failure
  - Error codes

### Énumération Databases

- **WinBioEnumDatabases** : Liste databases biométriques système
- **Informations** :
  - Database GUID
  - Chemin fichier (.db)
  - Flags (secure, remote, etc.)
  - Type biométrique

### Statistiques Utilisateur

- **Comptage tentatives** : Total authentifications par utilisateur
- **Taux échec** : % tentatives échouées
- **Détection anomalies** : Utilisateurs avec taux échec élevé (> 20%)
- **Groupement** : Statistiques agrégées par user

### Interface Utilisateur

**ListView** avec colonnes :
- **Timestamp** : Date/heure événement
- **Utilisateur** : Username Windows
- **Type Biométrie** : Empreinte/Visage/Iris
- **Database ID** : ID base de données
- **Réussite** : Réussite/Échec
- **Taux Échec** : % échecs pour cet utilisateur
- **Notes** : Détails (enrollment/identification/erreur)

**Boutons** :
- **Analyser Événements** : Parse Event Log Biometrics
- **Lister Databases** : Énumère databases WinBio
- **Stats Utilisateur** : Affiche statistiques agrégées
- **Exporter CSV** : Export UTF-8 timeline

- --


## AVERTISSEMENTS

### Templates Biométriques

**IMPORTANT** : Cet outil **N'EXTRAIT PAS** les templates biométriques.

**Raisons** :
- **Vie privée** : Templates = données biométriques sensibles (RGPD)
- **Sécurité** : Templates chiffrés (TPM, DPAPI)
- **Légalité** : Extraction non autorisée = violation vie privée

**Extraction métadonnées uniquement** :
- Nombre de templates
- Database ID
- Timestamps enrollment
- **PAS** : Données biométriques brutes

### Usage Légal

Cet outil est destiné **EXCLUSIVEMENT** à :
- Analyse forensique post-incident
- Audit compliance (ISO 27001, RGPD)
- Investigation tentatives intrusion
- Recherche académique autorisée

**INTERDIT** :
- Extraction templates à des fins malveillantes
- Spoofing biométrique
- Contournement authentification

- --


## Compilation

### Prérequis
- **Visual Studio 2022** (Build Tools ou Community)
- **Windows SDK 10.0.17763+** (pour winbio.h)
- **Windows 10/11** avec Windows Hello activé

### Compilation Automatique
```cmd
go.bat
```

### Compilation Manuelle
```cmd
cl.exe /W4 /EHsc /std:c++17 /D_UNICODE /DUNICODE /O2 ^
    BiometricAuthForensics.cpp ^
    /Fe:BiometricAuthForensics.exe ^
    /link user32.lib advapi32.lib comctl32.lib wevtapi.lib winbio.lib ^
    /SUBSYSTEM:WINDOWS
```

**Bibliothèques requises** :
- `wevtapi.lib` : Windows Event Log API
- `winbio.lib` : Windows Biometric Framework
- `comctl32.lib` : ListView
- `advapi32.lib` : Security

- --


## 🚀 Utilisation

### Prérequis Runtime

- **Windows 10 1809+** ou **Windows 11**
- **Windows Hello** configuré (empreinte ou visage)
- **Privilèges administrateur** (pour Event Log)

### Lancement

```cmd
BiometricAuthForensics.exe
```

### Workflow

1. **Clic "Analyser Événements"**
   - Ouvre canal `Microsoft-Windows-Biometrics/Operational`
   - Query XPath pour Event ID 4104/4105/4106
   - Parse XML event data
   - Extrait username, type bio, database ID, status
   - Calcule taux échec par utilisateur
   - Affiche dans ListView

2. **Clic "Lister Databases"**
   - Appelle `WinBioEnumDatabases`
   - Liste databases système
   - Affiche GUID, path, flags

3. **Clic "Stats Utilisateur"**
   - Agrège événements par username
   - Compte succès/échecs
   - Calcule taux échec
   - Affiche MessageBox avec résumé

4. **Clic "Exporter CSV"**
   - Sauvegarde timeline
   - UTF-8 avec BOM
   - Séparateur point-virgule

- --


## Aspects Techniques

### Event IDs Windows Biometrics

#### 4104 - Biometric Enrollment

**Description** : Enregistrement nouveau template biométrique

**Structure** :
```xml
<Event>
  <System>
    <EventID>4104</EventID>
    <TimeCreated SystemTime="2025-10-20T08:00:00.000Z"/>
  </System>
  <UserData>
    <User>DOMAIN\jdoe</User>
    <DatabaseId>12345</DatabaseId>
    <TemplateType>Fingerprint</TemplateType>
  </UserData>
</Event>
```

**Signification** : Utilisateur a enregistré nouvelle empreinte/visage

#### 4105 - Biometric Identification Success

**Description** : Authentification biométrique réussie

**Structure** :
```xml
<Event>
  <System>
    <EventID>4105</EventID>
  </System>
  <UserData>
    <User>DOMAIN\jdoe</User>
    <DatabaseId>12345</DatabaseId>
    <MatchScore>0.95</MatchScore>
  </UserData>
</Event>
```

**Signification** : Utilisateur authentifié avec succès (empreinte/visage reconnu)

#### 4106 - Biometric Identification Failed

**Description** : Échec identification biométrique

**Structure** :
```xml
<Event>
  <System>
    <EventID>4106</EventID>
  </System>
  <UserData>
    <User>DOMAIN\jdoe</User>
    <DatabaseId>12345</DatabaseId>
    <RejectReason>NoMatch</RejectReason>
  </UserData>
</Event>
```

**Reasons** :
- `NoMatch` : Aucun template correspondant
- `QualityTooLow` : Image biométrique de mauvaise qualité
- `Timeout` : Timeout détection

**Signification** : Tentative authentification échouée (empreinte non reconnue)

### Windows Biometric Framework API

#### WinBioOpenSession

**Ouvre** session biométrique.

```cpp
WINBIO_SESSION_HANDLE session = 0;
HRESULT hr = WinBioOpenSession(
    WINBIO_TYPE_FINGERPRINT,  // Type: empreinte/visage/iris
    WINBIO_POOL_SYSTEM,       // Pool: system/private
    WINBIO_FLAG_DEFAULT,      // Flags
    nullptr,                  // Unit IDs (nullptr = tous)
    0,                        // Nombre unit IDs
    nullptr,                  // Database GUID (nullptr = défaut)
    &session                  // OUT: session handle
);
```

**Types** :
- `WINBIO_TYPE_FINGERPRINT` : 0x00000008 (empreinte digitale)
- `WINBIO_TYPE_FACIAL_FEATURES` : 0x00000010 (reconnaissance faciale)
- `WINBIO_TYPE_IRIS` : 0x00000020 (iris)
- `WINBIO_TYPE_VOICE` : 0x00000040 (voix)

**Pools** :
- `WINBIO_POOL_SYSTEM` : Base système (tous utilisateurs)
- `WINBIO_POOL_PRIVATE` : Base privée (utilisateur actuel)

#### WinBioEnumDatabases

**Énumère** databases biométriques.

```cpp
PWINBIO_STORAGE_SCHEMA schemas = nullptr;
SIZE_T schemaCount = 0;

HRESULT hr = WinBioEnumDatabases(
    WINBIO_TYPE_FINGERPRINT,  // Type biométrique
    &schemas,                 // OUT: tableau schemas
    &schemaCount              // OUT: nombre schemas
);

// Parcourir schemas
for (SIZE_T i = 0; i < schemaCount; i++) {
    GUID dbId = schemas[i].DatabaseId;
    WCHAR* path = schemas[i].FilePath;
    DWORD flags = schemas[i].Attributes;
}

WinBioFree(schemas);
```

**Structure WINBIO_STORAGE_SCHEMA** :
```cpp
typedef struct {
    WINBIO_BIOMETRIC_TYPE BiometricFactor;
    GUID DatabaseId;
    GUID DataFormat;
    DWORD Attributes;  // WINBIO_DATABASE_FLAG_*
    WCHAR FilePath[MAX_PATH + 1];
    WCHAR ConnectionString[MAX_PATH + 1];
} WINBIO_STORAGE_SCHEMA;
```

**Attributes (Flags)** :
- `WINBIO_DATABASE_FLAG_MASK` : 0xFFFF0000
- `WINBIO_DATABASE_FLAG_REMOTE` : 0x00010000 (database distante)
- `WINBIO_DATABASE_FLAG_REMOVABLE` : 0x00020000 (media amovible)

#### WinBioEnumEnrollments

**Énumère** enrollments (templates) d'un utilisateur.

```cpp
WINBIO_SESSION_HANDLE session = ...;
WINBIO_UNIT_ID unitId = 0;
WINBIO_IDENTITY identity;
identity.Type = WINBIO_ID_TYPE_SID;
// Copier SID utilisateur dans identity.Value.AccountSid

PWINBIO_BIOMETRIC_SUBTYPE subTypes = nullptr;
SIZE_T subTypeCount = 0;

HRESULT hr = WinBioEnumEnrollments(
    session,
    unitId,
    &identity,
    &subTypes,      // OUT: tableau sub-types (doigts, etc.)
    &subTypeCount   // OUT: nombre enrollments
);

// subTypeCount = nombre de templates (ex: 2 doigts enregistrés)

WinBioFree(subTypes);
```

**SubTypes** (empreintes) :
- `WINBIO_ANSI_381_POS_THUMB_RIGHT` : Pouce droit
- `WINBIO_ANSI_381_POS_INDEX_FINGER_RIGHT` : Index droit
- etc.

**Note** : Compte templates, **PAS** extraction données biométriques.

#### WinBioCloseSession

**Ferme** session.

```cpp
WinBioCloseSession(session);
```

### Stockage Templates

**Localisation** :
```
C:\Windows\System32\WinBioDatabase\
```

**Fichiers** :
- `{GUID}.db` : Database SQLite chiffrée
- `{GUID}.dat` : Templates biométriques (chiffrés TPM/DPAPI)

**Protection** :
- **Chiffrement TPM** : Templates liés hardware (non exportables)
- **DPAPI** : Chiffrement utilisateur
- **ACL SYSTEM** : Accès restreint

**Extraction** :
- **Impossible sans clés TPM** : Templates inaccessibles
- **Forensics** : Métadonnées uniquement (timestamps, counts)

- --


# 🚀 Vérifier service WbioSrvc

# 🚀 Démarrer si arrêté

# 🚀 Device Manager

# 🚀 PowerShell

## Logging

**Fichier** : `BiometricAuthForensics.log` (même répertoire)

**Format** :
```
[2025-10-20 17:10:10] === BiometricAuthForensics démarré ===
[2025-10-20 17:10:10] Ouverture Event Log Microsoft-Windows-Biometrics/Operational...
[2025-10-20 17:10:11] Parsing événements biométriques...
[2025-10-20 17:10:15] Parsing : 45 événements trouvés...
[2025-10-20 17:10:16] Analyse terminée : 45 événements biométriques
[2025-10-20 17:11:20] Database ID: {ABCD1234-...}
[2025-10-20 17:11:20] Path: C:\Windows\System32\WinBioDatabase\{...}.db
[2025-10-20 17:12:05] Export CSV réussi : C:\forensics\biometric.csv
[2025-10-20 17:13:00] === Session terminée ===
```

**Encodage** : UTF-8 avec BOM

- --


## Format CSV Export

**En-tête** :
```
Timestamp;Utilisateur;TypeBio;DatabaseID;Réussite;TauxÉchec;Notes
```

**Exemple** :
```csv
"2025-10-20 08:00:00";"CORP\jdoe";"Empreinte digitale";12345;Réussite;5.2%;"Identification réussie"
"2025-10-20 08:05:00";"CORP\jdoe";"Empreinte digitale";12345;Échec;5.2%;"Identification échouée"
"2025-10-20 08:06:00";"CORP\jdoe";"Empreinte digitale";12345;Réussite;5.2%;"Identification réussie"
"2025-10-20 09:00:00";"CORP\admin";"Reconnaissance faciale";12346;Réussite;0.0%;"Enrollment réussi"
"2025-10-20 10:00:00";"CORP\admin";"Reconnaissance faciale";12346;Réussite;0.0%;"Identification réussie"
```

- --


## Scénarios Forensics

### Détection Tentatives Brute-Force

**Indicateur** : Taux échec élevé (> 20%) pour un utilisateur

**Analyse** :
1. Filtrer événements Event ID 4106 (échecs)
2. Regrouper par username
3. Calculer taux échec
4. Alerter si > 20%

**Exemple** :
```
User: CORP\jdoe
Total tentatives: 50
Échecs: 15
Taux échec: 30% <- SUSPECT
```

**Causes légitimes** :
- Doigt mouillé/sale (faible qualité)
- Capteur défectueux
- Mauvais éclairage (visage)

**Causes suspectes** :
- Tentative accès non autorisé (doigt inconnu)
- Spoofing biométrique (photo, faux doigt)

### Audit Enrollments

**Processus** :
1. Lister databases (`WinBioEnumDatabases`)
2. Pour chaque user : compter templates (`WinBioEnumEnrollments`)
3. Vérifier conformité policy (ex: 2 doigts minimum)

**Détection anomalies** :
- Utilisateur sans templates (policy non appliquée)
- Trop de templates (> 10 doigts = suspect)

### Investigation Post-Incident

**Scénario** : Laptop volé, récupéré avec traces accès

**Actions** :
1. **Timeline biométrique** : Export tous événements
2. **Corrélation Event Log Security** : Event ID 4624 (logon)
3. **Vérifier echecs multiples** : Tentatives brute-force biométrique
4. **Comparer enrollments** : Nouveaux templates = compromise

**Timeline exemple** :
```
2025-10-15 22:00:00 - Dernier logon légitime (jdoe)
2025-10-16 03:00:00 - Échec identification (inconnu)
2025-10-16 03:01:00 - Échec identification (inconnu)
2025-10-16 03:02:00 - Échec identification (inconnu)
[...]
2025-10-16 03:30:00 - Enrollment nouveau template (suspect!)
2025-10-16 03:31:00 - Identification réussie (nouveau template)
```

**Conclusion** : Attaquant a enregistré nouveau template (bypass sécurité).

### Compliance RGPD

**Audit** : Vérifier respect vie privée

**Contrôles** :
1. **Retention logs** : Event Log < 90 jours (minimisation)
2. **Accès templates** : Logs accès `WinBioDatabase\` (Event ID 4663)
3. **Consentement** : Policy enrollment (GPO)
4. **Droit oubli** : Procédure suppression templates

- --


## Limitations

### Event Log Retention

- **Par défaut** : Log Biometrics ~15 MB (~30 jours)
- **Rotation** : Anciens événements supprimés
- **Recommandation** : Forward vers SIEM (Splunk/ELK)

### Templates Inaccessibles

- **Chiffrement TPM** : Templates non extractibles
- **DPAPI** : Clés liées utilisateur/machine
- **Métadonnées uniquement** : Comptage, timestamps

### Type Biométrique

Event Log ne contient **PAS** toujours le type exact (empreinte/visage).

**Workaround** :
- Inférer depuis database ID
- Parser XML UserData (field `TemplateType`)
- Fallback : "Empreinte digitale" (le plus courant)

### Scoring Match

Event ID 4105 peut contenir `MatchScore` (0.0 à 1.0).

**Interprétation** :
- `> 0.9` : Haute confiance (authentique)
- `0.7 - 0.9` : Confiance moyenne
- `< 0.7` : Faible confiance (rejet)

**Note** : Pas toujours présent dans tous événements.

- --


## 🔧 Dépannage

### Erreur "Canal Biometrics non trouvé"

**Cause** : Windows Hello non configuré

**Solution** :
```cmd
sc query WbioSrvc

sc start WbioSrvc
```

**Configuration Windows Hello** :
1. Paramètres > Comptes > Options de connexion
2. Windows Hello Empreinte digitale / Reconnaissance faciale
3. Configurer

### "Aucun événement biométrique trouvé"

**Causes** :
- Event Log vidé
- Aucun logon biométrique récent
- Audit désactivé

**Vérification** :
```cmd
wevtutil gl Microsoft-Windows-Biometrics/Operational
```

Doit afficher :
```
enabled: true
logFilePath: %SystemRoot%\System32\Winevt\Logs\Microsoft-Windows-Biometrics%4Operational.evtx
```

**Activation** :
```cmd
wevtutil sl Microsoft-Windows-Biometrics/Operational /e:true
```

### "Impossible d'ouvrir session WinBio"

**Cause** : Aucun capteur biométrique

**Vérification** :
```cmd
devmgmt.msc
```

Chercher : `Biometric Devices` (capteur empreinte/caméra IR)

**Test** :
```cmd
Get-WmiObject Win32_BiometricDevice
```

### "Aucune database trouvée"

**Cause** : Windows Hello non configuré (aucun enrollment)

**Vérification** :
```cmd
dir C:\Windows\System32\WinBioDatabase\
```

Doit contenir fichiers `.db` et `.dat`.

**Solution** : Configurer Windows Hello (enregistrer empreinte/visage).

- --


## Développements Futurs

### Améliorations

- **Match Score** : Extraction score confiance (Event ID 4105)
- **Timeline visuelle** : Graph tentatives échouées
- **Corrélation AD** : LDAP query `msDS-KeyCredentialLink` (Windows Hello for Business)
- **Export SIEM** : Format CEF/Syslog
- **Alerting** : Notification taux échec élevé

### Intégrations

- **SIEM Connector** : Forward vers Splunk/ELK
- **Threat Intel** : Corrélation IoC spoofing biométrique
- **Compliance** : Rapport RGPD automatique
- **AD Sync** : Comparaison enrollments local vs WHfB cloud

- --


## 🔗 Ressources

### Documentation Microsoft

- **Windows Biometric Framework** : MSDN Reference
- **Windows Hello for Business** : Deployment Guide
- **Event Log Reference** : Biometrics Operational Channel

### Standards

- **ISO/IEC 19794** : Biometric Data Interchange Formats
- **NIST SP 800-76** : Biometric Specifications for PIV
- **FIDO2** : Web Authentication Standard

### Outils Complémentaires

- **certutil** : `-scinfo` (smartcard/biometric devices)
- **Windows Hello Debugger** : OEM tools
- **BioSample** : Microsoft SDK samples

### Références Sécurité

- **NIST IR 8280** : Face Recognition Vendor Test
- **ANSSI** : Recommandations authentification biométrique
- **CNIL** : Guide biométrie et RGPD

### Papers

- **"Breaking Face Recognition"** : Adversarial attacks
- **"Fingerprint Spoofing"** : Fake fingerprint detection
- **"Windows Hello Security"** : TPM integration analysis

- --


## FAQ

### Templates extractibles ?

**NON**. Templates chiffrés TPM (hardware-bound).

**Métadonnées uniquement** : Comptage, timestamps, database ID.

### Différence Windows Hello vs Hello for Business ?

| Aspect | Windows Hello | Windows Hello for Business |
|--------|---------------|---------------------------|
| Scope | Local machine | Entreprise (AD/Azure AD) |
| Stockage | Local TPM | Azure AD + local |
| Certificats | Optionnel | Requis (PKI) |
| Gestion | Utilisateur | IT admin (GPO) |

**WHfB** : Intégration AD, certificats, gestion centralisée.

### Spoofing détectable ?

**Partiellement**.

**Indicateurs** :
- Taux échec soudain élevé (tentatives multiples)
- Match score faible (< 0.7)
- Event ID 4106 répété

**Limitations** :
- Spoofing sophistiqué (faux doigt 3D, deepfake) peut réussir
- Windows Hello intègre anti-spoofing (liveness detection) mais pas infaillible

**Recommandation** : MFA (biométrie + PIN/password).

### RGPD compliance ?

**Oui**, si précautions :

**Conformité** :
- **Minimisation** : Métadonnées uniquement (PAS templates)
- **Transparence** : Informer utilisateurs (logging biométrie)
- **Retention** : Limiter durée logs (30-90 jours)
- **Droit oubli** : Procédure suppression enrollments

**Cet outil** : Conforme (métadonnées forensics, pas extraction templates).

- --


## 📝 Changelog

### v1.0 (2025-10-20)
- Version initiale
- Parsing Event Log Biometrics (4104/4105/4106)
- Énumération databases WinBio
- Statistiques utilisateur (taux échec)
- Export CSV timeline
- Logging UTF-8
- Interface française
- Avertissements vie privée

- --


## 👤 Auteur

**WinToolsSuite Project**
Outil développé dans le cadre de la suite forensics Windows.

- --


## 📄 Licence

Usage libre pour analyse forensics/audit légitime.
Respecter RGPD et vie privée utilisateurs.

**AUCUNE GARANTIE FOURNIE - USAGE À VOS RISQUES.**

- --

**BiometricAuthForensics - Analyse Windows Hello Forensics (Métadonnées Uniquement)**


- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

---

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>