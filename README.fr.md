# Java4Shell Check, un original OVIA

## OVIA Inc Studio Lab

OVIA est un studio et un laboratoire qui conçoit, construit et exploite la technologie pour tout le monde, dans tout domaine : des systèmes qui répondent, apprennent, créent, immergent, sécurisent et durent, le tout géré de bout en bout.

Ce dépôt contient le vérificateur d'exposition Java4Shell, construit par OVIA à partir de la veille CVE : un vérificateur local et hors ligne pour CVE-2026-114938 qui répond à une seule question, pour une machine ou une ligne d'inventaire, à savoir si le chemin Base64 vulnérable d'OpenJDK peut être atteint à cet endroit. Le vérificateur s'exécute sur le parc de l'opérateur, ne fait aucun appel réseau, et rien de ce qui lui est fourni ne quitte la machine.

Ce vérificateur est la porte d'entrée gratuite. La couverture de parc sous licence, avec des versions mises à jour et un triage sur un parc complet, est la couche payante qui se trouve derrière.

## Histoire

CVE-2026-114938 a été divulguée le 17 novembre 2026 : un débordement de tas dans le décodeur Base64 d'OpenJDK HotSpot, présent uniquement là où un processeur x86-64 expose ensemble AVX-512F, AVX-512BW, AVX-512VBMI et BMI2, de sorte que le code applicatif autour du décodeur peut être entièrement correct pendant que l'environnement d'exécution en dessous reste exposé. La veille CVE nocturne a vérifié et classé la divulgation, et le vérificateur a été construit le 19 novembre 2026 comme le premier outil de la flotte de vérificateurs OVIA : une exposition établie à partir des faits fournis par l'opérateur, les deux scores publiés restant au dossier là où les sources de notation divergent.

# Vérificateur d'exposition Java4Shell, CVE-2026-114938

Un vérificateur local et hors ligne pour CVE-2026-114938, surnommée Java4Shell.
Le vérificateur répond à une seule question, pour une machine ou pour une ligne
d'inventaire de serveurs : le chemin Base64 vulnérable peut-il être atteint à
cet endroit ?

Aucun accès réseau n'a lieu pendant une vérification. Aucune donnée ne quitte
la machine. Le script utilise uniquement la bibliothèque standard de Python 3
et s'exécute sous Linux et, en mode manuel, sous Windows.

## La vulnérabilité en bref

CVE-2026-114938, divulguée le 17 novembre 2026, est un débordement de tas dans
le décodeur Base64 d'OpenJDK HotSpot. Le code défectueux est une routine de
décodage optimisée émise uniquement pour les processeurs x86-64 qui exposent
quatre caractéristiques ensemble : AVX-512F, AVX-512BW, AVX-512VBMI et BMI2.
Une valeur Base64 courte et mal formée peut corrompre la mémoire d'un service
Java en cours d'exécution, et le code applicatif autour du décodeur peut être
entièrement correct pendant que l'environnement d'exécution en dessous reste
exposé.

Les sources de notation divergent, et les deux scores restent au dossier :
Calif, le cabinet de recherche à l'origine de la divulgation, attribue à la
CVE un score CVSS 4.0 de **9.2** ; Oracle lui attribue un score CVSS 3.1 de
**8.1**.

Une exécution de code à distance pré-authentification démontrée, contre des
installations par défaut, couvre Keycloak, Jira, Confluence, JFrog
Artifactory, Jenkins et PingFederate.

État au 18 novembre 2026 : aucune exploitation dans la nature au dossier, et
aucune inscription au catalogue CISA Known Exploited Vulnerabilities. Les
rapports du vérificateur ne prétendent jamais le contraire.

## Utilisation

Vérification locale, tous les environnements d'exécution Java que le
vérificateur peut trouver, plus les indicateurs de processeur locaux sous
Linux :

```bash
python3 java4shell_check.py
```

Vérification manuelle, une ligne d'inventaire fournie, pour un serveur distant
ou une ligne de tableur :

```bash
python3 java4shell_check.py --input "version=17.0.21.0.3; arch=x86_64; flags=avx512f,avx512bw,avx512vbmi,bmi2"
```

Vérification manuelle, options séparées :

```bash
python3 java4shell_check.py --input 17.0.10 --arch x86_64 --cpu-flags "avx512f avx512bw avx512vbmi bmi2"
```

Sortie lisible par machine, plus un chemin Java supplémentaire en mode local :

```bash
python3 java4shell_check.py --json
python3 java4shell_check.py --java-path /opt/jdk/bin/java
```

Code de sortie : `1` quand un environnement d'exécution vérifié renvoie
EXPOSED, sinon `0`.

Détails du mode local :

- La détection Java utilise le `java` trouvé sur le PATH et tout environnement
  d'exécution sous `JAVA_HOME`, analyse la sortie de `java -version`, et
  vérifie chaque environnement distinct trouvé.
- Les indicateurs de processeur proviennent de `/proc/cpuinfo` sous Linux.
  Windows et macOS n'exposent aucune voie de bibliothèque standard vers les
  quatre indicateurs AVX, donc le mode local sur ces systèmes renvoie
  UNKNOWN-NEEDS-MANUAL-CHECK pour une version affectée jusqu'à ce que les
  indicateurs arrivent par `--cpu-flags` ou `--input`.
- Le mode manuel ne touche jamais la machine locale : la version,
  l'architecture et les indicateurs proviennent tous de la ligne fournie.

## Logique

Versions affectées encodées dans le vérificateur :

- OpenJDK 17.0.6 et versions ultérieures de la ligne 17, jusqu'à la version
  corrigée
- Versions Oracle Java SE 8u511b33-perf, 17.0.21.0.3, 21.0.13.0.3,
  25.0.5.0.3, 27.0.1.0.3, plus les versions pré-correctif correspondantes des
  lignes 21, 25 et 27

Versions corrigées encodées dans le vérificateur :

- Versions Oracle se terminant par .1 pour la ligne de correctif de novembre
  2026 : 17.0.21.1, 21.0.13.1, 25.0.5.1, 27.0.1.1
- Oracle Java 8 version 8u513

Processeurs vulnérables : x86-64 avec AVX-512F + AVX-512BW + AVX-512VBMI +
BMI2, Intel Xeon à partir d'Ice Lake, Sapphire Rapids, Emerald Rapids et
Granite Rapids, et AMD EPYC / Ryzen à partir de Zen 4. Les processeurs ARM64
et les processeurs x86-64 sans AVX-512VBMI ne sont pas affectés par ce chemin.

| Classe de version Java | État du processeur | Verdict |
|---|---|---|
| Version corrigée (ligne .1, ou 8u513) | Quelconque | PATCHED |
| Version affectée | x86-64, les quatre caractéristiques requises présentes | EXPOSED |
| Version affectée | x86-64, une caractéristique requise manquante | NOT EXPOSED VIA THIS PATH |
| Version affectée | ARM64 | NOT EXPOSED VIA THIS PATH |
| Version hors des versions affectées | Quelconque | NOT EXPOSED VIA THIS PATH |
| Version affectée | Indicateurs ou architecture jamais mesurés | UNKNOWN-NEEDS-MANUAL-CHECK |
| Version hors des faits encodés, ou non analysable | Quelconque | UNKNOWN-NEEDS-MANUAL-CHECK |

Les versions postérieures à la version corrigée dans une ligne encodée
renvoient aussi UNKNOWN-NEEDS-MANUAL-CHECK : un correctif de distributeur s'y
trouve vraisemblablement, et la preuve appartient à l'avis du distributeur
plutôt qu'à une supposition.

Correction jointe à chaque verdict :

- **EXPOSED** : passer à une version corrigée (Oracle 17.0.21.1, 21.0.13.1,
  25.0.5.1, 27.0.1.1 ou 8u513, ou la version corrigée du distributeur
  utilisé), redémarrer chaque service affecté, et relancer le vérificateur.
  Quand le correctif doit attendre, ajouter `-XX:-UseBASE64Intrinsics` aux
  options JVM de chaque service affecté et redémarrer chaque service, à titre
  de mesure provisoire uniquement.
- **PATCHED** : aucune action requise pour CVE-2026-114938 ; garder l'avis du
  distributeur au dossier et rester sur le cycle de correctifs normal.
- **NOT EXPOSED VIA THIS PATH** : aucune action urgente pour le chemin AVX-512
  VBMI ; appliquer quand même le correctif Java du fournisseur au cycle
  normal, parce que le verdict ne couvre que le chemin processeur de
  CVE-2026-114938.
- **UNKNOWN-NEEDS-MANUAL-CHECK** : confirmer la version Java exacte par
  rapport au Critical Patch Update Oracle de novembre 2026 ou à l'avis du
  distributeur, confirmer les indicateurs de processeur depuis `/proc/cpuinfo`
  ou le registre d'inventaire, puis relancer avec `--input`. Quand l'exposition
  ne peut pas être écartée et que le correctif doit attendre, appliquer
  `-XX:-UseBASE64Intrinsics` à titre de mesure provisoire.

## Tests

Les tests unitaires hors ligne se trouvent dans `test_java4shell_check.py` et
couvrent, entre autres cas : une version vulnérable sur un processeur VBMI
renvoie EXPOSED ; une version corrigée .1 renvoie PATCHED ; une version
vulnérable sans VBMI renvoie NOT EXPOSED VIA THIS PATH ; ARM64 renvoie NOT
EXPOSED VIA THIS PATH ; une version inconnue renvoie
UNKNOWN-NEEDS-MANUAL-CHECK.

```bash
python3 -m unittest test_java4shell_check -v
```

## Sources

- Entrée NVD pour CVE-2026-114938 :
  https://nvd.nist.gov/vuln/detail/CVE-2026-114938
- Oracle November 2026 Critical Patch Update (versions corrigées Java SE et
  score CVSS 3.1 Oracle de 8.1)
- Divulgation Java4Shell par Calif, 17 novembre 2026, telle que couverte par
  Security Boulevard (score CVSS 4.0 Calif de 9.2, générations de processeurs
  affectées, produits démontrés, et indicateur de contournement provisoire)

Des questions ?

Licence : gratuit à exécuter et à lire. Toute personne peut télécharger, exécuter et lire cet outil, y compris au sein d'une entreprise, sans frais. La redistribution, la revente, l'hébergement en tant que service et l'intégration dans un produit payant requièrent une licence écrite d'OVIA. La couverture de parc sous licence, les versions mises à jour et le triage sur l'ensemble d'un parc sont payants. Copyright OVIA. Tous les autres droits réservés.
