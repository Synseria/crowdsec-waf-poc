# CrowdSec devant Traefik — POC GitOps

Preuve de concept d'une **entrée HTTP protégée par CrowdSec** sur Kubernetes, déployée par **Flux** : WAF (OWASP
CRS 4 officiel sur le moteur Coraza), bans comportementaux tirés des journaux d'accès, réputation communautaire,
géoblocage, le tout piloté depuis Git (exceptions et scénarios par application, revus en PR).

Le montage est repris d'une installation personnelle en service (k3s, un nœud) ; noms, domaines et secrets
sont ici génériques (`${DOMAIN}` = `example.com`, valeurs factices).

## Architecture

```mermaid
flowchart LR
    client([Client Internet]) --> traefik

    subgraph gw [namespace gateway]
        traefik[Traefik<br/>entrypoint websecure]
        geo[geoblock<br/>451 hors pays]
        bouncer[plugin bouncer CrowdSec<br/>fail-closed]
        traefik --> geo --> bouncer
    end

    subgraph cs [namespace crowdsec]
        lapi[(LAPI<br/>décisions)]
        appsec[AppSec Coraza<br/>CRS 4 : PL1 bloquant<br/>PL3 hors bande en mesure]
        agent[Agent<br/>scénarios]
    end

    bouncer -- "IP bannie ? cache rafraîchi toutes les 30 s" --> lapi
    bouncer -- "requête complète, mTLS" --> appsec
    appsec -- "406 et alerte appsec-native" --> lapi
    bouncer -- "requête saine" --> app[Application]
    traefik -. "journal d'accès JSON" .-> agent
    agent -- "alertes puis ban" --> lapi
    capi[(CrowdSec CAPI)] -. "blocklist communautaire" .-> lapi
```

Pour chaque requête venue d'Internet :

1. **géoblocage** : pays non autorisé → `451` ;
2. **décisions** : IP bannie (par nous ou par la blocklist communautaire) → `418`. Le bouncer tient les décisions
   en mémoire, rafraîchies toutes les 30 s : aucun appel à la LAPI par requête ;
3. **WAF** : en-têtes et corps envoyés à l'AppSec ; une règle déclenchée → `406`, et au-delà de quelques blocages
   rapprochés le scénario `crowdsecurity/appsec-native` bannit l'IP ;
4. en parallèle, l'**agent** lit le journal d'accès de Traefik et bannit sur comportement : scans, force brute,
   chemins pièges, scénarios propres à chaque application.

**Un code par cause** — `406` WAF, `418` IP bannie, `451` géoblocage — pour compter,
alerter et diagnostiquer sans ambiguïté (vérifier qu'aucune de vos applications n'emploie 418 ou 451).

**Fail-closed** : si l'AppSec ne répond pas, le bouncer refuse la requête au lieu de la laisser passer sans
analyse. LAPI et AppSec ont une PriorityClass haute et un déploiement sans interruption (`maxUnavailable: 0`).

## Les mécanismes

| Mécanisme | Où | Pourquoi |
|---|---|---|
| **CRS OWASP 4.x officiel** | initContainer `crs` de l'AppSec | Le CRS du hub CrowdSec est resté en 4.0.0-rc1. L'archive du **commit** du tag est téléchargée au démarrage (contenu garanti) ; Renovate monte tag et commit ensemble. |
| **Paranoïa 1 bloquante** | `local/crs-inband` (`inband_rules`) | Bloque avant l'application (`406`) ; `appsec-native` bannit après des blocages répétés (seau de 3, vidé toutes les 30 s). |
| **Paranoïa 3 en mesure** | `local/crs-setup-pl3` (`outofband_rules`) | Le même CRS, plus strict (PL3 inclut PL2), tourne après la réponse : ni blocage ni ban, un compteur par règle `cs_appsec_rule_hits{type="outofband"}`. On sait ce que PL2 bloquerait **avant** de l'activer. |
| **Paliers** | skill `crowdsec-waf` | Mesurer, traiter chaque règle déclenchée, puis passer PL2 en bloquant par un fichier de règles de deux lignes. |
| **Exceptions par app** | `waf/<app>.yaml` | Un fichier par application, revu en PR : hooks `pre_eval` filtrés sur `req.Host` (et le chemin, la source), qui retirent une règle précise. Chargés par le motif `local/app-*`. |
| **Scénarios par app** | `scenarios/<app>.yaml` | Bans comportementaux propres à une application (force brute sur son login, flood d'un point public), lus dans le journal de Traefik. |
| **Chemins pièges** | scénario `local/chemins-pieges` | `/.env`, `/.git/`, `/wp-admin`… : aucune application ne les sert, seul un scanner les visite → ban au premier contact (scénario `trigger`). |
| **Méthodes REST fermées** | règle CRS 911100 | `PUT`, `PATCH`, `DELETE` refusés par défaut, ouverts application par application dans son `waf/<app>.yaml`. |
| **Bans durs** | `profiles.yaml` | 4 h, doublés à chaque récidive, plafonnés à 256 h. |
| **mTLS interne** | `tls` du chart | Traefik ↔ LAPI et AppSec, agent ↔ LAPI : certificats cert-manager, rotation suivie par Reloader. |
| **Zero trust réseau** | NetworkPolicy | Seul Traefik parle à l'AppSec et à la LAPI ; l'app de démo n'accepte que Traefik. |

Ce que fait un fichier d'exception :

```yaml
name: local/app-api
pre_eval:
  - filter: req.Host == "api.${DOMAIN}" && req.Method in ["PUT", "PATCH", "DELETE"]
    apply:
      - "IsInBand ? RemoveInBandRuleByID(911100) : RemoveOutBandRuleByID(911100)"
```

Les hooks tournent aux deux passes (en bande et hors bande) : le ternaire `IsInBand` retire la règle de la passe
en cours. Une exception en bande seulement (`filter: IsInBand && …`) garde la mesure hors bande : voir
`waf/mobile.yaml`.

## Pourquoi CrowdSec

| Option | Atouts | Ce qui manque |
|---|---|---|
| **ModSecurity** | Référence historique, CRS natif. | Trustwave a arrêté son support le 1er juillet 2024 et confié le code à l'OWASP ; F5 a retiré son module NGINX ModSecurity le 31 mars 2024. Côté Traefik, seulement des plugins communautaires qui relaient chaque requête vers un conteneur ModSecurity (l'original n'a plus de version depuis 2023, des 502 sont signalés sous Traefik v3). Pas de comportement ni de réputation. |
| **Coraza seul** (plugin Traefik) | Moteur Go de l'OWASP, compatible CRS. | Plugin WASM dont la consommation CPU et mémoire sous charge est signalée par la communauté. Un WAF seul : il bloque une requête, ne bannit pas un attaquant, ne voit pas un scan réparti sur des requêtes « propres ». |
| **WAF de Traefik Hub** | Coraza natif, CRS intégré. | Offre commerciale (Traefik Hub uniquement). Ni réputation ni bans. |
| **WAF SaaS** (CDN) | Rien à opérer, absorbe aussi le DDoS volumétrique. | TLS déchiffré chez un tiers (données, conformité), coût à la requête, exceptions hors de notre Git, dépendance au fournisseur. |
| **BunkerWeb** | Solution complète (NGINX + ModSecurity + CRS). | Il est lui-même le contrôleur d'ingress : l'adopter, c'est remplacer Traefik plutôt que s'y greffer. |
| **CrowdSec** | Open source (MIT). WAF Coraza + CRS, **plus** détection comportementale sur les journaux, **plus** blocklist communautaire. Se greffe sur le Traefik existant par un middleware ; d'autres bouncers (NGINX, pare-feu, cloud) réutilisent les mêmes décisions. Tout se configure en YAML dans Git. | Voir les limites ci-dessous. |

Le gain principal n'est pas le WAF lui-même (le CRS est le même partout) mais la **boucle** : une requête
bloquée ou un comportement suspect devient une **décision** partagée par tous les points d'entrée, avec une
durée qui s'allonge à chaque récidive.

## Limites honnêtes

- **Plugin Traefik communautaire** : le bouncer (`maxlerebourg/crowdsec-bouncer-traefik-plugin`) n'est maintenu
  ni par CrowdSec ni par Traefik Labs. Traefik télécharge ses plugins au démarrage ; un plugin qui échoue au
  chargement désactive **tous** les plugins sans faire échouer le déploiement : tester chaque montée de version.
- **Fail-closed = CrowdSec devient critique** : AppSec en panne, tout Internet est refusé. C'est voulu (sinon une
  panne ouvre la porte), mais cela demande supervision, priorité et déploiements sans coupure.
- **Corps non inspectés** : un corps que Coraza ne sait pas lire (JSON invalide ou trop imbriqué, type inconnu)
  n'est pas analysé du tout ; CrowdSec journalise l'erreur et laisse passer. Le plugin limite aussi la taille de
  corps transmise (10 Mo par défaut).
- **Un WAF ne corrige pas l'application** : une faille dans le parseur de l'application (charge valide mais
  piégée) ou dans un protocole qu'il ne voit pas (le contenu d'un websocket : seule la requête d'ouverture passe
  par l'AppSec) reste exploitable. Le WAF achète du temps, il ne remplace pas les mises à jour.
- **Faux positifs coûteux** : avec des bans durs, un faux positif coupe un utilisateur pour des heures. D'où la
  mesure avant durcissement, les exceptions étroites et le réseau de confiance (`clientTrustedIPs`).
- **Latence** : un aller-retour vers l'AppSec par requête (dans le cluster, en mTLS).
- **Haute disponibilité** : la LAPI du POC est une réplique sur SQLite ; plusieurs répliques demandent PostgreSQL.
- **Géoblocage** : le plugin interroge une API externe (geojs.io) pour chaque IP inconnue, ce qui envoie les IP
  des visiteurs à un tiers. Facultatif ; une base GeoIP locale évite ce flux.
- **Clé du bouncer** : substituée par Flux, elle figure en clair dans les objets `HelmRelease` et `Middleware` du
  cluster ; leur lecture doit être réservée aux administrateurs.

**Pistes non incluses** : identifiants pièges (un compte appât dont l'usage bannit), coupure d'urgence (basculer
tout Internet en refus d'une commande), alertes Prometheus sur les taux de 406, 418 et 451, PostgreSQL pour une
LAPI redondante.

## Contenu du dépôt

| Chemin | Contenu |
|---|---|
| `clusters/poc/infrastructure.yaml` | Kustomizations Flux : config → crowdsec → gateway → demo, avec déchiffrement SOPS et substitution. |
| `infrastructure/config/` | Namespaces, PriorityClass `waf-critique`, `cluster-config` (variables), `cluster-secret.enc.yaml` (clé du bouncer, chiffrée SOPS). |
| `infrastructure/crowdsec/` | HelmRepository et HelmRelease CrowdSec (LAPI, agent, AppSec, CRS, profils, chemins pièges), NetworkPolicy, secret de la console, `configMapGenerator` des dossiers `waf/` et `scenarios/`. |
| `infrastructure/crowdsec/waf/` | Exceptions par application, trois exemples : méthodes REST (`api`), exception par chemin et source (`sso`), exception en bande seulement (`mobile`). |
| `infrastructure/crowdsec/scenarios/` | Scénarios par application : force brute (`api`), flood d'un point public (`collecte`). |
| `infrastructure/gateway/` | HelmRelease Traefik : plugins bouncer et geoblock, chaîne de middlewares, journal d'accès JSON. |
| `apps/demo/` | Application `whoami` sur `demo.${DOMAIN}`, sans exception : cible de la démonstration. |
| `scripts/demo.sh` | Démonstration en direct : 200, 406, 418. |
| `docs/brancher-sur-flux.md` | Brancher le POC sur un Flux existant, pas à pas. |
| `.claude/skills/crowdsec-waf/` | Skill pour agent de code : ajouter une app, une exception, un scénario, mesurer, passer un palier. |
| `test.sh` | Validation hors cluster. |
| `.sops.yaml`, `renovate.json` | Exemple de règle SOPS (clé jetable) ; Renovate pour les charts, images, CRS et plugins. |

Les `*.enc.yaml` contiennent des valeurs **factices**, chiffrées avec une clé age jetable dont la partie privée a
été détruite : ils montrent la forme, il faut les recréer avec votre clé (voir le guide).

## Valider

```bash
sh test.sh
```

Vérifie l'absence de clé privée, de secret en clair et d'IP privée précise ; que chaque fichier de `waf/` et
`scenarios/` est déclaré, valide, sans réglage global, avec des ternaires entre guillemets et un `IsInBand` par
hook ; que `local/crs-inband` est chargée en dernier ; puis construit chaque Kustomization, applique la
substitution Flux, rend les charts Helm et valide le tout avec kubeconform. Outils : `kubectl`, `helm`,
`kubeconform`, `yq`, `flux`.

## Démontrer

Depuis une connexion hors du réseau de confiance (partage 4G) :

```bash
sh scripts/demo.sh https://demo.example.com
```

`--ban` visite en plus un chemin piège et montre le ban (`418`) ; il dure 4 h, `cscli decisions delete --ip <ip>`
le lève.
