---
name: crowdsec-waf
description: Faire évoluer le WAF CrowdSec de ce dépôt (AppSec Coraza + CRS 4 devant Traefik, géré par Flux) — ajouter une app, une exception WAF (waf/<app>.yaml), un scénario (scenarios/<app>.yaml), diagnostiquer un 406 ou un 418, mesurer avant de durcir, passer un palier de paranoïa. Charger dès qu'on touche infrastructure/crowdsec/ ou la chaîne de middlewares de Traefik.
---

# WAF CrowdSec

Carte : `infrastructure/crowdsec/crowdsec-release.yaml` (CRS, configs AppSec, profils, chemins pièges),
`waf/<app>.yaml` (exceptions), `scenarios/<app>.yaml` (bans comportementaux), `kustomization.yaml`
(`configMapGenerator`). Codes : `406` WAF, `418` IP bannie, `451` géoblocage. Toujours finir par `sh test.sh`.

## Commandes de diagnostic

```bash
L="kubectl -n crowdsec exec deploy/crowdsec-lapi --"
$L cscli alerts list -l 20                  # bans récents, scénario déclencheur
$L cscli alerts inspect -d <id>             # détail : règle, target_uri, hôte
$L cscli decisions list
$L cscli decisions delete --ip <ip>         # lever un ban
kubectl -n crowdsec logs deploy/crowdsec-appsec --since=1h | grep -i 'rule\|failed to process'
```

## Ajouter une application

1. Rien à faire pour qu'elle soit protégée : la chaîne `websecure` s'applique à toutes les routes.
2. Si son API utilise `PUT`, `PATCH` ou `DELETE` : créer `waf/<app>.yaml` (modèle `waf/api.yaml`), l'ajouter au
   `configMapGenerator`.
3. La passer une semaine en mesure (ci-dessous) avant d'annoncer qu'elle est sans faux positif.

## Ajouter une exception

1. Identifier la règle : `cscli alerts inspect -d` (blocage en bande) ou `cs_appsec_rule_hits` (hors bande).
   Les règles 949110/959100 ne sont que le total du score d'anomalie : chercher la règle qui a contribué.
2. Comprendre **pourquoi** le trafic légitime la déclenche, et l'écrire en commentaire.
3. Exception la plus étroite possible : une règle (`RemoveInBandRuleByID`), sinon une famille par étiquette
   (`RemoveInBandRuleByTag`) ; filtrée sur `req.Host`, puis `req.URL.Path`, `req.Method`, et la source
   (`IpInRange(req.RemoteAddr, …)`) quand le client est connu. Jamais d'exception sur tout un hôte.
4. Dans `waf/<app>.yaml`, `name: local/app-<app>`, hooks seuls :

```yaml
  - filter: req.Host == "app.${DOMAIN}" && req.URL.Path == "/chemin/exact"
    apply:
      - "IsInBand ? RemoveInBandRuleByID(930130) : RemoveOutBandRuleByID(930130)"
```

Pour exempter le blocage tout en continuant à mesurer : `filter: IsInBand && …` et `RemoveInBand…` seul
(modèle `waf/mobile.yaml`).

## Ajouter un scénario

`scenarios/<app>.yaml`, `name: local/<app>-<quoi>`, déclaré dans le `configMapGenerator`. Champs utiles de
l'événement Traefik : `evt.Meta.target_fqdn`, `http_path`, `http_status` (chaîne), `http_verb`, `source_ip`.
`leaky` : `capacity` requêtes, une fuite toutes les `leakspeed` ; `trigger` : ban au premier événement (réservé
à ce qu'aucun humain ne fait, comme les chemins pièges). `labels.remediation: true` pour bannir.
Avant d'ajouter un chemin piège : vérifier dans les journaux d'accès qu'aucune réponse 2xx ne l'a servi depuis un
mois.

## Mesurer avant de durcir

La passe hors bande tourne en paranoïa 3 (inclut 1 et 2) et ne bloque rien. Par règle, sur la période :

```promql
sum by (rule_name) (increase(cs_appsec_rule_hits{type="outofband"}[7d]))
```

Ce que bloquerait un durcissement = hors bande moins en bande :

```promql
sum by (rule_name) (increase(cs_appsec_rule_hits{type="outofband"}[7d]))
  - sum by (rule_name) (increase(cs_appsec_rule_hits{type="inband"}[7d]))
or sum by (rule_name) (increase(cs_appsec_rule_hits{type="outofband"}[7d]))
```

Niveau d'une règle : son étiquette `paranoia-level/N` dans le CRS (archive du commit de `CRS_REF`,
`grep -n 'id:942120' rules/*.conf`). Une règle de niveau 1 qui compte plus hors bande qu'en bande se déclenche
sur un chemin exempté en bande seulement.

## Passer un palier de paranoïa

1. **Mesure** : au moins un cycle d'activité complet (durée à fixer par l'équipe, par exemple deux semaines,
   en incluant les traitements de fin de mois).
2. **Tri** : chaque règle de niveau 2 déclenchée est soit une attaque (rien à faire), soit un faux positif
   (exception étroite ci-dessus).
3. **Bascule** : quand plus aucun déclenchement de niveau 2 n'est inexpliqué, ajouter dans `appsec.rules`
   (extrait non éprouvé : le valider en préproduction) :

```yaml
        local-crs-setup-pl2.yaml: |
          name: local/crs-setup-pl2
          seclang_rules:
            - SecAction "id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=2"
            - SecAction "id:900001,phase:1,pass,t:none,nolog,setvar:tx.detection_paranoia_level=2"
```

   et le placer **avant** `local/crs` dans `inband_rules` de `local/crs-inband` (le crs-setup ne remplit que les
   variables encore vides).
4. **Surveillance** : taux de 406 et de bans les jours suivants ; retour arrière = revert du commit.

La paranoïa 3 reste en mesure tant que la 2 n'est pas stabilisée ; en bloquant, elle se réserve aux applications
très exposées.

## Pièges (vérifiés dans le code de CrowdSec)

- Les hooks `pre_eval` de premier niveau tournent **aux deux passes** : sans `IsInBand ? … : …`, un
  `RemoveInBandRuleByID` exécuté hors bande produit un avertissement et ne retire rien de la passe hors bande.
- Un ternaire non entre guillemets casse le YAML (`: ` en fait une map) : toujours `- "IsInBand ? … : …"`.
- Une règle sur `REQBODY_ERROR` ne se déclenche jamais : CrowdSec laisse passer un corps illisible sans évaluer
  de règle. La mesure se lit dans les journaux de l'AppSec (« Failed to process request body »).
- Les réglages globaux d'une config AppSec (`user_blocked_http_code`, `default_remediation`…) sont **écrasés
  par la dernière config chargée** : jamais de réglage global dans `waf/<app>.yaml`, `local/crs-inband` en
  dernier dans `appsec_configs`.
- Le motif `local/app-*` d'`appsec_configs` est développé par CrowdSec (`expandAppsecConfigEntry`) ; il ne doit
  jamais capturer `local/crs-inband`.
- Les sous-dossiers des configs locales sont lus, les dossiers `..data` du montage de ConfigMap ignorés : un
  ConfigMap monté en dossier suffit, sans `subPath` (qui bloquerait les mises à jour).
- Flux substitue les `${…}` partout, contenu des ConfigMaps générés compris : un dollar destiné au conteneur
  s'écrit `$${VAR}` ; les scripts n'emploient que des `$var` sans accolades.
- Pas de `SendAlert()` hors bande : l'alerte stockerait l'URL complète (jetons, liens secrets) en base et dans la
  console.
- `appsec-native` (collection `appsec-generic-rules`, tourne sur le pod AppSec) ne compte que les **blocages** :
  la passe hors bande ne bannit jamais.
