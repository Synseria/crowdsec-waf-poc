# Brancher le POC sur un Flux existant

Pas à pas pour installer CrowdSec devant le Traefik d'un cluster déjà géré par Flux. Compter une demi-journée,
puis une à deux semaines de mesure avant de bloquer.

## 0. Prérequis

| Composant | Rôle ici |
|---|---|
| Flux avec déchiffrement SOPS (age) | Secret `flux-system/sops-age` contenant la clé privée du cluster. |
| cert-manager | Certificats mTLS internes de CrowdSec (le chart crée sa CA) et certificat public de la Gateway (support Gateway API activé : `config.enableGatewayAPI: true` dans le chart cert-manager). |
| reflector (emberstack) | Recopie le certificat client du bouncer et la CA dans le namespace de Traefik. |
| stakater Reloader | Redémarre Traefik et CrowdSec quand un certificat est renouvelé ou que `waf/`, `scenarios/` changent. |
| CRDs Gateway API | Le POC route par Gateway API ; la chaîne de middlewares est posée sur l'entrypoint, elle vaut aussi pour `Ingress` et `IngressRoute`. |
| containerd | L'agent lit les journaux des pods dans `/var/log/containers` de chaque nœud (DaemonSet). |

Traefik doit voir **l'IP réelle** du client : `externalTrafficPolicy: Local`, ou les IP du load balancer amont
dans `ports.websecure.forwardedHeaders.trustedIPs`. Sinon CrowdSec bannit le load balancer.

## 1. Copier les manifests

```bash
cp -R infrastructure/crowdsec <votre-depot>/infrastructure/crowdsec
```

**Traefik existant** : ne pas copier `infrastructure/gateway/` tel quel, reporter dans sa release :

- `experimental.plugins` (bouncer, et geoblock si voulu) ;
- `volumes` : le secret `crowdsec-bouncer-tls` ;
- `ports.websecure.http.middlewares` : `gateway-crowdsec-bouncer@kubernetescrd` (préfixe = namespace de Traefik) ;
- les `Middleware` `crowdsec-bouncer` (et `geoblock`) d'`extraObjects` ;
- `accessLog` en JSON sur stdout (lu par l'agent) ;
- l'initContainer `wait-plugins`.

Si Traefik ne vit pas dans le namespace `gateway`, adapter : `tls.*.reflector.namespaces` et
`agent.acquisition` de la release CrowdSec, les NetworkPolicy (`traefik-gateway` = `<release>-<namespace>`), et
les noms de Service dans le middleware du bouncer.

## 2. Variables

Ajouter à la ConfigMap de substitution existante (ou reprendre `infrastructure/config/cluster-config.yaml`) :
`DOMAIN`, `TZ`, `TRUSTED_CIDR` (réseau interne non filtré : bureaux, VPN), `CROWDSEC_INSTANCE`, `PUBLIC_ISSUER`.

## 3. Secrets

```bash
openssl rand -hex 32   # clé du bouncer, à coller dans BOUNCER_APPSEC_KEY
sops infrastructure/config/cluster-secret.enc.yaml
sops infrastructure/crowdsec/crowdsec-secret.enc.yaml   # clé d'enrôlement de app.crowdsec.net
```

Les fichiers du POC sont chiffrés pour une clé détruite : les recréer (copier la forme, `sops -e -i`) avec le
destinataire age du cluster dans `.sops.yaml`. Sans console CrowdSec, supprimer `crowdsec-secret.enc.yaml` et les
variables `ENROLL_*` de la release.

## 4. Kustomizations Flux

Reprendre `clusters/poc/infrastructure.yaml` et ajouter aux `dependsOn` de `waf-crowdsec` les Kustomizations
de cert-manager et de reflector. Adapter `storageClassName` (LAPI), la PriorityClass, et le sélecteur du collecteur
de métriques dans `crowdsec-network-policy.yaml`.

```bash
sh test.sh                                   # avant de pousser
flux reconcile kustomization waf-crowdsec --with-source
flux get helmreleases -A
```

## 5. Démarrage prudent : tout en mesure

Le fail-closed et les bans durs ne pardonnent pas une mauvaise surprise. Première semaine, faire tourner le CRS
**hors bande seulement**, paranoïa 1 comprise : dans `local/crs-inband`, `inband_rules: []` (non éprouvé dans le
POC : valider en préproduction que l'AppSec démarre sans règle en bande). Rien n'est bloqué
par le WAF, tout est compté (`cs_appsec_rule_hits{type="outofband"}`). Les décisions (blocklist, chemins pièges,
scénarios) s'appliquent déjà.

Traiter chaque règle de paranoïa 1 qui se déclenche (skill `crowdsec-waf`, « Mesurer avant de durcir »), puis
remettre `inband_rules: [local/crs]`.

## 6. Vérifier

```bash
kubectl -n crowdsec exec deploy/crowdsec-lapi -- cscli bouncers list     # un bouncer par pod Traefik
kubectl -n crowdsec exec deploy/crowdsec-lapi -- cscli machines list     # agent et AppSec
kubectl -n crowdsec exec deploy/crowdsec-appsec -- cscli metrics show appsec
sh scripts/demo.sh https://demo.<domaine>
```

## 7. Retour arrière

Retirer `gateway-crowdsec-bouncer@kubernetescrd` de la chaîne `websecure` : Traefik sert sans WAF ni décisions,
CrowdSec continue d'observer. Un seul commit, revert compris.
