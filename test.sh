#!/bin/sh
# Valide le POC hors cluster : anti-fuite, configs CrowdSec (YAML, ordre, hooks), build Kustomize, rendu Helm, schémas.
# Usage : sh test.sh — réseau requis (ghcr.io pour les charts, raw.githubusercontent.com pour les schémas).
set -eu
(set -o pipefail) 2>/dev/null && set -o pipefail
cd "$(dirname "$0")"

for outil in kubectl helm kubeconform yq flux; do
  command -v "$outil" >/dev/null || { echo "Outil manquant : $outil"; exit 1; }
done
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
echec=0
ko() { echo "  ✗ $*"; echec=1; }
ok() { echo "  ✓ $*"; }
cs=infrastructure/crowdsec
release=$cs/crowdsec-release.yaml
fichiers=$(find . -type f -not -path './.git/*' -not -name test.sh)

echo "1. Anti-fuite"
# shellcheck disable=SC2086
if grep -lE 'AGE-SECRET-KEY|BEGIN [A-Z ]*PRIVATE KEY' $fichiers; then ko "clé privée ci-dessus"; else ok "aucune clé privée"; fi
for f in $(grep -lE '^kind: Secret' $fichiers); do
  case "$f" in *.enc.yaml) ;; *) ko "Secret hors d'un fichier *.enc.yaml : $f" ;; esac
done
for f in $(find . -name '*.enc.yaml' -not -path './.git/*'); do
  clairs=$(yq '((.data // {}) + (.stringData // {})) | to_entries | map(select(.value | test("^ENC\\[") | not)) | length' "$f")
  if [ "$clairs" != 0 ] || [ "$(yq 'has("sops")' "$f")" != true ]; then ko "secret non chiffré : $f"; fi
done
ok "secrets chiffrés par SOPS"
# IP privées : seules les plages génériques sont admises (RFC 1918 entières, réseau des pods k3s par défaut).
# shellcheck disable=SC2086
privees=$(grep -nE '(^|[^0-9.])(10|192\.168|172\.(1[6-9]|2[0-9]|3[01]))(\.[0-9]{1,3}){2,3}' $fichiers \
  | sed -E 's#10\.0\.0\.0/8|172\.16\.0\.0/12|192\.168\.0\.0/16|10\.42\.0\.0/16##g' \
  | grep -E '(^|[^0-9.:])(10|192\.168|172\.(1[6-9]|2[0-9]|3[01]))(\.[0-9]{1,3}){2,3}' || true)
if [ -n "$privees" ]; then ko "IP privée précise :"; echo "$privees"; else ok "aucune IP privée précise"; fi

echo "2. Configs CrowdSec"
attendus=$(yq '.configMapGenerator[].files[]' $cs/kustomization.yaml | sort)
presents=$(cd $cs && ls waf/*.yaml scenarios/*.yaml | sort)
if [ "$attendus" = "$presents" ]; then ok "waf/ et scenarios/ = configMapGenerator"; else
  ko "waf/ ou scenarios/ diffère du configMapGenerator :"; printf '%s\n' "$attendus" > "$tmp/a"; printf '%s\n' "$presents" > "$tmp/p"; diff "$tmp/a" "$tmp/p" || true
fi
for f in $cs/waf/*.yaml; do
  yq -e 'true' "$f" >/dev/null 2>&1 || { ko "YAML invalide : $f"; continue; }
  # Le motif local/app-* charge le fichier ; aucun réglage global (écrasé ou écrasant selon l'ordre de chargement).
  yq -e '.name | test("^local/app-")' "$f" >/dev/null || ko "$f : name doit commencer par local/app-"
  intrus=$(yq 'keys | map(select(. != "name" and . != "pre_eval" and . != "post_eval" and . != "on_match" and . != "on_load")) | join(" ")' "$f")
  [ -z "$intrus" ] || ko "$f : réglage global interdit ($intrus)"
  # Un ternaire non entre guillemets devient une map YAML (« : ») : chaque action doit être une chaîne.
  [ "$(yq '[.. | select(tag == "!!map") | select(has("apply")) | .apply[] | select(tag != "!!str")] | length' "$f")" = 0 ] \
    || ko "$f : action non chaîne (ternaire à mettre entre guillemets)"
  # Les hooks tournent aux deux passes : chaque retrait vise la passe en cours.
  [ "$(yq '[.pre_eval[]? | select(((.filter | test("^IsInBand &&")) or (.apply | all_c(test("^IsInBand \\?")))) | not)] | length' "$f")" = 0 ] \
    || ko "$f : hook sans IsInBand (filtre « IsInBand && … » ou ternaire)"
done
for f in $cs/scenarios/*.yaml; do
  yq -e '.name | test("^local/")' "$f" >/dev/null 2>&1 || ko "$f : YAML invalide ou name hors local/"
  yq -e '.type and .filter and .groupby and (.labels.remediation == true)' "$f" >/dev/null 2>&1 || ko "$f : type, filter, groupby ou labels.remediation manquant"
done
for chemin in .spec.values.config.scenarios .spec.values.appsec.rules .spec.values.appsec.configs; do
  for k in $(yq "$chemin | keys | .[]" $release); do
    yq "$chemin[\"$k\"]" $release | yq -e 'true' >/dev/null 2>&1 || ko "bloc embarqué invalide : $chemin.$k"
  done
done
for k in config.yaml.local profiles.yaml; do
  yq ".spec.values.config[\"$k\"]" $release | yq ea -e 'true' >/dev/null 2>&1 || ko "bloc embarqué invalide : config.$k"
done
configs=$(yq '.spec.values.appsec.acquisitions[0].appsec_configs | join(" ")' $release)
case "$configs" in
  *"local/app-* local/crs-inband") ok "appsec_configs : local/app-* puis local/crs-inband en dernier" ;;
  *) ko "appsec_configs doit finir par « local/app-* local/crs-inband » : $configs" ;;
esac
[ $echec = 0 ] && ok "configs CrowdSec valides"

echo "3. Build Kustomize, substitution Flux, schémas"
# Variables de Flux : cluster-config pour de vrai, clés de cluster-secret avec une valeur de test.
eval "$(yq '.data | to_entries | .[] | "export " + .key + "=" + (.value | @sh)' infrastructure/config/cluster-config.yaml)"
for k in $(yq '.stringData | keys | .[]' infrastructure/config/cluster-secret.enc.yaml); do export "$k=valeur-de-test"; done
schemas='https://raw.githubusercontent.com/datreeio/CRDs-catalog/main/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json'
valider() { kubeconform -strict -ignore-missing-schemas -summary -schema-location default -schema-location "$schemas" "$@"; }
valider clusters/poc/*.yaml || ko "clusters/poc"
for chemin in $(yq ea -N 'select(.kind == "Kustomization") | .spec.path' clusters/poc/*.yaml); do
  sortie="$tmp/$(echo "$chemin" | tr -c 'a-z0-9\n' '_').yaml"
  if kubectl kustomize "$chemin" | flux envsubst --strict | yq 'del(.sops)' > "$sortie"; then
    valider "$sortie" || ko "$chemin : schéma"
  else
    ko "$chemin : build ou substitution"
  fi
done

echo "4. Rendu Helm des HelmRelease"
for f in "$tmp"/*.yaml; do cat "$f"; echo "---"; done > "$tmp/tout"
for nom in $(yq ea -N 'select(.kind == "HelmRelease") | .metadata.name' "$tmp/tout"); do
  hr="select(.kind == \"HelmRelease\" and .metadata.name == \"$nom\")"
  chart=$(yq ea -N "$hr | .spec.chart.spec.chart" "$tmp/tout")
  version=$(yq ea -N "$hr | .spec.chart.spec.version" "$tmp/tout")
  depot=$(yq ea -N "$hr | .spec.chart.spec.sourceRef.name" "$tmp/tout")
  ns=$(yq ea -N "$hr | .spec.targetNamespace" "$tmp/tout")
  url=$(yq ea -N "select(.kind == \"HelmRepository\" and .metadata.name == \"$depot\") | .spec.url" "$tmp/tout")
  yq ea -N "$hr | .spec.values" "$tmp/tout" > "$tmp/valeurs-$nom"
  if helm template "$nom" "$url/$chart" --version "$version" -n "$ns" -f "$tmp/valeurs-$nom" > "$tmp/rendu-$nom.yaml" 2> "$tmp/err-$nom"; then
    valider "$tmp/rendu-$nom.yaml" || ko "$nom : schéma du rendu"
  else
    ko "$nom : helm template"; cat "$tmp/err-$nom"
  fi
done

echo
if [ $echec = 0 ]; then echo "OK"; else echo "ÉCHEC"; exit 1; fi
