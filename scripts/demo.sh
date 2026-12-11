#!/bin/sh
# Démonstration du WAF sur l'app demo : requête saine (200), injections (406), méthode fermée (406), chemin piège (418).
# Trois blocages seulement : appsec-native bannit au quatrième rapproché (seau de 3, vidé d'un toutes les 30 s).
# Attendre 2 min avant de relancer, sinon l'IP est bannie.
# Usage : sh scripts/demo.sh https://demo.example.com [--ban]
# À lancer depuis une IP hors du réseau de confiance (partage 4G par exemple) : le réseau de confiance n'est pas
# filtré. --ban visite un chemin piège : l'IP est bannie 4 h (cscli decisions delete --ip <ip> pour lever).
set -eu
url=${1:?usage : sh scripts/demo.sh https://demo.example.com [--ban]}
url=${url%/}

essai() { # libellé, code attendu, arguments de curl
  libelle=$1 attendu=$2; shift 2
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "$@")
  if [ "$code" = "$attendu" ]; then marque="✓"; else marque="✗"; fi
  printf '%s %-46s %s (attendu %s)\n' "$marque" "$libelle" "$code" "$attendu"
}

essai "Requête saine" 200 "$url/"
essai "Injection SQL dans un paramètre" 406 "$url/?id=1%27%20OR%20%271%27=%271"
essai "XSS dans un paramètre" 406 "$url/?q=%3Cscript%3Ealert(1)%3C/script%3E"
essai "Méthode DELETE (fermée sur cette app)" 406 -X DELETE "$url/"

if [ "${2:-}" = "--ban" ]; then
  # Le statut importe peu (le WAF peut déjà répondre 406) : l'agent lit la requête dans le journal de Traefik.
  printf '  Chemin piège /.env : %s\n' "$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "$url/.env")"
  printf 'Attente du ban (agent → LAPI → bouncer, ~1 min)'
  for _ in $(seq 1 24); do
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "$url/")
    [ "$code" = 418 ] && break
    printf '.'; sleep 5
  done
  echo
  essai "Après le chemin piège : IP bannie" 418 "$url/"
fi
