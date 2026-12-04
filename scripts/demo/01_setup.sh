#!/usr/bin/env bash
# Alice et Bob créent leur compte, leur keystore et leur identité.
source "$(dirname "$0")/common.sh"

check_server

for who in alice bob; do
    step "Inscription et initialisation de ${who}"
    echo "Le keystore chiffré est créé, avec une identité ML-DSA-65."
    echo "La clé publique d'identité et 5 PreKeys ML-KEM-768 signées sont publiées."
    pause
    run_as "$who" register --username "$who" --email "${who}@example.com"
    run_as "$who" login --email "${who}@example.com"
    run_as "$who" init
done

say "Alice et Bob sont prêts."
