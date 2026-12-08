#!/bin/sh
# Gera dist/ses.oxid usando só o Docker.
set -eu
cd "$(dirname "$0")"
docker build --output type=local,dest=dist .
echo "Pacote: dist/ses.oxid"
