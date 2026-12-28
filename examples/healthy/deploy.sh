#!/bin/sh
# Build and ship the docs site to a named staging folder.
set -eu
cd "$(dirname "$0")/../.."
npm run build
mkdir -p /tmp/site-staging
cp -r dist/* /tmp/site-staging/
ls -la /tmp/site-staging
echo "staged OK"
