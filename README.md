# piv-vault

Pure-Go (`CGO_ENABLED=0`) hardware-backed **Ansible Vault** and **`.env`** secret unlocker using PIV smartcards.

Secrets are sealed as RFC 5083 CMS `AuthEnvelopedData` (AES-256-GCM) to your PIV card's key-management certificate (slot `9D` or retired slots `82`–`95`). Both **ECC (ECDH)** and **RSA (OAEP)** are supported, and you can pass multiple `--cert` flags to encrypt to a primary and backup card at the same time.

## Ansible Vault example

```sh
# 1. Generate a random vault password and seal it to your PIV card (and optional backup)
mkdir -p ~/.config/piv-vault
piv-vault init -o ~/.config/piv-vault/ansible.vault --cert backup-9d.pem

# 2. Create a tiny executable helper for Ansible
cat <<'EOF' > ~/.config/piv-vault/ansible-pass.sh
#!/bin/sh
exec piv-vault unlock "$HOME/.config/piv-vault/ansible.vault"
EOF
chmod +x ~/.config/piv-vault/ansible-pass.sh

# 3. Point ansible.cfg at it
# [defaults]
# vault_password_file = ~/.config/piv-vault/ansible-pass.sh
ansible-vault encrypt secrets.yml
```

## `.env` example

```sh
piv-vault seal .env -o .env.vault
rm .env
piv-vault exec .env.vault -- ./my-app
```

## License

MIT — see [LICENSE](LICENSE).
