# Deploy Online & Checklist de Segurança (`v2027.40`)

> Todos os manifests já estão prontos no repositório **`renatobovo/panthera-onca`**. Como este ambiente local não possui Docker/CLIs de nuvem nem acesso às suas contas, basta escolher **uma** das opções abaixo para obter sua URL `https://` em poucos minutos.

---

## Opção A — Mais Rápida: **Render** (1 Clique com HTTPS Automático)
1. Acesse [https://dashboard.render.com](https://dashboard.render.com) → **New → Blueprint**.
2. Conecte seu repositório GitHub **`renatobovo/panthera-onca`**.
3. O Render lerá automaticamente [render.yaml](../render.yaml) (cria **PostgreSQL** + serviço Docker HTTPS com [Dockerfile](../Dockerfile)).
4. Preencha **`PANTHERA_VAULT_KEY`** (gere localmente com `python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`) e **`CORS_ORIGINS`** (ex.: `https://panthera-onca.onrender.com`).
5. **Troque imediatamente** as senhas iniciais após o primeiro login.

---

## Opção B — **Fly.io** (`gru` São Paulo, HTTPS forçado)
```bash
fly launch --no-deploy   # usa fly.toml
fly secrets set \
  SECRET_KEY="$(openssl rand -hex 32)" \
  PANTHERA_VAULT_KEY="$(python3 -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())')" \
  ITSM_WEBHOOK_SECRET="$(openssl rand -hex 32)" \
  ALLOW_DEMO_MODE=False
fly deploy
```

---

## Opção C — **Railway**
1. New Project → Deploy from GitHub Repo → `renatobovo/panthera-onca`.
2. Railway detecta automaticamente [railway.json](../railway.json) + [Dockerfile](../Dockerfile).
3. Adicione Postgres & Redis gerenciados e configure `ENVIRONMENT=production`, `ALLOW_DEMO_MODE=False`, `SECRET_KEY`, `PANTHERA_VAULT_KEY`, `ITSM_WEBHOOK_SECRET` e `CORS_ORIGINS`.

---

## Opção D — **VPS / Servidor Corporativo (PostgreSQL 16 + RLS + Redis 7 + TLS 1.3/mTLS)**
```bash
python3 scripts/generate_prod_env.py --generate --cors https://seu-dominio.com
# Edite .env.production se necessário e mova para .env:
mv .env.production .env
# Coloque certificados Let's Encrypt / PKI em infra/tls/certs/ (server.crt, server.key, ca.crt)
docker compose -f docker-compose.enterprise.yml --profile tls up -d --build
```

---

## Opção E — **Kubernetes (`infra/k8s/deployment.yaml`)**
```bash
kubectl create secret generic panthera-onca-secrets -n panthera-onca \
  --from-env-file=.env.production
kubectl apply -f infra/k8s/deployment.yaml
```

---

## Checklist Obrigatório Pré-Exposição Online
- [x] **Dockerfile único não-root** (`USER 1001`) servindo `backend/` + `frontend/` air-gapped com `psycopg` e `redis`.
- [x] **`ALLOW_DEMO_MODE=False`** e **`ENVIRONMENT=production`** em todos os manifests.
- [x] **TLS 1.3 / HTTPS forçado** (Render/Railway/Fly/Ingress/Nginx).
- [x] **Segurança estática verificada** (`python3 scripts/security_assurance_check.py`).
- [x] **Suíte de regressão completa** (`121/121` testes passando).
- [ ] *(Ação do dono no deploy)* **Gerar chaves novas** (`SECRET_KEY`, `PANTHERA_VAULT_KEY`, `ITSM_WEBHOOK_SECRET`).
- [ ] *(Ação do dono no deploy)* **Definir `CORS_ORIGINS`** para seu domínio exato `https://...`.
- [ ] *(Ação do dono no deploy)* **Trocar senhas padrão** no primeiro acesso e ativar MFA/acesso restrito.
- [ ] *(Ação do dono no deploy)* **Conferir `Auditoria → Prontidão de Produção & Pacote de Evidências`** após subir.
