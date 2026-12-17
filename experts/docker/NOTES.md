# Docker

## O que acontece no upgrade
- O pacote `docker-ce`/`containerd` atualiza com o SO e **reinicia o daemon: todos os containers reiniciam**.
- Containers sem `restart: always/unless-stopped` **não voltam** — o pós-check acusa "containers que pararam".
- Apps fora do Docker que dependem deles (ex.: pm2 falando com Redis/Postgres em container) podem
  subir antes do banco e ficar "online" sem funcionar. Veja a especialidade `pm2`.

## O que NÃO é coberto
- Imagens dos containers (a CVE dentro da imagem). Isso é `docker pull` + recriar, decisão do dono do app.
  Para inventariar, um scanner como Trivy/Grype resolve; ainda não faz parte do atualizem-tudo.
