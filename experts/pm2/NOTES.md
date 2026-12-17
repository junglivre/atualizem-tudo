# pm2

## Depois de atualizar
- Se o host também tem Docker ou bancos locais, apps pm2 podem ter subido antes das dependências
  (`ECONNREFUSED` no Redis/Postgres) e ficar "online" quebrados. O sinal no pós-check é uma porta que sumiu.
- Correção: `pm2 restart <app>` depois que os containers/bancos estiverem saudáveis
  (pm2 roda como o usuário dono: `sudo -u <user> pm2 ls`).
- Após reboot: confira se o `pm2-<user>.service` está habilitado (`pm2 startup`) e se o `pm2 save` foi feito.
