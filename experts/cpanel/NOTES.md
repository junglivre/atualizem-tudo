# cPanel & WHM

## Como atualizar
- `/usr/local/cpanel/scripts/upcp` (o tier — STABLE/RELEASE/CURRENT — vem de `/etc/cpupdate.conf`).
- `upcp` **não** substitui o `dnf` do SO: as duas coisas rodam (SO primeiro, depois o upcp).
- `--force` só se o upcp recusar por versão; não usar por padrão.

## Riscos e pegadinhas
- Dependência quebrada no repositório EA4 (ex.: `ea-apache24-mod-passenger` pedindo pacote que não existe):
  segure o pacote só nessa execução com `atualizem aplicar … --exclude 'ea-apache24-mod-passenger*'`.
- Serviços do cPanel que já estavam com falha (cphulkd, cpgreylistd) aparecem no pós-check como
  "já falhavam" — o pós-check só acusa falha NOVA.
- Servidores com LiteSpeed/CloudLinux têm repositórios próprios; confira se o `lshttpd` volta.

## Verificação
- `/usr/local/cpanel/cpanel -V`, WHM em 2087, sites em 80/443.

## Onde acompanhar CVEs
- https://news.cpanel.com/ (Security advisories / TSR).
