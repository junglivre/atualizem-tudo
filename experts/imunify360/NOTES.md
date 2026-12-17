# Imunify360 / alt-php

## Cuidado com dist-upgrade
- Atualizações dos metapacotes `alt-phpXX-meta` podem fazer o `dist-upgrade` **remover os
  `alt-phpXX-fpm`** (e partes do `imunify360-webshield`). Em servidor de hospedagem isso derruba os sites
  em PHP-FPM. O preflight bloqueia qualquer remoção; **não** contorne.
- Segurar só os `alt-php*-meta` não basta (testado: as remoções continuam). Use o modo `seguro`
  (apt upgrade) e deixe as atualizações do alt-php para o fluxo do próprio Imunify/TuxCare.
- Muitos pendentes "presos" num host assim são quase todos alt-php: não são falta de patch do SO.
