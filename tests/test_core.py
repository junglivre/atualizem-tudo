"""Testes sem rede e sem servidor: python3 -m unittest discover -s tests"""
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))

from atualizem import apply, collect, config, cves, experts, ssh  # noqa: E402


class TestCVSS(unittest.TestCase):
    def test_vetores_conhecidos(self):
        self.assertEqual(cves.cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(cves.cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), 10.0)
        self.assertEqual(cves.cvss3("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"), 8.1)
        self.assertEqual(cves.cvss3("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H"), 5.5)
        self.assertEqual(cves.cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"), 0.0)

    def test_vetor_invalido(self):
        self.assertIsNone(cves.cvss3("lixo"))


class TestPrioridade(unittest.TestCase):
    def test_ordem(self):
        p = cves.prioridade
        self.assertEqual(p(True, 3.0, None, 0), "urgente")
        self.assertEqual(p(False, 9.8, None, 0), "critica")
        self.assertEqual(p(False, None, "critical", 0), "critica")
        self.assertEqual(p(False, 7.5, None, 0), "alta")
        self.assertEqual(p(False, 5.0, None, 0.5), "alta")       # EPSS alto sobe
        self.assertEqual(p(False, 5.0, None, 0.01), "media")
        self.assertEqual(p(False, None, None, None), "baixa")


class TestParse(unittest.TestCase):
    def test_linhas(self):
        txt = "\n".join([
            "K\tos_id\tdebian", "K\tos_name\tDebian 13", "K\treboot_required\t1",
            "S\tplesk\tpresent", "S\tplesk\t18.0.83", "S\tdocker\t29.1",
            "P\tlibssl3t64\t3.0.1\t3.0.2\t1\tdebian-security",
            "R\tlibssl3t64\topenssl",
            "X\tplesk\tnova release: PLESK_18_0_84",
            "END"])
        fatos, pacs, stacks, advs = collect.parse(txt)
        self.assertEqual(fatos["os_name"], "Debian 13")
        self.assertEqual(fatos["stack_pendente"], ["plesk: nova release: PLESK_18_0_84"])
        st = {s["nome"]: s["versao"] for s in stacks}
        self.assertEqual(st["plesk"], "18.0.83")          # a versão rica vence o "present"
        self.assertEqual(len([s for s in stacks if s["nome"] == "plesk"]), 1)
        self.assertEqual(pacs[0]["nome"], "libssl3t64")
        self.assertTrue(pacs[0]["seg"])
        self.assertEqual(pacs[0]["fonte"], "openssl")


class TestConfig(unittest.TestCase):
    def _cfg(self, texto):
        d = tempfile.mkdtemp()
        p = Path(d, "config.toml")
        p.write_text(texto)
        return config.carregar(p)

    def test_exemplo_carrega(self):
        cfg = config.carregar(RAIZ / "config.example.toml")
        self.assertEqual(cfg.politica["modo"], "relatorio")
        self.assertFalse(cfg.remoto)

    def test_grupo_e_host(self):
        cfg = self._cfg('''
[politica]
modo = "criticas"
[[grupo]]
nome = "lab"
hosts = ["lab-*"]
modo = "tudo"
[[host]]
nome = "lab-1"
endereco = "198.51.100.1"
[[host]]
nome = "web"
endereco = "198.51.100.2"
reboot = "perguntar"
''')
        h = {x.nome: x for x in cfg.hosts}
        self.assertEqual(h["lab-1"].grupo, "lab")
        self.assertEqual(h["lab-1"].modo, "tudo")
        self.assertEqual(h["web"].modo, "criticas")
        self.assertEqual(h["web"].reboot, "perguntar")
        # pedido na mensagem vence a config; protegido força relatório
        self.assertEqual(config.modo_efetivo(h["web"], "tudo"), "tudo")
        self.assertEqual(config.modo_efetivo(h["web"], None), "criticas")

    def test_protegido(self):
        cfg = self._cfg('[[host]]\nnome = "erp"\nendereco = "x"\nprotegido = true\n')
        self.assertEqual(config.modo_efetivo(cfg.hosts[0], "tudo"), "relatorio")

    def test_proprio_vira_local_so_no_controle(self):
        txt = ('[controle]\nonde = "remoto"\nremoto = "ssh://root@controle.exemplo.com:2222"\n'
               'proprio = "ctl"\n[[host]]\nnome = "ctl"\nendereco = "198.51.100.9"\n')
        os.environ.pop("AT_NO_CONTROLE", None)
        self.assertFalse(self._cfg(txt).hosts[0].local)        # no PC: é um host remoto qualquer
        os.environ["AT_NO_CONTROLE"] = "1"
        try:
            self.assertTrue(self._cfg(txt).hosts[0].local)     # no controle: roda local
        finally:
            os.environ.pop("AT_NO_CONTROLE", None)

    def test_erros(self):
        for ruim in ('[politica]\nmodo = "talvez"\n',
                     '[[host]]\nnome = "a"\nendereço = "x"\n',
                     '[controle]\nonde = "remoto"\n',
                     '[politica]\nplesk_release = "latest"\n',
                     '[secao_errada]\nx = 1\n'):
            with self.assertRaises(config.ConfigError, msg=ruim):
                self._cfg(ruim)


class TestExperts(unittest.TestCase):
    def setUp(self):
        os.environ["AT_CONFIG_DIR"] = tempfile.mkdtemp()   # sem especialidades do usuário

    def tearDown(self):
        os.environ.pop("AT_CONFIG_DIR", None)

    def test_embutidas_validas(self):
        e = experts.carregar({})
        for nome in ("plesk", "cpanel", "proxmox-ve", "proxmox-backup", "docker", "pm2", "imunify360"):
            self.assertIn(nome, e)
            self.assertTrue((e[nome].pasta / "NOTES.md").exists(), nome)
        self.assertTrue(e["proxmox-ve"].hipervisor)
        self.assertEqual(e["proxmox-ve"].upgrade_so, "completo")

    def test_opcoes_do_usuario(self):
        e = experts.carregar({"plesk": {"release": "current"}, "cpanel": {"ativa": False}})
        self.assertIn("--select-release-current", e["plesk"].render(e["plesk"].atualizar))
        self.assertNotIn("cpanel", e)
        with self.assertRaises(config.ConfigError):
            experts.carregar({"plesk": {"inexistente": 1}})
        with self.assertRaises(config.ConfigError):
            x = experts.carregar({"plesk": {"release": "latest; rm -rf /"}})
            x["plesk"].render(x["plesk"].atualizar)

    def test_shell_dolar_chaves_intacto(self):
        e = experts.carregar({})
        self.assertIn("${Version}", e["proxmox-backup"].render(e["proxmox-backup"].versao))

    def test_especialidade_do_usuario_substitui(self):
        d = Path(os.environ["AT_CONFIG_DIR"], "experts", "plesk")
        d.mkdir(parents=True)
        (d / "expert.toml").write_text('nome = "plesk"\ndescricao = "minha"\ntipo = "painel"\n'
                                       'detectar = "true"\n')
        self.assertEqual(experts.carregar({})["plesk"].descricao, "minha")

    def test_scripts_gerados_validos(self):
        e = experts.carregar({})
        for nome, s in (("coleta", collect.script(e)),
                        ("upgrade", apply.script_upgrade(e, list(e)))):
            self.assertNotIn("@@ESPECIALIDADES", s, nome)
            r = subprocess.run(["sh", "-n"], input=s, text=True, capture_output=True)
            self.assertEqual(r.returncode, 0, f"{nome}: {r.stderr}")

    def test_scripts_remotos_sintaxe(self):
        for f in (RAIZ / "remote").glob("*.sh"):
            r = subprocess.run(["sh", "-n", str(f)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f"{f.name}: {r.stderr}")


class TestExtrairCVEs(unittest.TestCase):
    def test_ids_links_texto(self):
        ids, avisos = cves.extrair_cves([
            "https://nvd.nist.gov/vuln/detail/CVE-2024-6387", "cve-2024-3094",
            "falha CVE-2024-6387 e CVE-2023-38408", "nada aqui"], buscar=False)
        self.assertEqual(ids, ["CVE-2024-6387", "CVE-2024-3094", "CVE-2023-38408"])
        self.assertEqual(len(avisos), 1)


class TestRelatorio(unittest.TestCase):
    def test_frota_vazia_e_com_host(self):
        from atualizem import db, report
        os.environ["AT_STATE_DIR"] = tempfile.mkdtemp()
        try:
            con = db.conectar()
            cfg = config.carregar(RAIZ / "config.example.toml")
            self.assertIn("Nada pendente", report.markdown(report.dados(con, cfg.hosts)))
            d = tempfile.mkdtemp()
            Path(d, "c.toml").write_text('[[host]]\nnome = "web"\nendereco = "198.51.100.3"\n')
            hs = config.carregar(Path(d, "c.toml")).hosts
            md = report.markdown(report.dados(con, hs))
            self.assertIn("| ⚪ | web |", md)
            self.assertIn("sem acesso", md)
        finally:
            os.environ.pop("AT_STATE_DIR", None)


FIX = RAIZ / "tests" / "fixtures"
REAIS = ["sh", "awk", "sed", "grep", "sort", "tr", "cut", "head", "tail", "wc", "date", "df", "cat", "ls",
         "dirname", "find", "env", "true", "false"]


def _sistema_falso(comandos):
    """PATH só com ferramentas básicas reais + comandos falsos (para simular FreeBSD/Alpine)."""
    import shutil
    d = Path(tempfile.mkdtemp())
    for c in REAIS:
        r = shutil.which(c)
        if r:
            (d / c).symlink_to(r)
    for nome, corpo in comandos.items():
        (d / nome).write_text("#!/bin/sh\n" + corpo)
        (d / nome).chmod(0o755)
    return d


FREEBSD = {
    "uname": 'case "$1" in -s) echo FreeBSD;; -r) echo 14.1-RELEASE-p5;; -m) echo amd64;; *) echo FreeBSD;; esac',
    "freebsd-version": 'case "$1" in -k) echo 14.1-RELEASE-p6;; *) echo 14.1-RELEASE-p6;; esac',
    "id": "echo 0",
    "hostname": "echo bsd01",
    "sysctl": 'case "$2" in kern.boottime) echo "{ sec = 1700000000, usec = 1 } Tue";; hw.ncpu) echo 4;; '
              'hw.physmem) echo 8589934592;; *) echo none;; esac',
    "sockstat": "true",
    "ifconfig": "true",
    "freebsd-update": "exit 0",
    "pkg": f"""case "$1" in
  audit) [ "$2" = -F ] && exit 0; [ "$2" = -q ] && {{ echo curl-8.4.0; exit 0; }}; cat {FIX}/freebsd/pkg-audit.txt;;
  upgrade) cat {FIX}/freebsd/pkg-upgrade-n.txt;;
  info) exit 1;;
  *) exit 0;;
esac""",
}


class TestFreeBSD(unittest.TestCase):
    def _rodar(self, script, extra_env=None):
        d = _sistema_falso(FREEBSD)
        env = {"PATH": str(d), "AT_OS_RELEASE": str(FIX / "freebsd" / "os-release"), **(extra_env or {})}
        texto = (RAIZ / "remote" / script).read_text()
        r = subprocess.run([str(d / "sh"), "-s"], input=texto, text=True, capture_output=True, env=env)
        return r.stdout

    def test_coleta(self):
        fatos, pacs, stacks, advs = collect.parse(self._rodar("collect.sh"))
        self.assertEqual(fatos["os_id"], "freebsd")
        self.assertEqual(fatos["pkg_mgr"], "pkg")
        self.assertEqual(fatos["reboot_required"], "1")            # kernel instalado ≠ rodando
        p = {x["nome"]: x for x in pacs}
        self.assertEqual((p["curl"]["atual"], p["curl"]["novo"]), ("8.4.0", "8.11.1"))
        self.assertEqual(p["nginx"]["novo"], "1.26.2_1,3")
        self.assertTrue(p["curl"]["seg"])                           # está no pkg audit
        self.assertFalse(p["nginx"]["seg"])
        self.assertIn("FreeBSD-base", p)                            # freebsd-update pendente
        self.assertTrue(p["FreeBSD-base"]["seg"])
        a = {(x["id"], x["pacote"]) for x in advs}
        self.assertIn(("CVE-2023-38545", "curl"), a)
        self.assertIn(("CVE-2024-35195", "py311-requests"), a)
        self.assertIn(("CVE-2099-0001", "sudo"), a)                # sem atualização: "sem correção"

    def test_coleta_pkgbase(self):
        """FreeBSD 15+: base vem em pacotes FreeBSD-*; nada de freebsd-update."""
        cmds = dict(FREEBSD)
        cmds["pkg"] = cmds["pkg"].replace("info) exit 1;;", "info) exit 0;;").replace(
            f"cat {FIX}/freebsd/pkg-upgrade-n.txt",
            f"cat {FIX}/freebsd/pkg-upgrade-n-pkgbase.txt")
        cmds["freebsd-update"] = "echo NAO-DEVIA-RODAR >&2; exit 0"
        d = _sistema_falso(cmds)
        r = subprocess.run([str(d / "sh"), "-s"], input=(RAIZ / "remote" / "collect.sh").read_text(), text=True,
                           capture_output=True, env={"PATH": str(d), "AT_OS_RELEASE": str(FIX / "freebsd" / "os-release")})
        fatos, pacs, _, _ = collect.parse(r.stdout)
        p = {x["nome"]: x for x in pacs}
        self.assertEqual(fatos["freebsd_base"], "pkgbase")
        self.assertNotIn("FreeBSD-base", p)
        self.assertTrue(p["FreeBSD-runtime"]["seg"])
        self.assertNotIn("NAO-DEVIA-RODAR", r.stderr)

    def test_preflight_bloqueia_remocao(self):
        out = self._rodar("preflight.sh", {"AT_MODO": "pre"})
        bloqueios = [l for l in out.splitlines() if l.startswith("B\t")]
        self.assertTrue(any("removeria 1 pacote" in b and "oldthing" in b for b in bloqueios), out)
        self.assertIn("K\tpending\t3", out)

    def test_preflight_appliance(self):
        d = _sistema_falso(FREEBSD)
        # pfSense é detectado por /etc/platform; aqui só garantimos que o script lida sem ele
        out = subprocess.run([str(d / "sh"), "-s"], input=(RAIZ / "remote" / "preflight.sh").read_text(),
                             text=True, capture_output=True, env={"PATH": str(d)}).stdout
        self.assertNotIn("appliance", out)


class TestEditarConfig(unittest.TestCase):
    BASE = """# minha config
[controle]
onde = "local"

[politica]
modo = "relatorio"   # comentário mantido
# reboot = "nunca"

# servidores
[[host]]
nome = "web1"
endereco = "198.51.100.10"
"""

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.c = self.d / "config.toml"
        self.c.write_text(self.BASE)

    def test_adicionar_remover(self):
        from atualizem import editar
        cfg = editar.adicionar_host(self.c, {"nome": "db1", "endereco": "198.51.100.11", "porta": 2222,
                                             "usuario": "admin", "grupo": "cliente-x"})
        h = {x.nome: x for x in cfg.hosts}["db1"]
        self.assertEqual((h.destino, h.porta, h.usuario, h.grupo), ("198.51.100.11", 2222, "admin", "cliente-x"))
        self.assertIn("# minha config", self.c.read_text())
        with self.assertRaises(config.ConfigError):
            editar.adicionar_host(self.c, {"nome": "db1", "endereco": "198.51.100.12"})
        cfg = editar.adicionar_host(self.c, {"nome": "db1", "endereco": "198.51.100.12"}, substituir=True)
        self.assertEqual({x.nome: x for x in cfg.hosts}["db1"].destino, "198.51.100.12")
        self.assertEqual(self.c.read_text().count('nome = "db1"'), 1)
        cfg = editar.remover_host(self.c, "db1")
        self.assertEqual([x.nome for x in cfg.hosts], ["web1"])
        self.assertIn("# servidores", self.c.read_text())

    def test_definir(self):
        from atualizem import editar
        cfg = editar.definir(self.c, "politica", "modo", "tudo")
        self.assertEqual(cfg.politica["modo"], "tudo")
        self.assertIn("# comentário mantido", self.c.read_text())
        cfg = editar.definir(self.c, "politica", "reboot", "perguntar")      # descomenta
        self.assertEqual(cfg.politica["reboot"], "perguntar")
        cfg = editar.definir(self.c, "ssh", "chave", "~/.config/atualizem-tudo/id_ed25519")  # seção nova
        self.assertTrue(cfg.hosts[0].chave.endswith("id_ed25519"))
        self.assertLess(self.c.read_text().index("[ssh]"), self.c.read_text().index("[[host]]"))

    def test_valor_invalido_desfaz(self):
        from atualizem import editar
        antes = self.c.read_text()
        with self.assertRaises(config.ConfigError):
            editar.definir(self.c, "politica", "modo", "tudoooo")
        self.assertEqual(self.c.read_text(), antes)

    def test_ssh_com_chave_dedicada(self):
        from atualizem import editar
        cfg = editar.definir(self.c, "ssh", "chave", "/k/id")
        cfg = editar.definir(self.c, "ssh", "so_chave", True)
        h = cfg.hosts[0]
        cmd = ssh.comando(h, "true")
        self.assertIn("-i", cmd)
        self.assertIn("IdentitiesOnly=yes", cmd)
        self.assertNotIn("-i", ssh.comando(h, "true", sem_chave=True))
        import dataclasses
        j = ssh.comando(dataclasses.replace(h, jump="root@203.0.113.5:2200"), "true")
        pc = next(x for x in j if x.startswith("ProxyCommand="))
        self.assertIn("/k/id", pc)
        self.assertIn("203.0.113.5", pc)
        self.assertNotIn("-J", j)


class TestAvisos(unittest.TestCase):
    def test_telegram_com_segredos_env(self):
        from atualizem import notify, editar
        d = Path(tempfile.mkdtemp())
        (d / "segredos.env").write_text("# comentário\nexport AT_TELEGRAM_TOKEN='123:abc'\n")
        c = d / "config.toml"
        c.write_text("[avisos]\n\n[[host]]\nnome = \"a\"\nendereco = \"198.51.100.1\"\n")
        editar.definir(c, "avisos.telegram", "token", "env:AT_TELEGRAM_TOKEN")
        cfg = editar.definir(c, "avisos.telegram", "chat_id", -1001234)
        enviados = []
        velho_env, velho_post = os.environ.get("AT_CONFIG_DIR"), notify._post
        os.environ["AT_CONFIG_DIR"] = str(d)
        os.environ.pop("AT_TELEGRAM_TOKEN", None)
        notify._post = lambda url, corpo, *a, **k: enviados.append((url, corpo))
        try:
            r = notify.enviar(cfg.avisos, "título", "texto")
        finally:
            notify._post = velho_post
            if velho_env is None:
                os.environ.pop("AT_CONFIG_DIR")
            else:
                os.environ["AT_CONFIG_DIR"] = velho_env
        self.assertEqual(r, [("telegram", True, "")])
        self.assertIn("/bot123:abc/sendMessage", enviados[0][0])
        self.assertIn(b"-1001234", enviados[0][1])


class TestAvisoTexto(unittest.TestCase):
    def test_agrupa_por_cve_com_pacote_e_correcao(self):
        from atualizem import db, report
        os.environ["AT_STATE_DIR"] = tempfile.mkdtemp()
        con = db.conectar()
        ins = ("INSERT INTO vulns (host,id,cve,fonte,pacotes,prioridade,score,cvss,kev,epss,corrigida,resumo) "
               "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)")
        for h in ("web1", "web2"):
            con.execute(ins, (h, "X", "CVE-2024-6387", "osv", "openssh-server openssh-client", "urgente", 99,
                              8.1, 1, 0.99, 1, "race condition no sshd"))
            con.execute("INSERT INTO pacotes (host,nome,atual,novo,seg) VALUES (?,?,?,?,1)",
                        (h, "openssh-server", "1:9.6p1-3", "1:9.6p1-3.4"))
        con.execute(ins, ("db1", "Y", "CVE-2099-0001", "pkg-audit", "sudo", "critica", 50, 9.1, 0, 0.01, 0, ""))
        titulo, texto = report.aviso(con, [{"host": h, "cve": c} for h, c in
                                           (("web1", "CVE-2024-6387"), ("web2", "CVE-2024-6387"),
                                            ("db1", "CVE-2099-0001"))])
        self.assertIn("2 CVE(s) grave(s) nova(s) em 3 servidor(es)", titulo)
        self.assertLess(texto.index("CVE-2024-6387"), texto.index("CVE-2099-0001"))   # KEV primeiro
        self.assertIn("KEV", texto)
        self.assertIn("pacote: openssh-server (+1) 1:9.6p1-3 → 1:9.6p1-3.4", texto)
        self.assertIn("servidores (2): web1, web2", texto)
        self.assertIn("SEM CORREÇÃO", texto)
        self.assertEqual(texto.count("CVE-2024-6387"), 1)                               # agrupado


class TestRevisarConfig(unittest.TestCase):
    def test_lista_so_o_que_falta(self):
        from atualizem import cli
        c = Path(tempfile.mkdtemp()) / "config.toml"
        c.write_text('[politica]\nmodo = "tudo"\n\n[avisos]\ntelegram = { token = "env:X", chat_id = 1 }\n\n'
                     '[[host]]\nnome = "a"\nendereco = "198.51.100.1"\n')
        resumo, faltando = cli.revisar_config(c)
        chaves = {(s, k) for s, k, _, _ in faltando}
        self.assertEqual(resumo["hosts"], 1)
        self.assertIn(("ssh", "chave"), chaves)
        self.assertIn(("politica", "reboot"), chaves)
        self.assertNotIn(("politica", "modo"), chaves)
        self.assertFalse(any(s == "avisos" for s, _ in chaves))     # já tem canal
        self.assertFalse(any(k == "nome" for _, k in chaves))        # [[host]] não entra


class TestKernel(unittest.TestCase):
    def test_metapacotes(self):
        from atualizem.plan import KERNEL_FONTE, KERNEL_META
        self.assertTrue(KERNEL_FONTE.match("linux-image-6.1.0-30-amd64"))
        self.assertFalse(KERNEL_FONTE.match("libc6"))
        for m in ("linux-image-amd64", "linux-headers-generic", "linux-image-virtual-hwe-24.04"):
            self.assertTrue(KERNEL_META.match(m), m)
        self.assertFalse(KERNEL_META.match("linux-image-6.1.0-30-amd64"))


class TestSemDadosPessoais(unittest.TestCase):
    """O repositório é público: nada de IP privado ou nome de cliente nos arquivos versionados."""

    def test_sem_ips_privados(self):
        padrao = re.compile(r"\b(10\.\d+\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+)\b")
        for f in RAIZ.rglob("*"):
            if f.is_file() and ".git" not in f.parts and f.suffix in (".py", ".md", ".toml", ".sh"):
                achados = [m.group(0) for m in padrao.finditer(f.read_text(errors="ignore"))]
                self.assertEqual(achados, [], f"{f.relative_to(RAIZ)}: {achados}")


if __name__ == "__main__":
    unittest.main()
