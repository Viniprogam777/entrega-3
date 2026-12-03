
import subprocess
import ipaddress
import xml.etree.ElementTree as ET
import tempfile
import os
from datetime import datetime

# =====================================
# 1. REGISTRO DA AUTORIZACAO
# =====================================

print("=== VARREDURA DE PORTAS E SERVICOS ===")

responsavel = input("Nome do responsavel: ")
autorizacao = input("Quem autorizou a analise? ")
objetivo = input("Objetivo da analise: ")

confirmacao = input(
    "Voce tem autorizacao para analisar essa maquina? (sim/nao): "
).lower()

if confirmacao != "sim":
    print("Analise cancelada: autorizacao nao confirmada.")
    exit()


# =====================================
# 2. DEFINICAO DO ESCOPO
# =====================================

ip = input("IP da maquina de laboratorio: ")

try:
    endereco = ipaddress.ip_address(ip)

    if not endereco.is_private:
        print("Utilize somente um IP privado do laboratorio.")
        exit()

except ValueError:
    print("Endereco IP invalido.")
    exit()


# Portas que serao verificadas
portas = input(
    "Portas para verificar (ex: 22,80,443): "
)

lista_portas = portas.split(",")

for porta in lista_portas:
    if not porta.strip().isdigit():
        print("Porta invalida.")
        exit()

    numero = int(porta)

    if numero < 1 or numero > 65535:
        print("Porta fora do intervalo permitido.")
        exit()

if len(lista_portas) > 100:
    print("Limite de 100 portas por varredura.")
    exit()


# =====================================
# 3. PORTAS NECESSARIAS
# =====================================

necessarias = input(
    "Portas que deveriam estar abertas (ex: 22,80): "
)

if necessarias.strip():
    portas_necessarias = set(
        int(p.strip()) for p in necessarias.split(",")
    )
else:
    portas_necessarias = set()


# =====================================
# 4. EXECUCAO DO NMAP
# =====================================

print("\nIniciando varredura autorizada...")

arquivo_xml = tempfile.NamedTemporaryFile(
    suffix=".xml", delete=False
)

caminho_xml = arquivo_xml.name
arquivo_xml.close()

comando = [
    "nmap",
    "-sT",
    "-sV",
    "--version-light",
    "-T2",
    "-p", ",".join(lista_portas),
    "-oX", caminho_xml,
    ip
]

try:
    resultado = subprocess.run(
        comando,
        capture_output=True,
        text=True,
        timeout=300
    )

    if resultado.returncode != 0:
        print("Erro ao executar o Nmap.")
        print(resultado.stderr)
        exit()

    arvore = ET.parse(caminho_xml)
    raiz = arvore.getroot()

except FileNotFoundError:
    print("Nmap nao encontrado. Instale o Nmap.")
    exit()

except subprocess.TimeoutExpired:
    print("A varredura demorou demais.")
    exit()

finally:
    if os.path.exists(caminho_xml):
        os.remove(caminho_xml)


# =====================================
# 5. LEITURA DOS RESULTADOS
# =====================================

servicos = []

for porta in raiz.findall(".//port"):

    estado = porta.find("state")

    if estado is None:
        continue

    if estado.get("state") != "open":
        continue

    numero = int(porta.get("portid"))
    protocolo = porta.get("protocol")

    servico = porta.find("service")

    if servico is not None:
        nome = servico.get("name", "desconhecido")
        versao = servico.get("version", "")
        produto = servico.get("product", "")
    else:
        nome = "desconhecido"
        versao = ""
        produto = ""

    servicos.append({
        "porta": numero,
        "protocolo": protocolo,
        "nome": nome,
        "produto": produto,
        "versao": versao
    })


# =====================================
# 6. ANALISE DE RISCOS
# =====================================

relatorio = []

for item in servicos:

    porta = item["porta"]
    nome = item["nome"]

    risco = "Baixo"
    recomendacao = "Verificar se o servico e necessario."

    # Porta encontrada que nao estava prevista
    if porta not in portas_necessarias:
        risco = "Medio"
        recomendacao = (
            "Verificar necessidade e restringir ou fechar "
            "a porta se nao for utilizada."
        )

    # Servicos de acesso remoto
    if porta == 22 or nome == "ssh":
        risco = "Alto"
        recomendacao = (
            "Verificar autenticacao SSH, desativar login "
            "root remoto, preferir chaves e restringir "
            "o acesso por firewall."
        )

    if porta in [23, 21]:
        risco = "Alto"
        recomendacao = (
            "Avaliar substituicao por protocolo seguro "
            "e desativar se nao for necessario."
        )

    if porta == 3389:
        risco = "Alto"
        recomendacao = (
            "Restringir RDP a redes autorizadas e "
            "utilizar autenticacao forte."
        )

    if porta not in portas_necessarias:
        recomendacao += (
            " Porta nao consta na lista de servicos esperados."
        )

    relatorio.append({
        "porta": porta,
        "protocolo": item["protocolo"],
        "servico": nome,
        "produto": item["produto"],
        "versao": item["versao"],
        "risco": risco,
        "recomendacao": recomendacao
    })


# =====================================
# 7. GERACAO DO RELATORIO
# =====================================

nome_arquivo = "relatorio_varredura.txt"

with open(nome_arquivo, "w", encoding="utf-8") as arquivo:

    arquivo.write("RELATORIO DE VARREDURA\n")
    arquivo.write("=" * 40 + "\n")

    arquivo.write(f"Data: {datetime.now()}\n")
    arquivo.write(f"Responsavel: {responsavel}\n")
    arquivo.write(f"Autorizacao: {autorizacao}\n")
    arquivo.write(f"Objetivo: {objetivo}\n")
    arquivo.write(f"IP analisado: {ip}\n")
    arquivo.write(f"Portas verificadas: {portas}\n\n")

    arquivo.write("EVIDENCIAS E RESULTADOS\n")
    arquivo.write("=" * 40 + "\n")

    if not relatorio:
        arquivo.write("Nenhuma porta aberta encontrada.\n")

    for item in relatorio:

        arquivo.write(
            f"\nPorta: {item['porta']}\n"
        )

        arquivo.write(
            f"Protocolo: {item['protocolo']}\n"
        )

        arquivo.write(
            f"Servico: {item['servico']}\n"
        )

        arquivo.write(
            f"Produto: {item['produto']}\n"
        )

        arquivo.write(
            f"Versao: {item['versao']}\n"
        )

        arquivo.write(
            f"Risco: {item['risco']}\n"
        )

        arquivo.write(
            f"Recomendacao: {item['recomendacao']}\n"
        )

    arquivo.write("\n" + "=" * 40)
    arquivo.write("\nFIM DO RELATORIO\n")


print("\nVarredura concluida!")
print(f"Relatorio salvo em: {nome_arquivo}")
