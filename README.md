# entrega-3
## alunos
FELISBERTO FREIRE
VINICIUS DE OLIVEIRA
JOSE RAMON

objetivo : criar um programa para avaliar quais servicos de um ambiente de homologacao estao expostos

# o que utilizamos
Utilizamos o Nmap para verificar as portas  TCP com o endereco de ip do computador.
O python interpreta os resultados, comparando as portas encotradas com as portas esperadas  e gera um relatorio com possiveis riscos e recomendacoes de seguranca.


## resultado da verredura
Conforme amostra o video, apos a varredura nenhuma porta foi detectada dentro do escopo de varredura.O resultado pode estar relacionado à ausência de serviços ativos ou ao bloqueio das conexões pelo firewall.
 
## Tecnologias utilizadas

Python

Nmap

Biblioteca subprocess

Biblioteca ipaddress

Biblioteca xml.etree.ElementTree