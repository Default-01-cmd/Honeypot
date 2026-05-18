# Python Honeypot Lab

Honeypot defensivo e simples para rodar em uma VM alvo no VirtualBox. Ele registra credenciais tentadas e comandos digitados, mas nunca executa comandos reais.

## Estrutura

- `ssh_honeypot.py`: honeypot SSH real usando Paramiko, compatível com cliente `ssh`.
- `honeypot.py`: servidor TCP assíncrono com sessão SSH falsa, útil para testes com `nc`.
- `logs/*.jsonl`: arquivos de eventos criados automaticamente ao rodar.

## Rodar na VM alvo

```bash
cd honeypot_py
sudo apt update
sudo apt install -y python3-venv python3-pip
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 ssh_honeypot.py --host 0.0.0.0 --port 2222
```

Teste local dentro da VM:

```bash
ssh teste@127.0.0.1 -p 2222
```

Teste a partir da máquina host:

```bash
ssh teste@IP_DA_VM -p 2222
```

## VirtualBox

Use uma VM isolada para ser o alvo.

Opção recomendada para laboratório:

1. Configure a placa de rede da VM como `Host-only Adapter`.
2. Descubra o IP da VM:

   ```bash
   ip addr
   ```

3. Rode o honeypot na VM:

   ```bash
   python3 ssh_honeypot.py --host 0.0.0.0 --port 2222
   ```

4. Do host, conecte no IP da VM:

   ```bash
   ssh teste@IP_DA_VM -p 2222
   ```

Se quiser expor como porta 22 dentro da VM, prefira redirecionar com firewall ou rodar com privilégios apenas no laboratório. A porta padrão `2222` evita precisar de root.

## Modo TCP simples

Sem dependências externas:

```bash
python3 honeypot.py --host 0.0.0.0 --port 2222
```

Teste com:

```bash
nc IP_DA_VM 2222
```

## Ver logs

```bash
tail -f logs/ssh-events.jsonl
```

Cada linha é um JSON, por exemplo:

```json
{"ts":"2026-05-18T12:00:00+00:00","event":"auth_attempt","peer":"192.168.56.1:50123","username":"root","password":"toor"}
```

## Segurança do laboratório

- Não rode isso em rede pública sem isolamento e monitoramento.
- Não execute comandos recebidos do cliente.
- Use snapshot da VM antes dos testes.
- Use rede `Host-only` quando o objetivo for só estudar comportamento.
- Se usar `NAT` com port forwarding, exponha apenas as portas necessárias.

## Próximos upgrades

- Fingerprinting de IP e user-agent/banner.
- Rotação de logs.
- Dashboard local para consultar tentativas.
- Serviço `systemd` para iniciar junto com a VM.
- Outros protocolos falsos, como HTTP admin panel, FTP ou Telnet.
