

Script de reconocimiento, enumeración y auditoría web en Bash para Kali Linux.
Menú interactivo, instalación automática de dependencias y **todos los resultados guardados dentro de la propia carpeta del script**: no deja basura en tu `$HOME`.

> Autor y programador: **webwbhack**

---

## Características

- 21 módulos de pentesting en un único archivo.
- Confinamiento total de rutas: `HOME`, `TMPDIR` y salidas se redirigen al directorio del script.
- Detección de herramientas ausentes con instalación guiada vía `apt`.
- `sudo` solo cuando la técnica lo requiere (SYN scan, `hping3`, `arp-scan`).
- Validación estricta de URL, host, dominio e IP en todas las entradas.
- Registro de cada ejecución en `output/logs/` para trazabilidad.
- Salida con colores rojo, azul oscuro y verde.

## Menú

| Opción | Módulo | Herramienta |
|--------|--------|-------------|
| 01 | Inyección SQL | sqlmap |
| 02 | Ping / descubrimiento de host | nmap |
| 03 | Búsqueda de username | curl / sherlock |
| 04 | DoS / DDoS a sitio web | hping3, ab, slowloris |
| 05 | Metadatos EXIF de imagen | exiftool |
| 06 | IP privada y pública | ip, curl |
| 07 | Dispositivos en la red Wi-Fi | arp-scan, nmap |
| 08 | Información de una IP | ip-api, whois, dig |
| 09 | Información de un teléfono | phonenumbers |
| 10 | Escaneo de URL | nmap |
| 11 | Reconocimiento de dominio | whois, dig, whatweb |
| 12 | Subdominios | subfinder, crt.sh |
| 13 | Registro de dominio | whois |
| 14 | Registros DNS | dig |
| 15 | Camuflaje / acortado de URL | tinyurl, is.gd, v.gd |
| 16 | Escaneo de puertos y servicios | nmap |
| 17 | Directorios y archivos ocultos | gobuster |
| 18 | Cabeceras y tecnologías web | curl, whatweb |
| 19 | Vulnerabilidades web | nikto |
| 20 | Generador de reverse shells | bash, nc, python, php, powershell |
| 21 | Certificado SSL/TLS | openssl, sslscan |
| 00 | Salir | — |

## Requisitos

- Kali Linux o Debian derivado con `bash` 5+.
- `curl`, `nmap`, `whois`, `dig` (dnsutils).
- Opcionales, el script ofrece instalarlos: `sqlmap`, `exiftool`, `arp-scan`, `hping3`, `nikto`, `whatweb`, `gobuster`, `subfinder`, `jq`, `sslscan`, `apache2-utils`, `python3-phonenumbers`.

## Instalación

```bash
git clone https://github.com/webwbhack/scan-vuln-lite.git
cd scan-vuln-lite
chmod +x scan-vuln-lite.sh
