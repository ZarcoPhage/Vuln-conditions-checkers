#!/usr/bin/env bash
# CVE-2026-31431 — Copy Fail
# Chequea: versión kernel + AF_ALG + módulo algif_aead + permisos setuid
# Solo lectura. No genera tráfico. No modifica nada.

R='\033[91m' Y='\033[93m' G='\033[92m' W='\033[97m' D='\033[0m'

# ── 1. Versión del kernel ─────────────────────────────────────
echo -e "\n${W}[VERSION KERNEL]${D}"
echo -e "  ${W}$(uname -r)${D}"
echo -e "  ${Y}[!] Verifica si esta versión es anterior a los parches de abril 2026 en tu distribución${D}"

# ── 2. Soporte AF_ALG ─────────────────────────────────────────
echo -e "\n${W}[AF_ALG]${D}"

af_alg_vuln=0

if command -v python3 &>/dev/null; then
    if python3 -c "import socket; exit(0) if hasattr(socket, 'AF_ALG') else exit(1)" 2>/dev/null; then
        echo -e "  ${R}[!] Sockets AF_ALG soportados — condición presente${D}"
        af_alg_vuln=1
    else
        echo -e "  ${G}[✓] AF_ALG no soportado o restringido${D}"
    fi
else
    echo -e "  ${Y}[?] Python3 no disponible — AF_ALG no verificable, asumido presente${D}"
    af_alg_vuln=1
fi

# ── 3. Módulo algif_aead ──────────────────────────────────────
echo -e "\n${W}[MODULO algif_aead]${D}"

mod_vuln=0
mod="algif_aead"

if lsmod 2>/dev/null | grep -q "^${mod}\s"; then
    echo -e "  ${R}[CARGADO]    $mod — activo en memoria${D}"
    mod_vuln=1
else
    check=$(modprobe -n -v "$mod" 2>/dev/null)
    if echo "$check" | grep -qE "install /bin/(false|true)"; then
        echo -e "  ${G}[BLOQUEADO]  $mod — en blocklist${D}"
    elif echo "$check" | grep -q "\.ko"; then
        echo -e "  ${R}[DISPONIBLE] $mod — puede ser cargado dinámicamente${D}"
        mod_vuln=1
    else
        echo -e "  ${Y}[NO HALLADO] $mod — no disponible en este kernel${D}"
    fi
fi

# ── 4. Permisos sobre binario setuid ─────────────────────────
echo -e "\n${W}[BINARIO SETUID]${D}"

file_vuln=0
target="/usr/bin/su"

if [[ -f "$target" ]]; then
    if [[ -r "$target" ]]; then
        echo -e "  ${R}[!] Lectura permitida sobre $target — condición presente${D}"
        file_vuln=1
    else
        echo -e "  ${G}[✓] Sin permisos de lectura sobre $target${D}"
    fi
else
    echo -e "  ${Y}[?] $target no encontrado — un atacante podría buscar otros binarios setuid${D}"
fi

# ── Veredicto ─────────────────────────────────────────────────
echo -e "\n${W}[VEREDICTO CVE-2026-31431]${D}"

if [[ $mod_vuln -eq 1 && $af_alg_vuln -eq 1 && $file_vuln -eq 1 ]]; then
    echo -e "  ${R}POTENCIALMENTE VULNERABLE — Todas las condiciones presentes: explotación local de kernel posible${D}"
    echo -e "\n  ${W}Mitigación sin reinicio:${D}"
    echo -e "  ${Y}  echo \"install algif_aead /bin/false\" | sudo tee /etc/modprobe.d/copyfail-blacklist.conf${D}"
    echo -e "  ${Y}  sudo rmmod algif_aead 2>/dev/null${D}"
elif [[ $mod_vuln -eq 0 ]]; then
    echo -e "  ${G}INFO — Módulo algif_aead bloqueado o ausente — vector neutralizado${D}"
else
    echo -e "  ${Y}PARCIALMENTE VULNERABLE — Condiciones parciales detectadas — revisar puntos en alerta${D}"
fi
echo