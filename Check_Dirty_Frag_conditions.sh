#!/usr/bin/env bash
# CVE-2026-43500/43284 — Dirty Frag
# Chequea: user namespaces + módulos esp4/esp6/rxrpc
# Solo lectura. No genera tráfico. No modifica nada.

R='\033[91m' Y='\033[93m' G='\033[92m' W='\033[97m' D='\033[0m'

# ── 1. Versión del kernel ─────────────────────────────────────
echo -e "\n${W}[VERSION KERNEL]${D}"
echo -e "  ${W}$(uname -r)${D}"
echo -e "  ${Y}[!] Verifica en el tracker de tu distribución si incluye parches de mayo 2026${D}"

# ── 2. User Namespaces ────────────────────────────────────────
echo -e "\n${W}[USER NAMESPACES]${D}"

usens_vuln=0

if [[ -f /proc/sys/user/max_user_namespaces ]]; then
    max=$(cat /proc/sys/user/max_user_namespaces)
    if [[ "$max" -gt 0 ]]; then
        echo -e "  ${R}[!] max_user_namespaces = $max — condición vulnerable${D}"
        usens_vuln=1
    else
        echo -e "  ${G}[✓] max_user_namespaces = 0 — vector ESP mitigado${D}"
    fi
fi

if [[ -f /proc/sys/kernel/unprivileged_userns_clone ]]; then
    clone=$(cat /proc/sys/kernel/unprivileged_userns_clone)
    if [[ "$clone" -eq 1 ]]; then
        echo -e "  ${R}[!] unprivileged_userns_clone = 1 — condición vulnerable${D}"
        usens_vuln=1
    else
        echo -e "  ${G}[✓] unprivileged_userns_clone = 0 — deshabilitado${D}"
    fi
fi

# ── 3. Módulos esp4 / esp6 / rxrpc ───────────────────────────
echo -e "\n${W}[MODULOS]${D}"

mod_vuln=0

for mod in esp4 esp6 rxrpc; do
    if lsmod 2>/dev/null | grep -q "^${mod}\s"; then
        echo -e "  ${R}[CARGADO]     $mod — activo en memoria${D}"
        mod_vuln=1
        continue
    fi

    check=$(modprobe -n -v "$mod" 2>/dev/null)
    if echo "$check" | grep -qE "install /bin/(false|true)"; then
        echo -e "  ${G}[BLOQUEADO]   $mod — en blocklist${D}"
    elif echo "$check" | grep -q "\.ko"; then
        echo -e "  ${R}[DISPONIBLE]  $mod — no cargado pero puede cargarse dinámicamente${D}"
        mod_vuln=1
    else
        echo -e "  ${Y}[NO HALLADO]  $mod — no disponible en este kernel${D}"
    fi
done

# ── Veredicto ─────────────────────────────────────────────────
echo -e "\n${W}[VEREDICTO CVE-2026-43284 CVE-2026-43500]${D}"

if [[ $usens_vuln -eq 1 && $mod_vuln -eq 1 ]]; then
    echo -e "  ${R}POTENCIALMENTE VULNERABLE — User namespaces + módulos accesibles: condiciones completas para explotación local${D}"
    echo -e "\n  ${W}Mitigación sin reinicio:${D}\n"
    echo -e "  ${Y}echo -e \"install esp4 /bin/false\\n  install esp6 /bin/false\\n  install rxrpc /bin/false\" | sudo tee /etc/modprobe.d/dirtyfrag-blacklist.conf${D}"
elif [[ $mod_vuln -eq 1 ]]; then
    echo -e "  ${Y}PARCIALMENTE VULNERABLE   — Módulos accesibles pero user namespaces deshabilitados (variante ESP mitigada)${D}"
else
    echo -e "  ${G}BAJO    — Condiciones locales de explotación no presentes${D}"
fi
echo