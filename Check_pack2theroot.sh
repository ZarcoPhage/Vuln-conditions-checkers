#!/usr/bin/env bash
# CVE-2026-41651 — Pack2TheRoot (PackageKit TOCTOU)
# Chequea: servicio activo + versión vulnerable + D-Bus expuesto + política Polkit
# Solo lectura. No genera tráfico. No modifica nada.

R='\033[91m' Y='\033[93m' G='\033[92m' W='\033[97m' D='\033[0m'

pk_active=0
version_vuln=0
dbus_exposed=0
polkit_vuln=0
pk_version=""

# ── 1. Estado del servicio PackageKit ────────────────────────
echo -e "\n${W}[PACKAGEKIT]${D}"

if command -v systemctl &>/dev/null; then
    state=$(systemctl is-active packagekit.service 2>/dev/null)
    if [[ "$state" == "active" ]]; then
        echo -e "  ${R}[!] packagekit.service ACTIVO${D}"
        pk_active=1
    else
        echo -e "  ${G}[✓] packagekit.service inactivo (estado: $state)${D}"
    fi
else
    echo -e "  ${Y}[?] systemctl no disponible — estado no verificable${D}"
    pk_active=1
fi

# ── 2. Versión de PackageKit ──────────────────────────────────
echo -e "\n${W}[VERSION PackageKit]${D}"

if command -v pkcon &>/dev/null; then
    pk_version=$(pkcon --version 2>/dev/null | awk '{print $2}')
    if [[ -n "$pk_version" ]]; then
        echo -e "  ${W}Versión detectada: $pk_version${D}"
        min_v="1.0.2"
        max_v="1.3.4"
        # En rango si >= 1.0.2 y <= 1.3.4
        lo=$(printf '%s\n' "$min_v" "$pk_version" | sort -V | head -1)
        hi=$(printf '%s\n' "$pk_version" "$max_v" | sort -V | head -1)
        if [[ "$lo" == "$min_v" && "$hi" == "$pk_version" ]]; then
            echo -e "  ${R}[VULNERABLE] $pk_version — rango afectado: 1.0.2 - 1.3.4${D}"
            version_vuln=1
        else
            echo -e "  ${G}[OK] $pk_version — fuera del rango afectado${D}"
        fi
    else
        echo -e "  ${Y}[?] No se pudo determinar la versión con pkcon${D}"
    fi
else
    echo -e "  ${G}[✓] pkcon no instalado — PackageKit probablemente ausente${D}"
fi

# ── 3. Exposición en D-Bus ────────────────────────────────────
echo -e "\n${W}[D-Bus]${D}"

if command -v busctl &>/dev/null; then
    if busctl status org.freedesktop.PackageKit &>/dev/null; then
        echo -e "  ${R}[!] org.freedesktop.PackageKit expuesto y accesible en D-Bus${D}"
        dbus_exposed=1
    else
        echo -e "  ${G}[✓] org.freedesktop.PackageKit no responde en D-Bus${D}"
    fi
else
    echo -e "  ${Y}[?] busctl no disponible — exposición D-Bus no verificable${D}"
fi

# ── 4. Política Polkit ────────────────────────────────────────
echo -e "\n${W}[POLKIT]${D}"

if command -v pkaction &>/dev/null; then
    action="org.freedesktop.packagekit.package-install-local"
    policy=$(pkaction --action-id "$action" --verbose 2>/dev/null)
    if echo "$policy" | grep -q "implicit active:.*yes"; then
        echo -e "  ${R}[!] '$action' permite ejecución sin contraseña (implicit active: yes)${D}"
        polkit_vuln=1
    elif echo "$policy" | grep -q "implicit active:.*auth_admin_keep"; then
        echo -e "  ${R}[!] Polkit retiene autenticación admin (auth_admin_keep) — ventana de explotación presente${D}"
        polkit_vuln=1
    else
        echo -e "  ${G}[✓] Polkit requiere auth_admin estricto o deniega la acción${D}"
    fi
else
    echo -e "  ${Y}[?] pkaction no disponible — política Polkit no verificable${D}"
fi

# ── Veredicto ─────────────────────────────────────────────────
echo -e "\n${W}[VEREDICTO CVE-2026-41651]${D}"

if [[ $pk_active -eq 1 && $version_vuln -eq 1 && $dbus_exposed -eq 1 && $polkit_vuln -eq 1 ]]; then
    echo -e "  ${R}POTENCIALMENTE VULNERABLE — Todas las condiciones presentes → escalación local a root posible${D}"
    echo -e "\n  ${W}Mitigación sin actualización:${D}"
    echo -e "  ${Y}  sudo systemctl stop packagekit.service${D}"
    echo -e "  ${Y}  sudo systemctl mask packagekit.service${D}"
elif [[ $version_vuln -eq 0 && -n "$pk_version" ]]; then
    echo -e "  ${G} INFO — Versión parcheada — no vulnerable${D}"
elif [[ $pk_active -eq 0 && $dbus_exposed -eq 0 ]]; then
    echo -e "  ${G} INFO — Servicio inactivo e inaccesible — no explotable actualmente${D}"
else
    echo -e "  ${Y} PARCIALMENTE VULNERABLE — Condiciones parciales detectadas — actualizar PackageKit o revisar Polkit${D}"
fi
echo