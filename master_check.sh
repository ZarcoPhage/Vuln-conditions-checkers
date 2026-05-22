#!/usr/bin/env bash
# Script maestro de auditoría de vulnerabilidades
# Ejecuta todos los scripts de chequeo en secuencia

R='\033[91m' Y='\033[93m' G='\033[92m' W='\033[97m' B='\033[94m' D='\033[0m'

SCRIPTS=(
    "Check_Copy_Fail.sh"
    "Check_CVE_2026_42945.sh"
    "Check_CVE_2026_44431.sh"
    "Check_CVE_2026_44432.sh"
    "Check_Dirty_Frag_conditions.sh"
    "Check_pack2theroot.sh"
)

CVE_LABELS=(
    "CVE-2026-31431  — Copy Fail (algif_aead kernel exploit)"
    "CVE-2026-42945  — NGINX ngx_http_rewrite_module heap overflow"
    "CVE-2026-44431  — urllib3 ProxyManager sensitive header exposure"
    "CVE-2026-44432  — urllib3 streaming API decompression DoS"
    "CVE-2026-43500/43284 — Dirty Frag (ESP-in-UDP kernel)"
    "CVE-2026-41651  — Pack2TheRoot (PackageKit TOCTOU)"
)

# ── Argumentos ────────────────────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BASE_PATH=""
NGINX_CONF=""

usage() {
    echo -e "\nUso: $0 [opciones]"
    echo "  --script-dir  <ruta>   Directorio donde están los scripts (default: mismo dir que este script)"
    echo "  --base-path   <ruta>   Ruta base para escaneo de archivos .py (CVE-2026-44431)"
    echo "  --nginx-conf  <ruta>   Ruta al nginx.conf (CVE-2026-42945)"
    echo
    exit 1
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --script-dir)  SCRIPT_DIR="$2";  shift 2 ;;
        --base-path)   BASE_PATH="$2";   shift 2 ;;
        --nginx-conf)  NGINX_CONF="$2";  shift 2 ;;
        -h|--help)     usage ;;
        *)             echo "Opción desconocida: $1"; usage ;;
    esac
done

# ── Banner ────────────────────────────────────────────────────
echo -e "\n${B}╔══════════════════════════════════════════════════════════╗"
echo -e "║         Auditoría Maestro de Vulnerabilidades            ║"
echo -e "╚══════════════════════════════════════════════════════════╝${D}"
echo -e "  ${W}Directorio de scripts : $SCRIPT_DIR${D}"
[[ -n "$BASE_PATH"  ]] && echo -e "  ${W}Base path (.py)       : $BASE_PATH${D}"
[[ -n "$NGINX_CONF" ]] && echo -e "  ${W}NGINX conf            : $NGINX_CONF${D}"
echo -e "  ${W}Fecha                 : $(date '+%Y-%m-%d %H:%M:%S')${D}"

# ── Verificar scripts disponibles ────────────────────────────
echo -e "\n${W}[VERIFICACIÓN DE SCRIPTS]${D}"
missing=0
for script in "${SCRIPTS[@]}"; do
    path="$SCRIPT_DIR/$script"
    if [[ -f "$path" ]]; then
        echo -e "  ${G}[✓]${D} $script"
    else
        echo -e "  ${R}[✗]${D} $script — no encontrado en $SCRIPT_DIR"
        missing=1
    fi
done

if [[ $missing -eq 1 ]]; then
    echo -e "\n  ${Y}[!] Uno o más scripts no encontrados — verifica que estén en $SCRIPT_DIR${D}\n"
fi

# ── Ejecución de cada script ──────────────────────────────────
declare -A results

for i in "${!SCRIPTS[@]}"; do
    script="${SCRIPTS[$i]}"
    label="${CVE_LABELS[$i]}"
    path="$SCRIPT_DIR/$script"

    echo -e "\n${B}$(printf '═%.0s' {1..60})${D}"
    echo -e "${B}  $label${D}"
    echo -e "${B}$(printf '═%.0s' {1..60})${D}"

    if [[ ! -f "$path" ]]; then
        echo -e "  ${Y}[?] Script no encontrado — omitido${D}"
        results["$script"]="OMITIDO"
        continue
    fi

    if [[ ! -x "$path" ]]; then
        chmod +x "$path"
    fi

    # Pasar argumentos específicos según el script
    case "$script" in
        Check_CVE_2026_42945.sh)
            if [[ -n "$NGINX_CONF" ]]; then
                bash "$path" "$NGINX_CONF"
            else
                bash "$path"
            fi
            ;;
        Check_CVE_2026_44431.sh)
            if [[ -n "$BASE_PATH" ]]; then
                bash "$path" "$BASE_PATH"
            else
                echo -e "  ${Y}[!] --base-path no especificado — omitiendo escaneo de .py${D}"
                results["$script"]="OMITIDO"
                continue
            fi
            ;;
        *)
            bash "$path"
            ;;
    esac

    exit_code=$?
    results["$script"]=$([[ $exit_code -eq 0 ]] && echo "OK" || echo "ERROR($exit_code)")
done

# ── Resumen final ─────────────────────────────────────────────
echo -e "\n${B}╔══════════════════════════════════════════════════════════╗"
echo -e "║                   Resumen de ejecución                  ║"
echo -e "╚══════════════════════════════════════════════════════════╝${D}"

for i in "${!SCRIPTS[@]}"; do
    script="${SCRIPTS[$i]}"
    label="${CVE_LABELS[$i]}"
    status="${results[$script]:-EJECUTADO}"

    case "$status" in
        OK|EJECUTADO)  color=$G; icon="✓" ;;
        OMITIDO)       color=$Y; icon="?" ;;
        ERROR*)        color=$R; icon="✗" ;;
        *)             color=$W; icon=" " ;;
    esac

    echo -e "  ${color}[${icon}]${D} ${W}${label}${D}"
done

echo -e "\n  ${W}Fin de auditoría: $(date '+%Y-%m-%d %H:%M:%S')${D}\n"