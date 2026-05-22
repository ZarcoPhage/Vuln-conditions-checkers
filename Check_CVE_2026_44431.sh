#!/usr/bin/env bash
# CVE-2026-44431 — urllib3 ProxyManager sensitive header exposure
# Detecta: import de ProxyManager + uso de connection_from_url().urlopen con assert_same_host=False
# Solo lectura. No genera tráfico. No modifica nada.

R='\033[91m' Y='\033[93m' G='\033[92m' W='\033[97m' D='\033[0m'

SEARCH_PATHS=(
    "/var/www"
    "/opt"
    "/srv"
    "/app"
    "/home"
    "/usr/local/lib"
    "/usr/lib"
    "/etc"
    "/root"
)

# ── Recolectar archivos .py ───────────────────────────────────
echo -e "\n${W}[BÚSQUEDA DE ARCHIVOS .py]${D}"

py_files=()
for p in "${SEARCH_PATHS[@]}"; do
    [[ ! -d "$p" ]] && continue
    while IFS= read -r -d '' f; do
        py_files+=("$f")
    done < <(find "$p" -name "*.py" -print0 2>/dev/null)
done

mapfile -t py_files < <(printf '%s\n' "${py_files[@]}" | sort -u)

if [[ ${#py_files[@]} -eq 0 ]]; then
    echo -e "  ${Y}[?] No se encontraron archivos .py en las rutas estándar${D}\n"
    exit 1
fi

echo -e "  ${W}Archivos .py encontrados: ${#py_files[@]}${D}"

# ── Análisis por archivo ──────────────────────────────────────
echo -e "\n${W}[ANÁLISIS]${D}"

found=0

for f in "${py_files[@]}"; do
    [[ ! -r "$f" ]] && continue

    # Condición 1: ProxyManager importado o referenciado
    import_match=$(grep -nP '(from urllib3.*import.*ProxyManager|import urllib3.*|urllib3\.ProxyManager)' "$f" 2>/dev/null)
    [[ -z "$import_match" ]] && continue

    # Condición 2: uso de connection_from_url().urlopen(..., assert_same_host=False)
    usage_match=$(grep -nP 'connection_from_url\s*\(.*\)\s*\.urlopen\s*\(.*assert_same_host\s*=\s*False' "$f" 2>/dev/null)
    [[ -z "$usage_match" ]] && continue

    # Ambas condiciones presentes en el mismo archivo
    echo -e "\n  ${R}[VULNERABLE] $f${D}"

    echo -e "  ${W}  Import/referencia ProxyManager:${D}"
    while IFS= read -r line; do
        lineno=$(echo "$line" | cut -d: -f1)
        content=$(echo "$line" | cut -d: -f2- | sed 's/^[[:space:]]*//')
        echo -e "    Línea ${lineno}: ${content:0:80}"
    done <<< "$import_match"

    echo -e "  ${W}  Uso vulnerable (connection_from_url + assert_same_host=False):${D}"
    while IFS= read -r line; do
        lineno=$(echo "$line" | cut -d: -f1)
        content=$(echo "$line" | cut -d: -f2- | sed 's/^[[:space:]]*//')
        echo -e "    Línea ${lineno}: ${content:0:80}"
    done <<< "$usage_match"

    found=1
done

[[ $found -eq 0 ]] && echo -e "  ${G}[✓] No se detectaron condiciones de vulnerabilidad${D}"

# ── Veredicto ─────────────────────────────────────────────────
echo -e "\n${W}[VEREDICTO CVE-2026-44431]${D}"

if [[ $found -eq 1 ]]; then
    echo -e "  ${R}POTENCIALMENTE VULNERABLE— ProxyManager importado + connection_from_url().urlopen(assert_same_host=False): explotable${D}"
else
    echo -e "  ${G}INFO    — No se detectaron condiciones de explotación${D}"
fi
echo