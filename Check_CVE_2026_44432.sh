#!/usr/bin/env bash
# CVE-2026-44432 — urllib3 streaming API decompression DoS
# Chequea: versión urllib3 + brotli instalado + uso de API vulnerable en .py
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

# ── 1. Python disponible ──────────────────────────────────────
echo -e "\n${W}[PYTHON]${D}"

if ! command -v python3 &>/dev/null; then
    echo -e "  ${G}[✓] Python 3 no encontrado en PATH — no aplica${D}\n"
    exit 0
fi

echo -e "  ${W}$(python3 --version)${D}"

# ── 2. Versión urllib3 ────────────────────────────────────────
echo -e "\n${W}[VERSION urllib3]${D}"

urllib3_vuln=0

result=$(python3 -c "
try:
    import urllib3
    v = urllib3.__version__.split('.')
    if int(v[0]) == 2 and int(v[1]) == 6:
        print('VULNERABLE:' + urllib3.__version__)
    else:
        print('OK:' + urllib3.__version__)
except ImportError:
    print('NO_INSTALADO:0')
" 2>/dev/null)

status=$(echo "$result" | cut -d: -f1)
version=$(echo "$result" | cut -d: -f2)

case "$status" in
    NO_INSTALADO)
        echo -e "  ${G}[✓] urllib3 no instalado en este entorno${D}" ;;
    VULNERABLE)
        echo -e "  ${R}[VULNERABLE] $version — rango afectado: >=2.6.0, <2.7.0${D}"
        urllib3_vuln=1 ;;
    OK)
        echo -e "  ${G}[OK] $version — fuera del rango afectado${D}" ;;
esac

# ── 3. Brotli instalado ───────────────────────────────────────
echo -e "\n${W}[BROTLI]${D}"

brotli_vuln=0

if python3 -c "import brotli" &>/dev/null; then
    echo -e "  ${R}[!] 'brotli' instalado — habilita vector 1 (decompression bypass)${D}"
    brotli_vuln=1
else
    echo -e "  ${G}[✓] 'brotli' no instalado${D}"
fi

# Verificar si está brotlicffi (alternativa segura)
if python3 -c "import brotlicffi" &>/dev/null; then
    echo -e "  ${G}[✓] 'brotlicffi' presente — alternativa segura detectada${D}"
fi

# ── 4. Recolectar archivos .py ────────────────────────────────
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
    echo -e "  ${Y}[?] No se encontraron archivos .py en las rutas estándar${D}"
else
    echo -e "  ${W}Archivos .py encontrados: ${#py_files[@]}${D}"
fi

# ── 5. Uso de API vulnerable ──────────────────────────────────
echo -e "\n${W}[API VULNERABLE]${D}"

read_found=0
drain_found=0

for f in "${py_files[@]}"; do
    [[ ! -r "$f" ]] && continue

    # Vector 1: .read(amt=N) o .stream(amt=N) — decompression bypass incremental
    read_matches=$(grep -nP '\.(read|stream)\s*\(\s*[a-zA-Z0-9_= ]+\)' "$f" 2>/dev/null)
    if [[ -n "$read_matches" ]]; then
        [[ $read_found -eq 0 ]] && echo -e "  ${R}[!] Uso de .read()/.stream() incremental — vector 1 (Brotli bypass)${D}"
        echo -e "\n  ${W}$f${D}"
        while IFS= read -r line; do
            lineno=$(echo "$line" | cut -d: -f1)
            content=$(echo "$line" | cut -d: -f2- | sed 's/^[[:space:]]*//')
            echo -e "    Línea ${lineno}: ${content:0:80}"
        done <<< "$read_matches"
        read_found=1
    fi

    # Vector 2: .drain_conn() — activa el bypass directamente
    drain_matches=$(grep -nP '\.drain_conn\s*\(\s*\)' "$f" 2>/dev/null)
    if [[ -n "$drain_matches" ]]; then
        [[ $drain_found -eq 0 ]] && echo -e "\n  ${R}[!] Uso de .drain_conn() — vector 2 (bypass directo)${D}"
        echo -e "\n  ${W}$f${D}"
        while IFS= read -r line; do
            lineno=$(echo "$line" | cut -d: -f1)
            content=$(echo "$line" | cut -d: -f2- | sed 's/^[[:space:]]*//')
            echo -e "    Línea ${lineno}: ${content:0:80}"
        done <<< "$drain_matches"
        drain_found=1
    fi
done

[[ $read_found -eq 0 && $drain_found -eq 0 ]] && \
    echo -e "  ${G}[✓] No se detectaron usos de API vulnerable en los archivos escaneados${D}"

# ── Veredicto ─────────────────────────────────────────────────
echo -e "\n${W}[VEREDICTO CVE-2026-44432]${D}"

if [[ $urllib3_vuln -eq 1 && $drain_found -eq 1 ]]; then
    echo -e "  ${R}POTENCIALMENTE VULNERABLE — urllib3 vulnerable + .drain_conn() en código: vector alternativo explotable directamente${D}"
elif [[ $urllib3_vuln -eq 1 && $brotli_vuln -eq 1 && $read_found -eq 1 ]]; then
    echo -e "  ${R}POTENCIALMENTE VULNERABLE — urllib3 vulnerable + brotli + .read()/.stream() → vector principal explotable${D}"
elif [[ $urllib3_vuln -eq 1 && $brotli_vuln -eq 1 ]]; then
    echo -e "  ${R}PARCIALMENTE VULNERABLE — urllib3 vulnerable + brotli instalado (uso de API no confirmado en código)${D}"
elif [[ $urllib3_vuln -eq 1 && $read_found -eq 1 ]]; then
    echo -e "  ${Y}PARCIALMENTE VULNERABLE — urllib3 vulnerable + API streaming en uso (brotli no confirmado)${D}"
elif [[ $urllib3_vuln -eq 1 ]]; then
    echo -e "  ${Y}INFO    — urllib3 vulnerable pero sin condiciones adicionales detectadas${D}"
else
    echo -e "  ${G}INFO    — No se cumplen condiciones de explotación${D}"
fi
echo