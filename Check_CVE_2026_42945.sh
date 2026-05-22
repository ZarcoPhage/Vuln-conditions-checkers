#!/usr/bin/env bash
# CVE-2026-42945 — Verificación de condiciones de explotación
# Chequea: ASLR (condición RCE) + directivas vulnerables en config NGINX
# Solo lectura. No genera tráfico. No modifica nada.

# QUICK NOTE: Generado con Claude Code y refinado con casos de prueba controlados (nginx.conf conocido como vulnerable)

R='\033[91m' Y='\033[93m' G='\033[92m' W='\033[97m' D='\033[0m'

CONF_PATHS=(
    "/etc/nginx/nginx.conf"
    "/etc/nginx/sites-enabled"
    "/etc/nginx/conf.d"
    "/usr/local/nginx/conf"
    "/opt/nginx/conf"
)

[[ -n "$1" ]] && CONF_PATHS=("$1" "${CONF_PATHS[@]}")

# ── ASLR ─────────────────────────────────────────────────────
echo -e "\n${W}[ASLR]${D}"
aslr=$(cat /proc/sys/kernel/randomize_va_space 2>/dev/null)
case "$aslr" in
    0) echo -e "  ${R}[0] Deshabilitado — RCE posible si config es vulnerable${D}" ;;
    1) echo -e "  ${Y}[1] Parcial — RCE poco probable, DoS confirmable${D}" ;;
    2) echo -e "  ${G}[2] Completo — riesgo acotado a DoS${D}" ;;
    *) echo -e "  ${Y}[?] No se pudo leer /proc/sys/kernel/randomize_va_space${D}" ;;
esac

#NOTE: ASLR - Address Space Layout Randomization - tecnica de aleatorizacion de direcciones de memoria para prevenir ataques de corrupcion de memoria, controlado por randomize_va_space en sistemas basados en el kernel de linux
#      Valor 0 implica que no se aleatoriza la memoria y, por lo tanto, se utilizan direcciones intuitivas / "adivinables"
#      Valor 1 implica que se aleatoriza solamente el stack de memoria, base, y VDSO (en si, solo una parte es aleatorizada y aun puede ser predecible en ciertos casos)
#      Valor 2 implica que sea aleatoriza todo lo del valor 1  ademas del heap, el mejor escenario en general, pero a veces se desactiva por compatibilidad con programas legacy

# ── Directivas vulnerables ────────────────────────────────────
echo -e "\n${W}[DIRECTIVAS]${D}"

conf_files=()
for p in "${CONF_PATHS[@]}"; do
    [[ -f "$p" ]] && conf_files+=("$p")
    [[ -d "$p" ]] && while IFS= read -r -d '' f; do
        conf_files+=("$f")
    done < <(find "$p" -name "*.conf" -print0 2>/dev/null)
done

mapfile -t conf_files < <(printf '%s\n' "${conf_files[@]}" | sort -u)

if [[ ${#conf_files[@]} -eq 0 ]]; then
    echo -e "  ${Y}[?] No se encontraron .conf — usa: $0 <ruta>${D}\n"
    exit 1
fi

found=0
for f in "${conf_files[@]}"; do
    [[ ! -r "$f" ]] && echo -e "  ${Y}[?] Sin permisos: $f${D}" && continue
    lineno=0
    while IFS= read -r line; do
        ((lineno++))
        [[ "$line" =~ ^[[:space:]]*# ]] && continue
        stripped="${line#"${line%%[![:space:]]*}"}"

        if echo "$stripped" | grep -qiP '^\s*(rewrite|if|set)\s+.*\$[0-9]+.*\?'; then
            echo -e "  ${R}[ALTO] ${f}:${lineno}${D}"
            echo -e "         ${stripped:0:80}"
            echo -e "         ${R}→ captura PCRE + '?' en replacement${D}"
            found=1
        elif echo "$stripped" | grep -qiP '^\s*rewrite\s+\S+\s+\S*\?\S*'; then
            regex=$(echo "$stripped" | awk '{print $2}')
            if echo "$regex" | grep -qP '\((?!\?)'; then
                echo -e "  ${R}[ALTO] ${f}:${lineno}${D}"
                echo -e "         ${stripped:0:80}"
                echo -e "         ${R}→ grupo de captura en patron + '?' en destino${D}"
                found=1
            fi
        fi
    done < "$f"
done

# NOTE: la vulnerabilidad ocurre sobretodo al combinar rewrite con set y el uso de "?" para reemplazar, esto provoca fallos a nivel de memoria con ciertos tipos de payloads dado que se aloja el parametro de forma directa en memoria, sin chequeos adicionales, por lo que las sentencias rewrite, set e if suelen ser las problematicas.

[[ $found -eq 0 ]] && echo -e "  ${G}[✓] Sin patrones vulnerables detectados${D}"

# ── Veredicto ─────────────────────────────────────────────────
echo -e "\n${W}[VEREDICTO CVE-2026-42945]${D}"
if [[ $found -eq 1 && "$aslr" == "0" ]]; then
    echo -e "  ${R}POTENCIALMENTE VULNERABLE — Config vulnerable + ASLR deshabilitado: RCE confirmable${D}"
elif [[ $found -eq 1 && "$aslr" == "1" ]]; then
    echo -e "  ${R}POTENCIALMENTE VULNERABLE — Config vulnerable + ASLR parcial: DoS confirmable, RCE poco probable${D}"
elif [[ $found -eq 1 ]]; then
    echo -e "  ${Y}PARCIALMENTE VULNERABLE — Config vulnerable + ASLR completo: riesgo acotado a DoS${D}"
else
    echo -e "  ${G}INFO — Sin directivas vulnerables detectadas${D}"
fi
echo
