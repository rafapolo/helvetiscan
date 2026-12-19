#!/bin/bash
# Roda o TLC em todas as configs. *.fixed* precisa passar; *.bug_* precisa dar contraexemplo.
# Uso: TLA2TOOLS=/caminho/tla2tools.jar [JAVA=java] [OUT=dir] specs/tla/check.sh
set -uo pipefail
: "${TLA2TOOLS:?aponte TLA2TOOLS para o tla2tools.jar}"
JAVA="${JAVA:-java}"
cd "$(dirname "$0")" || exit 1
OUT="${OUT:-$(mktemp -d)}"
mkdir -p "$OUT"
fail=0
for cfg in *.cfg; do
    name="${cfg%.cfg}"
    "$JAVA" -XX:+UseParallelGC -cp "$TLA2TOOLS" tlc2.TLC -workers 2 -metadir "$OUT/$name.states" \
        -config "$cfg" "${name%%.*}.tla" > "$OUT/$name.log" 2>&1
    rc=$?
    states=$(grep -oE '[0-9,]+ distinct states found' "$OUT/$name.log" | tail -1)
    # 0 = sem erro, 12 = invariante violada, 13 = propriedade temporal violada
    case "$name:$rc" in
        *.fixed*:0)            verdict="ok    passou" ;;
        *.bug_*:12|*.bug_*:13) verdict="ok    contraexemplo" ;;
        *)                     verdict="ERRO  (rc $rc)"; fail=1 ;;
    esac
    printf '%-24s %-46s %s\n' "$verdict" "$name" "$states"
done
echo "logs: $OUT"
exit $fail
