#!/bin/sh
set -eu

# Em um reinício do contêiner (restart: on-failure) o /tmp é preservado; um lock
# ou socket antigo do Xvfb impediria o novo servidor gráfico de iniciar.
display_number="${DISPLAY:-:99}"
display_number="${display_number#:}"
rm -f "/tmp/.X${display_number}-lock" "/tmp/.X11-unix/X${display_number}"

Xvfb "${DISPLAY:-:99}" -screen 0 1920x1080x24 -nolisten tcp &
xvfb_pid=$!
attempt=0
while [ ! -S "/tmp/.X11-unix/X${display_number}" ]; do
    if ! kill -0 "$xvfb_pid" 2>/dev/null; then
        wait "$xvfb_pid"
        exit 1
    fi
    attempt=$((attempt + 1))
    if [ "$attempt" -ge 50 ]; then
        echo "Xvfb não ficou pronto dentro do prazo." >&2
        exit 1
    fi
    sleep 0.1
done

exec "$@"
