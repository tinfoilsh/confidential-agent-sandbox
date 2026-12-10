while IFS= read -r setting; do
    export "$setting"
done < /etc/environment
unset setting

# A bunker without a Perimeter holds no identity for one.
if [ -r /run/perimeter/identity ]; then
    # perimeter-network rewrites the file as connections change; each prompt applies what is new.
    perimeter_env() {
        local exports
        exports=$(cat /run/perimeter/env 2>/dev/null)
        [ "$exports" = "${perimeter_exports-}" ] || { perimeter_exports=$exports; eval "$exports"; }
    }
    perimeter_env
    [ -z "${BASH_VERSION-}" ] || PROMPT_COMMAND="perimeter_env${PROMPT_COMMAND:+;$PROMPT_COMMAND}"
fi
