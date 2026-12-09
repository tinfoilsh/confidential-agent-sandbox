while IFS= read -r setting; do
    export "$setting"
done < /etc/environment
unset setting

# A bunker without a Perimeter holds no identity for one.
if [ -r /run/perimeter/identity ]; then
    perimeter_env_timeout=5
    eval "$(perimeter --timeout "$perimeter_env_timeout" env 2>/dev/null)"
    unset perimeter_env_timeout
fi
