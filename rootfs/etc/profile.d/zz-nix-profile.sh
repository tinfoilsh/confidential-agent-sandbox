if [ "${PS1-}" ] && [ -e "$HOME/.nix-profile" ]; then
    # Nix still counts paths from an earlier toolchain as valid, so check that they exist.
    for path in $(nix-store --query --requisites "$HOME/.nix-profile" 2>/dev/null); do
        if [ ! -e "$path" ]; then
            printf '%s\n' "Packages you added with nix profile were installed on an earlier toolchain and may not run." \
                "Reinstall them from this one with: nix profile upgrade --all" ""
            break
        fi
    done
    unset path
fi
