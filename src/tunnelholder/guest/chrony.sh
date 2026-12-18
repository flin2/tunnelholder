if ! apk info -e chrony >/dev/null || ! apk info -e chrony-openrc >/dev/null; then
    apk add --no-cache chrony chrony-openrc
fi

# Read the same trusted settings as OpenRC without changing the provisioner's environment.
chrony_config=$(
    unset CFGFILE
    . /etc/conf.d/chronyd >&2
    printf '%s\n' "${CFGFILE:?Missing chronyd CFGFILE}"
)
case "$chrony_config" in
    /*) ;;
    *) echo "Expected an absolute path for chronyd CFGFILE" >&2; exit 1 ;;
esac
# Read the expanded config so policies from include or confdir are preserved.
chrony_settings=$(chronyd -p -f "$chrony_config")
chrony_makestep=$(printf '%s\n' "$chrony_settings" |
    awk 'tolower($1) == "makestep" { print $1; exit }')

rc-update add chronyd default
chrony_pending=/run/tunnelholder-chronyd-restart
if [ -z "$chrony_makestep" ]; then
    chrony_target=$chrony_config
    if [ -L "$chrony_config" ]; then
        chrony_target=$(readlink -f "$chrony_config")
    fi
    chrony_staged=$(mktemp "${chrony_target}.XXXXXXXX")
    trap 'rm -f "$chrony_staged"' EXIT
    trap 'exit 1' HUP INT TERM
    cp -p "$chrony_target" "$chrony_staged"
    printf '\nmakestep 1.0 -1\n' >> "$chrony_staged"
    # A failed restart can leave the old daemon healthy until the next provision.
    : > "$chrony_pending"
    mv -f "$chrony_staged" "$chrony_target"
    trap - EXIT HUP INT TERM
fi

if [ -f "$chrony_pending" ] || ! rc-service chronyd status >/dev/null 2>&1; then
    rc-service chronyd restart
    rc-service chronyd status
    rm -f "$chrony_pending"
fi
