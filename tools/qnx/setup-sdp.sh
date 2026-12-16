#!/bin/bash
# Usage: setup-sdp.sh ARCHIVE
#
# Restores the QNX SDP 8.0 and its license from ARCHIVE, which is encrypted because pull
# requests can read the repository's caches, or installs them from qnx.com, writes ARCHIVE
# and sets "updated=true" in GITHUB_OUTPUT.
#
# Based on the QNX workflows of c-ares and COVESA dlt-daemon:
# https://github.com/c-ares/c-ares/blob/main/.github/workflows/qnx.yml
# https://github.com/COVESA/dlt-daemon/blob/master/.github/workflows/qnx-build.yml
set -euo pipefail

archive=$1
sdp_dir="$HOME/qnx800"
license_dir="$HOME/.qnx/license"

# QNX Software Center 2.0.4, which installs the SDP and its license
installer_url="https://www.qnx.com/download/download/79441/qnx-setup-2.0.4-202501021438-linux.run"
installer_sha256="5695a0ec8a1fd91840753b2cba86a9325f6052d4f69c757166cc61b09bcbe507"
curl_options=(--fail --silent --show-error --connect-timeout 60 --speed-limit 10000 --speed-time 60
    --retry 5 --retry-delay 10 --retry-all-errors)

# The license key is secret already, so it doubles as passphrase
crypt() {
    openssl enc -aes-256-cbc -md sha256 -pbkdf2 -iter 600000 -pass env:SDP800_LICENSE_KEY "$@"
}

restore_sdp() {
    [[ -f $archive ]] || return 1
    crypt -d -in "$archive" | zstd --decompress --stdout | tar -C "$HOME" -xf -
}

save_sdp() {
    tar -C "$HOME" -cf - qnx800 .qnx/license | zstd --threads=0 --stdout | crypt -out "$archive"
}

# qcc refuses to compile without a valid license
sdp_works() {
    (
        source "$sdp_dir/qnxsdp-env.sh" > /dev/null &&
            printf 'int main(void) { return 0; }\n' > "$work/probe.c" &&
            qcc -Vgcc_ntox86_64 -o "$work/probe" "$work/probe.c" &&
            qcc -Vgcc_ntoaarch64le -o "$work/probe" "$work/probe.c"
    )
}

# qnx.com is unavailable now and then
retry() {
    local what=$1 attempt
    shift
    for attempt in 1 2 3; do
        "$@" && return 0
        if ((attempt < 3)); then
            echo "::warning::$what failed, retrying in $((attempt * 60)) seconds"
            sleep $((attempt * 60))
        fi
    done
    echo "::error::$what failed three times, the Software Center log ends with:"
    tail -n 30 "$HOME/.qnx/swupdate/qnxsoftwarecenter-0.log"
    return 1
}

install_sdp() {
    local clt="$work/swc/qnxsoftwarecenter/qnxsoftwarecenter_clt"
    curl "${curl_options[@]}" --cookie-jar "$work/cookies" --output /dev/null \
        --form-string "userlogin=$MYQNX_USER" --form-string "password=$MYQNX_PASSWORD" \
        https://www.qnx.com/account/login.html
    # Without a valid login, qnx.com redirects to its login page over plain HTTP
    if ! curl "${curl_options[@]}" --location --proto "=https" --cookie "$work/cookies" \
        --output "$work/qnx-setup.run" "$installer_url" ||
        ! sha256sum --check --status <<< "$installer_sha256  $work/qnx-setup.run"; then
        echo "::error::$installer_url did not return the expected installer: check MYQNX_USER and MYQNX_PASSWORD, or whether QNX replaced the file"
        return 1
    fi
    sh "$work/qnx-setup.run" force-override disable-auto-start agree-to-license-terms "$work/swc"
    # An options file keeps the password out of the Software Center's log
    printf '%s\n' -myqnx.user "$MYQNX_USER" -myqnx.password "$MYQNX_PASSWORD" > "$work/account"
    retry "License sync" timeout 5m "$clt" "@$work/account" \
        -syncLicenseKeys -addLicenseKey "$SDP800_LICENSE_KEY"
    retry "SDP installation" timeout 20m "$clt" "@$work/account" -mirrorBaseline qnx800 \
        -destination "$sdp_dir" -cleanInstall -installBaseline "$QNX_SDP_BASELINE"
}

main() {
    local var
    if [[ ${GITHUB_ACTIONS:-} != true ]]; then
        echo "setup-sdp.sh replaces ~/qnx800 and ~/.qnx/license, so it only runs in GitHub Actions" >&2
        return 1
    fi
    for var in QNX_SDP_BASELINE MYQNX_USER MYQNX_PASSWORD SDP800_LICENSE_KEY; do
        if [[ -z ${!var:-} ]]; then
            echo "::error::$var is not set, see .github/workflows/qnx.yml"
            return 1
        fi
    done
    # The Software Center prints the login in paths, with each non-alphanumeric as "_"
    echo "::add-mask::${MYQNX_USER//[^[:alnum:]]/_}"
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT

    if restore_sdp && sdp_works; then
        echo "Restored the QNX SDP from the cache"
        rm -f "$archive"
        return
    fi
    echo "No usable cached QNX SDP: installing $QNX_SDP_BASELINE from qnx.com"
    rm -rf "$sdp_dir" "$license_dir"
    install_sdp
    if ! sdp_works; then
        echo "::error::The QNX SDP cannot compile, see the messages above"
        return 1
    fi
    save_sdp
    echo "updated=true" >> "${GITHUB_OUTPUT:-/dev/null}"
}

main "$@"
