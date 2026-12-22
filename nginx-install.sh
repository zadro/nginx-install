#!/bin/bash
# ====================================================================
# Nginx Installation Script
# ====================================================================
# Author: Dario Zadro
# License: GNU General Public License v3.0
# Website: https://www.zadrosolutions.com
# ====================================================================
# This script installs Nginx from source with optional modules and
# configures automatic GeoIP database updates.
#
# This project was inspired by https://github.com/angristan/nginx-autoinstall
#
# USE AT YOUR OWN RISK. This script is provided "as is," without any
# warranties or guarantees. Always review before running in production.
#
# Build safety on update:
#   - nginx (PGP signature) and OpenSSL (SHA-256) source archives are
#     verified before use; the build stops on a failed check
#   - the new binary is tested against the live configuration before it
#     replaces /usr/sbin/nginx
#   - the previous binary is kept as /usr/sbin/nginx.prev and restored
#     automatically if the installed binary fails its test or start
#   - libmodsecurity is backed up before it is replaced and restored if the
#     run stops before the new nginx is running
#   - an existing modsecurity.conf is rebuilt from the new release's
#     recommended file with its settings kept, and restored if the
#     configuration test fails
#   - sources are removed only after a successful install
#   - every run looks up the latest release of each component, shows it
#     beside the installed version and asks before building
#   - every run fetches and builds every component again; nothing is
#     reused from a previous run
#   - CRS is brought to CRS_VER on every run, after the new binary is
#     running, and rolled back if the configuration test fails
#   - every build writes /etc/nginx/build-manifest.txt with the exact
#     versions and commits that went into the binary
# ====================================================================
if [[ "$EUID" -ne 0 ]]; then
    echo -e "Sorry, you need to run this as root"
    exit 1
fi

# Versions are looked up on every run (see lookup_versions). To hold one,
# for example to repeat on a second server what was tested on a first,
# set it in the environment:
#   CRS_VER=v4.32.0 bash nginx-install.sh
# The names are NGINX_STABLE_VER, NGINX_MAINLINE_VER, OPENSSL_VER,
# LIBMAXMINDDB_VER, MODSEC_VER, MODSEC_NGINX_VER, CRS_VER and VTS_VER.

# ngx_http_geoip2_module's last tag predates fixes on master, and
# ngx_brotli publishes no tags, so both build the current master. The
# commits used are recorded in the build manifest.
GEOIP2_REF=master               # https://github.com/leev/ngx_http_geoip2_module/commits/master
BROTLI_REF=master               # https://github.com/google/ngx_brotli/commits/master

CRS_DIR=/opt/modsecurity-crs
MODSEC_DIR=/etc/nginx/modsec
SRC_DIR=/usr/local/src/nginx
MANIFEST=/etc/nginx/build-manifest.txt
REPO_RAW=https://raw.githubusercontent.com/zadro/nginx-install/refs/heads/main

MAXMINDKEY=""                   # Get key from maxmind.com
MAXMINDID=""                    # Get ID from maxmind.com

# Download to a temporary file and move it into place only when complete,
# so a failed download never leaves an empty or partial file behind.
fetch() {   # fetch URL DEST
    local tmp
    tmp=$(mktemp "$2.XXXXXX") || return 1
    if wget -q -O "$tmp" "$1" && [[ -s "$tmp" ]]; then
        chmod 644 "$tmp" && mv -f "$tmp" "$2"
    else
        rm -f "$tmp"
        return 1
    fi
}

# Puts the previous libmodsecurity back if the run stops after it was
# replaced but before the new nginx is running.
MODSEC_PREFIX=/usr/local/modsecurity
MODSEC_SWAPPED=n
MODSEC_REFRESH=n
restore_modsec() {
    [[ "$MODSEC_SWAPPED" == 'y' && -d ${MODSEC_PREFIX}.prev ]] || return 0
    echo "Restoring the previous libmodsecurity."
    rm -rf "$MODSEC_PREFIX" && cp -a "${MODSEC_PREFIX}.prev" "$MODSEC_PREFIX"
    ldconfig
    MODSEC_SWAPPED=n
}
trap restore_modsec EXIT

# Rebuilds modsecurity.conf from the current recommended file, carrying over
# every setting that is active in the existing one. Fails if the existing
# file holds rules of its own, which a rebuild would drop.
merge_modsec_conf() {   # merge_modsec_conf CURRENT RECOMMENDED OUT
    local id limit
    for id in $(grep -v '^[[:space:]]*#' "$1" | grep -oE "id:'?[0-9]+" | grep -oE '[0-9]+'); do
        grep -qE "id:'?${id}([^0-9]|\$)" "$2" || return 1
    done
    awk '
        function setting(line) {
            return line ~ /^[ \t]*Sec[A-Za-z]+[ \t]/ && line !~ /^[ \t]*Sec(Rule|Action|Marker)[ \t]/
        }
        FNR == NR {
            if (setting($0)) {
                if ($0 ~ /\\[ \t\r]*$/) bad = 1
                if ($1 in kept) kept[$1] = kept[$1] "\n" $0
                else { kept[$1] = $0; order[++n] = $1 }
            }
            next
        }
        setting($0) && ($1 in kept) { if (!done[$1]++) print kept[$1]; next }
        { print }
        END {
            for (i = 1; i <= n; i++) if (!done[order[i]]) print kept[order[i]]
            exit bad
        }
    ' "$1" "$2" > "$3" || return 1
    # Rule 200007 repeats the argument limit.
    limit=$(awk '$1 == "SecArgumentsLimit" {v = $2} END {print v}' "$1")
    if [[ -n "$limit" ]]; then
        sed "s/&ARGS \"@ge [0-9]*\"/\&ARGS \"@ge ${limit}\"/" "$3" > "$3.tmp" && mv "$3.tmp" "$3"
    fi
}

# Highest tag of a GitHub repository that matches a pattern, which leaves
# out alpha, beta and release candidate tags.
latest_tag() {   # latest_tag OWNER/REPO PATTERN
    wget -q -O - "https://github.com/$1.git/info/refs?service=git-upload-pack" \
        | grep -aoE 'refs/tags/[A-Za-z0-9._-]+' \
        | sed 's|^refs/tags/||' \
        | grep -E "^$2\$" \
        | sort -V | tail -n 1
}

# nginx mainline releases have an odd second number, stable an even one.
latest_nginx() {   # latest_nginx stable|mainline
    local parity=0
    [[ "$1" == 'mainline' ]] && parity=1
    wget -q -O - https://nginx.org/en/download.html \
        | grep -oE 'nginx-[0-9]+\.[0-9]+\.[0-9]+\.tar\.gz' \
        | sed 's/^nginx-//; s/\.tar\.gz$//' \
        | awk -F. -v p="$parity" '$2 % 2 == p' \
        | sort -V | tail -n 1
}

# Fills in every version that was not set in the environment. Stops if one
# cannot be found, rather than guessing.
lookup_versions() {
    local v='[0-9]+\.[0-9]+\.[0-9]+' name
    echo "Looking up the latest releases..."
    : "${NGINX_STABLE_VER:=$(latest_nginx stable)}"
    : "${NGINX_MAINLINE_VER:=$(latest_nginx mainline)}"
    : "${OPENSSL_VER:=$(latest_tag openssl/openssl "openssl-$v" | sed 's/^openssl-//')}"
    : "${LIBMAXMINDDB_VER:=$(latest_tag maxmind/libmaxminddb "$v")}"
    : "${MODSEC_VER:=$(latest_tag owasp-modsecurity/ModSecurity "v$v")}"
    : "${MODSEC_NGINX_VER:=$(latest_tag owasp-modsecurity/ModSecurity-nginx "v$v")}"
    : "${CRS_VER:=$(latest_tag coreruleset/coreruleset "v$v")}"
    : "${VTS_VER:=$(latest_tag vozlt/nginx-module-vts "v$v")}"
    for name in NGINX_STABLE_VER NGINX_MAINLINE_VER OPENSSL_VER LIBMAXMINDDB_VER \
                MODSEC_VER MODSEC_NGINX_VER CRS_VER VTS_VER; do
        if [[ -z "${!name}" ]]; then
            echo "Could not look up $name. Check the connection, or set it yourself:"
            echo "    $name=<version> bash $0"
            exit 1
        fi
    done
}

# Version recorded by the last build, empty if there is none.
installed_ver() {   # installed_ver KEY
    awk -v k="$1:" '$1 == k {print ($2 == "system" || $2 == "not") ? "" : $2}' "$MANIFEST" 2>/dev/null
}

# One line of the confirmation table, flagging a change of major version.
show_ver() {   # show_ver NAME INSTALLED NEW
    local old=${2#v} new=${3#v} note=""
    if [[ -n "$old" && "${old%%.*}" != "${new%%.*}" ]]; then
        note="  <-- MAJOR version change"
    fi
    printf '   %-14s %-12s -> %s%s\n' "$1" "${2:--}" "$3" "$note"
}

# clear screen before starting
clear
echo ""
echo "Welcome to the Nginx install script."
echo ""
echo "What would you like to do?"
echo "   1) Install or update Nginx"
echo "   2) Uninstall Nginx"
echo "   3) Exit"
echo ""
while [[ $OPTION !=  "1" && $OPTION != "2" && $OPTION != "3" ]]; do
    read -p "Select an option [1-3]: " OPTION
done

case $OPTION in
    1)
        echo ""
        lookup_versions
        echo ""
        echo "This script will install Nginx with some optional modules."
        echo ""
        echo "Do you prefer Nginx stable or mainline?"
        echo "   1) Stable $NGINX_STABLE_VER"
        echo "   2) Mainline $NGINX_MAINLINE_VER"
        echo ""
        while [[ $NGINX_VER != "1" && $NGINX_VER != "2" ]]; do
            read -p "Select an option [1-2]: " NGINX_VER
        done
        case $NGINX_VER in
            1)
            NGINX_VER=$NGINX_STABLE_VER
            ;;
            2)
            NGINX_VER=$NGINX_MAINLINE_VER
            ;;
            *)
            echo "NGINX_VER unspecified, fallback to stable $NGINX_STABLE_VER"
            NGINX_VER=$NGINX_STABLE_VER
            ;;
        esac
        echo ""
        echo "Choose your modules..."
        echo ""
        echo "Modules to install:"
        while [[ $BROTLI != "y" && $BROTLI != "n" ]]; do
            read -p "       Brotli [y/n]: " -e BROTLI
        done
        while [[ $GEOIP != "y" && $GEOIP != "n" ]]; do
            read -p "       GeoIP2 module [y/n]: " -e GEOIP
        done
        if [[ "$GEOIP" = 'y' ]]; then
            # The geoip2 module is built whenever GeoIP2 is selected. MaxMind
            # credentials are only needed to configure geoipupdate: an
            # account already in /etc/GeoIP.conf is reused, and a blank
            # answer leaves database updates to whatever the host has.
            if grep -qE '^AccountID[[:space:]]+[^0]' /etc/GeoIP.conf 2>/dev/null; then
                echo "       MaxMind account found in /etc/GeoIP.conf, reusing it."
                GEOIP_UPDATE=existing
            else
                read -p "       MaxMind Account ID for geoipupdate (blank to skip): " -e MAXMINDID
                if [[ -n "$MAXMINDID" ]]; then
                    read -p "       MaxMind License Key: " -e MAXMINDKEY
                fi
                if [[ -n "$MAXMINDID" && -n "$MAXMINDKEY" ]]; then
                    GEOIP_UPDATE=new
                else
                    echo "       No MaxMind credentials: the geoip2 module is built, geoipupdate is not configured."
                    GEOIP_UPDATE=n
                fi
            fi
        fi
        while [[ $VTS != "y" && $VTS != "n" ]]; do
            read -p "       Virtual Traffic Status (might cause high CPU load) [y/n]: " -e VTS
        done
        while [[ $MODSEC != "y" && $MODSEC != "n" ]]; do
            read -p "       ModSecurity (libmodsecurity $MODSEC_VER, connector $MODSEC_NGINX_VER) [y/n]: " -e MODSEC
        done
        while [[ $CERTBOT != "y" && $CERTBOT != "n" ]]; do
            read -p "       Let's Encrypt Certbot (answer n if already installed) [y/n]: " -e CERTBOT
        done
        echo ""
        echo "Choose your OpenSSL preference:"
        echo "   1) System's OpenSSL ($(openssl version | cut -c9-14))"
        echo "   2) OpenSSL $OPENSSL_VER from source"
        echo ""
        while [[ $SSL != "1" && $SSL != "2" ]]; do
            read -p "Select an option [1-2]: " SSL
        done
        case $SSL in
        1)
            echo "Using system's OpenSSL ($(openssl version | cut -c9-14))"
        ;;
        2)
            echo "Using OpenSSL ${OPENSSL_VER} from source"
        ;;
        *)
            echo "SSL unspecified, fallback to system's OpenSSL ($(openssl version | cut -c9-14))"
        ;;
        esac
        # CRS is managed by this script only where this script owns the
        # layout: ${MODSEC_DIR}/rules is the symlink into ${CRS_DIR}, or it
        # does not exist yet (fresh install). Any other layout, such as a
        # rules directory or a link elsewhere, is left untouched.
        CRS_MANAGED=n
        if [[ "$MODSEC" = 'y' ]]; then
            if [[ ! -e ${MODSEC_DIR}/rules && ! -L ${MODSEC_DIR}/rules ]]; then
                CRS_MANAGED=y
            elif [[ -L ${MODSEC_DIR}/rules && "$(readlink ${MODSEC_DIR}/rules)" == "${CRS_DIR}/rules" ]]; then
                CRS_MANAGED=y
            fi
            echo ""
            if [[ "$CRS_MANAGED" = 'y' ]]; then
                echo "CRS: managed by this script (${CRS_DIR}, brought to ${CRS_VER})."
            else
                echo "CRS: ${MODSEC_DIR}/rules is not this script's link into ${CRS_DIR}."
                echo "     The rule set and its configuration files are left untouched."
            fi
        fi
        echo ""
        echo "Versions (installed -> to be built):"
        show_ver nginx "$(installed_ver nginx)" "$NGINX_VER"
        [[ "$SSL" = '2' ]] && show_ver OpenSSL "$(installed_ver openssl)" "$OPENSSL_VER"
        if [[ "$GEOIP" = 'y' ]]; then
            show_ver libmaxminddb "$(sed -n 's/.*(libmaxminddb \(.*\))$/\1/p' "$MANIFEST" 2>/dev/null)" "$LIBMAXMINDDB_VER"
        fi
        if [[ "$MODSEC" = 'y' ]]; then
            show_ver ModSecurity "$(installed_ver libmodsec)" "$MODSEC_VER"
            show_ver connector "$(installed_ver connector)" "$MODSEC_NGINX_VER"
            [[ "$CRS_MANAGED" = 'y' ]] && show_ver CRS "$(installed_ver crs)" "$CRS_VER"
        fi
        [[ "$VTS" = 'y' ]] && show_ver VTS "$(installed_ver vts)" "$VTS_VER"
        echo ""
        CONFIRM=""
        while [[ $CONFIRM != "y" && $CONFIRM != "n" ]]; do
            read -r -p "Build and install these versions? [y/n]: " -e CONFIRM || exit 1
        done
        if [[ "$CONFIRM" != 'y' ]]; then
            echo "Nothing was changed."
            exit 0
        fi
        echo ""

        # Start from a clean source tree.
        rm -rf "$SRC_DIR"
        mkdir -p "$SRC_DIR/modules"

        # Install essential build dependencies.
        # nginx uses PCRE2 (libpcre2-dev); the old libpcre3 packages are
        # not required.
        apt-get update
        apt-get install -y build-essential ca-certificates wget curl gnupg \
            libpcre2-dev libssl-dev zlib1g-dev \
            autoconf automake libtool git cmake || {
                echo "Error installing dependencies"
                exit 1
            }

        # The configure flags below set --user=nginx --group=nginx. On a
        # fresh machine the account does not exist and nginx would fail
        # to start. nginx.conf sets `user www-data www-data;` at runtime,
        # which overrides this; the account is a valid fallback only.
        if ! id -u nginx >/dev/null 2>&1; then
            useradd -r -s /usr/sbin/nologin -d /var/cache/nginx -M nginx
        fi

        # nginx.conf and the logrotate file are put in place only when
        # missing, so an update never overwrites them. This runs before
        # certbot, which pulls in the distribution's nginx package: files
        # that already exist are kept.
        mkdir -p /etc/nginx /etc/logrotate.d
        if [[ ! -e /etc/nginx/nginx.conf ]]; then
            fetch "${REPO_RAW}/nginx.conf" /etc/nginx/nginx.conf \
                || { echo "nginx.conf download failed"; exit 1; }
            # Without the module, nginx rejects the brotli directives.
            if [[ "$BROTLI" != 'y' ]]; then
                sed -i '/# Brotli Settings/,/image\/svg+xml;/d' /etc/nginx/nginx.conf
            fi
        fi
        if [[ ! -s /etc/logrotate.d/nginx ]]; then
            fetch "${REPO_RAW}/nginx-logrotate" /etc/logrotate.d/nginx \
                || { echo "logrotate file download failed"; exit 1; }
        fi

        # Install certbot if selected
        if [[ "$CERTBOT" = 'y' ]]; then
            # Prevent nginx start errors!
            systemctl mask nginx
            apt-get install -y -o Dpkg::Options::=--force-confold python3-certbot-nginx || {
                echo "Error installing certbot"
                exit 1
            }
            echo "Certbot must be installed before nginx."
            echo "You can now use 'certbot --nginx' to obtain and configure SSL certificates."
        fi

        # ModSecurity dependencies
        if [[ "$MODSEC" = 'y' ]]; then
            apt-get install -y libcurl4-openssl-dev liblmdb-dev libyajl-dev pkgconf libxml2-dev libxslt1-dev || {
                echo "Error installing dependencies"
                exit 1
            }
        fi

        # Brotli
        if [[ "$BROTLI" = 'y' ]]; then
            apt-get install -y libbrotli-dev || {
                echo "Error installing dependencies"
                exit 1
            }

            cd "$SRC_DIR/modules" || exit 1
            git clone https://github.com/google/ngx_brotli || exit 1
            cd ngx_brotli || exit 1
            git checkout --quiet "${BROTLI_REF}" || { echo "Brotli ref ${BROTLI_REF} not found"; exit 1; }
            git submodule update --init --recursive || exit 1
            BROTLI_COMMIT=$(git rev-parse HEAD)
        fi

        # GeoIP
        # SEE maxmind.com to obtain key
        if [[ "$GEOIP" == 'y' ]]; then
            cd "$SRC_DIR/modules" || exit 1
            # install libmaxminddb
            wget -q https://github.com/maxmind/libmaxminddb/releases/download/${LIBMAXMINDDB_VER}/libmaxminddb-${LIBMAXMINDDB_VER}.tar.gz || exit 1
            tar xaf libmaxminddb-${LIBMAXMINDDB_VER}.tar.gz || exit 1
            cd libmaxminddb-${LIBMAXMINDDB_VER}/ || exit 1
            ./configure
            make -j "$(nproc)" || exit 1
            make install || exit 1
            ldconfig

            cd ../ || exit 1
            git clone --quiet https://github.com/leev/ngx_http_geoip2_module || exit 1
            git -C ngx_http_geoip2_module checkout --quiet "${GEOIP2_REF}" \
                || { echo "geoip2 ref ${GEOIP2_REF} not found"; exit 1; }
            GEOIP2_COMMIT=$(git -C ngx_http_geoip2_module rev-parse HEAD)
        fi

        # geoipupdate, only when MaxMind credentials exist or were given.
        if [[ "$GEOIP" == 'y' && "$GEOIP_UPDATE" != 'n' ]]; then
            # NOTE: geoipupdate lives in contrib. Ensure contrib is enabled in
            # your apt sources before running, or this install will fail.
            # Provides /usr/bin/geoipupdate, a placeholder /etc/GeoIP.conf
            # (AccountID 0), and an enabled systemd timer + service.
            # See: /lib/systemd/system/geoipupdate.{timer,service}
            # The service runs ProtectSystem=strict with
            # ReadWritePaths=/var/lib/GeoIP/, so databases MUST live there.
            apt-get install -y geoipupdate || {
                echo "Error installing geoipupdate. Is contrib enabled in apt sources?"
                exit 1
            }

            # Config for the geoipupdate package installed above.
            # DatabaseDirectory is intentionally omitted: the Debian default
            # is /var/lib/GeoIP, which is the only path the packaged service
            # unit is permitted to write to.
            conf="/etc/GeoIP.conf"
            if [[ "$GEOIP_UPDATE" = 'existing' ]] || grep -qE '^AccountID[[:space:]]+[^0]' "$conf" 2>/dev/null; then
                echo "$conf already configured... Skipping"
            else
                # Anchor to ^# so the instructional comment above these lines
                # (which also contains the placeholder text) is left alone.
                sed -i "s|^# AccountID YOUR_ACCOUNT_ID_HERE|AccountID ${MAXMINDID}|" "$conf"
                sed -i "s|^# LicenseKey YOUR_LICENSE_KEY_HERE|LicenseKey ${MAXMINDKEY}|" "$conf"
                sed -i "s|^EditionIDs .*|EditionIDs GeoLite2-ASN GeoLite2-City GeoLite2-Country|" "$conf"

                if ! grep -qE '^AccountID[[:space:]]+[^0]' "$conf"; then
                    echo "WARNING: could not set AccountID in $conf. Template may have"
                    echo "changed. Edit it manually before geoipupdate will run."
                fi
            fi
            chown root:root "$conf"
            chmod 600 "$conf"

            # Populate now so the databases exist at install time. The
            # packaged timer owns the ongoing schedule.
            geoipupdate -v || echo "geoipupdate failed, check credentials in $conf"
            systemctl enable --now geoipupdate.timer 2>/dev/null \
                || echo "No packaged geoipupdate.timer found, schedule manually"
        fi

        # OpenSSL from source, verified against the release's SHA-256 file.
        if [[ "$SSL" = '2' ]]; then
            cd "$SRC_DIR/modules" || exit 1
            OSSL_URL="https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VER}/openssl-${OPENSSL_VER}.tar.gz"
            wget -q "$OSSL_URL" || { echo "OpenSSL download failed"; exit 1; }
            wget -q "${OSSL_URL}.sha256" || { echo "OpenSSL checksum download failed"; exit 1; }
            OSSL_WANT=$(awk '{print $1}' "openssl-${OPENSSL_VER}.tar.gz.sha256")
            OSSL_HAVE=$(sha256sum "openssl-${OPENSSL_VER}.tar.gz" | awk '{print $1}')
            if [[ -z "$OSSL_WANT" || "$OSSL_WANT" != "$OSSL_HAVE" ]]; then
                echo "OpenSSL checksum mismatch. Stopping."
                exit 1
            fi
            tar xaf "openssl-${OPENSSL_VER}.tar.gz" || exit 1
        fi

        # ModSecurity library, built from the pinned tag on every run.
        # Submodules are fetched recursively: mbedTLS (from v3.0.15) carries
        # nested submodules of its own.
        if [[ "$MODSEC" == 'y' ]]; then
            cd "$SRC_DIR/modules" || exit 1
            git clone --depth 1 -b ${MODSEC_VER} --single-branch https://github.com/owasp-modsecurity/ModSecurity || exit 1
            cd ModSecurity || exit 1
            git submodule update --init --recursive || { echo "libmodsecurity submodules failed"; exit 1; }
            ./build.sh || { echo "libmodsecurity build.sh failed"; exit 1; }
            ./configure || { echo "libmodsecurity configure failed, see $SRC_DIR/modules/ModSecurity/config.log"; exit 1; }
            make -j "$(nproc)" || { echo "libmodsecurity build failed"; exit 1; }
            if [[ -d $MODSEC_PREFIX ]]; then
                rm -rf "${MODSEC_PREFIX}.prev"
                cp -a "$MODSEC_PREFIX" "${MODSEC_PREFIX}.prev" || { echo "libmodsecurity backup failed"; exit 1; }
                MODSEC_SWAPPED=y
            fi
            make install || { echo "libmodsecurity install failed"; exit 1; }

            mkdir -p ${MODSEC_DIR}

            MODSEC_RAW=https://raw.githubusercontent.com/owasp-modsecurity/ModSecurity/${MODSEC_VER}

            # An earlier version of this script could save a GitHub web page
            # under these names. Move any such file aside.
            for f in modsecurity.conf unicode.mapping; do
                if grep -qi '<!DOCTYPE html' "${MODSEC_DIR}/$f" 2>/dev/null; then
                    echo "${MODSEC_DIR}/$f is a web page, not a config file. Moved to $f.broken"
                    mv "${MODSEC_DIR}/$f" "${MODSEC_DIR}/$f.broken"
                fi
            done

            # The upstream file is named modsecurity.conf-recommended; it is
            # saved as modsecurity.conf and switched out of DetectionOnly.
            if [[ ! -s ${MODSEC_DIR}/modsecurity.conf ]]; then
                NEW=${MODSEC_DIR}/modsecurity.conf.new
                fetch "${MODSEC_RAW}/modsecurity.conf-recommended" "$NEW" \
                    || { echo "modsecurity.conf download failed"; exit 1; }
                sed -i 's/^SecRuleEngine DetectionOnly/SecRuleEngine On/' "$NEW"
                # The audit log path is commented in the recommended file.
                sed -i 's|^SecAuditLog .*|SecAuditLog /var/log/modsec_audit.log|' "$NEW"
                grep -q '^SecRuleEngine On' "$NEW" || { echo "Could not enable SecRuleEngine in $NEW"; exit 1; }
                mv "$NEW" ${MODSEC_DIR}/modsecurity.conf
            else
                # Rebuilt from the current recommended file once the new
                # nginx is running (see "modsecurity.conf update" below).
                fetch "${MODSEC_RAW}/modsecurity.conf-recommended" ${MODSEC_DIR}/modsecurity.conf-recommended \
                    || { echo "modsecurity.conf-recommended download failed"; exit 1; }
                MODSEC_REFRESH=y
            fi
            if [[ ! -s ${MODSEC_DIR}/unicode.mapping ]]; then
                fetch "${MODSEC_RAW}/unicode.mapping" ${MODSEC_DIR}/unicode.mapping \
                    || { echo "unicode.mapping download failed"; exit 1; }
            fi

            # CRS layout: only where this script manages it (see CRS_MANAGED).
            if [[ "$CRS_MANAGED" = 'y' ]]; then
                # --- OWASP Core Rule Set ---------------------------------
                # Kept as a git checkout in /opt, and local edits show up in
                # `git status`. A fresh install clones CRS_VER here; an existing
                # checkout is brought to CRS_VER at the end of the run, once the
                # new binary is running (see "CRS update" below).
                # rules/ and plugins/ are symlinked into ${MODSEC_DIR} so the
                # Include paths stay stable across CRS versions.
                if [[ ! -d ${CRS_DIR} ]]; then
                    git clone --depth 1 -b ${CRS_VER} --single-branch \
                        https://github.com/coreruleset/coreruleset ${CRS_DIR} || exit 1
                fi

                ln -sfn ${CRS_DIR}/rules   ${MODSEC_DIR}/rules
                ln -sfn ${CRS_DIR}/plugins ${MODSEC_DIR}/plugins

                if [[ ! -f ${MODSEC_DIR}/crs-setup.conf ]]; then
                    cp ${CRS_DIR}/crs-setup.conf.example ${MODSEC_DIR}/crs-setup.conf
                else
                    echo "crs-setup.conf exists... Skipping"
                fi

                # Site-wide CRS tuning. Separate from crs-setup.conf so a CRS
                # upgrade can replace that file without losing local changes.
                if [[ ! -f ${MODSEC_DIR}/crs-overrides.conf ]]; then
                    cat > ${MODSEC_DIR}/crs-overrides.conf <<'CRSOVR'
# CRS overrides. Loaded AFTER crs-setup.conf, BEFORE the rules.
#
# Anomaly score thresholds live here rather than in crs-setup.conf so a
# CRS upgrade can replace that file without losing local tuning.
#
# CRS defaults: crs-setup.conf.example, rule 900110. Change them only
# from evidence in the audit log. A higher threshold hides real
# detections as effectively as it hides false positives.
#
# SecAction \
#     "id:900110,\
#     phase:1,\
#     pass,\
#     t:none,\
#     nolog,\
#     tag:'OWASP_CRS',\
#     setvar:tx.inbound_anomaly_score_threshold=<value>,\
#     setvar:tx.outbound_anomaly_score_threshold=<value>"
CRSOVR
                fi

                # Per-application rule exclusions.
                if [[ ! -f ${MODSEC_DIR}/custom_rules.conf ]]; then
                    cat > ${MODSEC_DIR}/custom_rules.conf <<'CUSTOM'
# Per-application rule exclusions. ALL ModSecurity exclusions live in
# this file.
#
# Loaded BEFORE rules/*.conf (see main.conf). Write exclusions as
# phase 1 or phase 2 rules using ctl: actions, which take effect at
# request time:
#   SecRule REQUEST_URI "@beginsWith /path" \
#       "id:3001,phase:1,pass,nolog,ctl:ruleRemoveById=932235"
#
# Use IDs in the 1000-9999 range to avoid colliding with CRS.
#
# Prefer, in order: removing one target, removing specific rule IDs on
# the narrowest path, and only then removing 949110 (all inbound
# blocking) on an authenticated endpoint.
#   SecRuleUpdateTargetById 942550 "!REQUEST_COOKIES:example_cookie"
CUSTOM
                fi

                # Include order matters and is the reason this file exists
                # rather than a glob.
                #
                # custom_rules.conf loads BEFORE rules/*.conf so its phase 1
                # ctl: rules run before CRS evaluates anything. Moving it
                # after the rules can stop those exclusions from applying.
                if [[ ! -f ${MODSEC_DIR}/main.conf ]]; then
                    cat > ${MODSEC_DIR}/main.conf <<MAINCONF
Include ${MODSEC_DIR}/modsecurity.conf
Include ${MODSEC_DIR}/crs-setup.conf
Include ${MODSEC_DIR}/crs-overrides.conf
Include ${MODSEC_DIR}/custom_rules.conf
Include ${MODSEC_DIR}/plugins/*.conf
Include ${MODSEC_DIR}/rules/*.conf
MAINCONF
                else
                    echo "main.conf exists... Skipping"
                fi

            else
                echo "CRS layout left as found (${MODSEC_DIR}/rules is not managed by this script)."
            fi

            # Logrotate for the audit log.
            if [[ ! -f /etc/logrotate.d/modsecurity ]]; then
                cat > /etc/logrotate.d/modsecurity <<'MODSECROT'
/var/log/modsec_audit.log {
    weekly
    rotate 4
    compress
    delaycompress
    missingok
    notifempty
    create 0640 root root
    sharedscripts
    postrotate
        systemctl reload nginx > /dev/null 2>&1 || true
    endscript
}
MODSECROT
            fi

            echo ""
            echo "libmodsecurity ${MODSEC_VER} built and installed."
            if [[ "$CRS_MANAGED" = 'y' ]]; then
                echo "CRS is brought to ${CRS_VER} at the end of the run, once the new nginx is running."
            else
                echo "CRS: existing rule set and configuration left as found."
            fi
            echo "Enable it per-server or globally in nginx.conf with:"
            echo "    modsecurity on;"
            echo "    modsecurity_rules_file ${MODSEC_DIR}/main.conf;"
            echo ""
        fi

        # Download nginx over https and verify its PGP signature against
        # the developer keys published on nginx.org. A failed check stops
        # the build before nginx is compiled or installed.
        cd "$SRC_DIR" || exit 1
        wget -q "https://nginx.org/download/nginx-${NGINX_VER}.tar.gz" || { echo "nginx download failed"; exit 1; }
        wget -q "https://nginx.org/download/nginx-${NGINX_VER}.tar.gz.asc" || { echo "nginx signature download failed"; exit 1; }
        GNUPGHOME=$(mktemp -d)
        export GNUPGHOME
        for k in arut pluknet thresh sb nginx_signing; do
            curl -fsS "https://nginx.org/keys/${k}.key" | gpg --batch --quiet --import 2>/dev/null || true
        done
        if ! gpg --batch --verify "nginx-${NGINX_VER}.tar.gz.asc" "nginx-${NGINX_VER}.tar.gz" 2>/dev/null; then
            echo "nginx signature verification FAILED. Stopping."
            rm -rf "$GNUPGHOME"
            exit 1
        fi
        rm -rf "$GNUPGHOME"
        unset GNUPGHOME
        tar xzf "nginx-${NGINX_VER}.tar.gz" || exit 1

        cd "$SRC_DIR/nginx-${NGINX_VER}" || exit 1

        NGINX_MODULES="--with-compat \
        --with-threads \
        --with-file-aio \
        --with-http_addition_module \
        --with-http_auth_request_module \
        --with-http_ssl_module \
        --with-http_v2_module \
        --with-http_v3_module \
        --with-http_mp4_module \
        --with-http_gunzip_module \
        --with-http_gzip_static_module \
        --with-http_stub_status_module \
        --with-http_realip_module \
        --with-http_secure_link_module \
        --with-http_slice_module \
        --with-http_sub_module \
        --with-mail \
        --with-mail_ssl_module \
        --with-stream \
        --with-stream_realip_module \
        --with-stream_ssl_module \
        --with-stream_ssl_preread_module"

        # Optional modules
        if [[ "$BROTLI" = 'y' ]]; then
            NGINX_MODULES=$(echo "$NGINX_MODULES"; echo "--add-module=$SRC_DIR/modules/ngx_brotli")
        fi

        if [[ "$GEOIP" = 'y' ]]; then
            NGINX_MODULES=$(echo "$NGINX_MODULES"; echo "--add-module=$SRC_DIR/modules/ngx_http_geoip2_module")
        fi

        if [[ "$MODSEC" = 'y' ]]; then
            git clone --depth 1 --quiet -b ${MODSEC_NGINX_VER} --single-branch \
                https://github.com/owasp-modsecurity/ModSecurity-nginx.git \
                "$SRC_DIR/modules/ModSecurity-nginx" || exit 1
            NGINX_MODULES=$(echo "$NGINX_MODULES"; echo "--add-module=$SRC_DIR/modules/ModSecurity-nginx")
        fi

        # See https://github.com/vozlt/nginx-module-vts for setup
        if [[ "$VTS" = 'y' ]]; then
            git clone --depth 1 --quiet -b ${VTS_VER} --single-branch \
                https://github.com/vozlt/nginx-module-vts.git \
                "$SRC_DIR/modules/nginx-module-vts" || exit 1
            NGINX_MODULES=$(echo "$NGINX_MODULES"; echo "--add-module=$SRC_DIR/modules/nginx-module-vts")
        fi

        # OpenSSL configure flags
        if [[ "$SSL" = '2' ]]; then
            OPENSSL_FLAGS="--with-openssl=$SRC_DIR/modules/openssl-${OPENSSL_VER} \
            --with-cc-opt=-Wno-deprecated-declarations \
            --with-ld-opt=-L$SRC_DIR/modules/openssl-${OPENSSL_VER}"
        else
            OPENSSL_FLAGS="--with-cc-opt=-Wno-deprecated-declarations"
        fi

        ./configure --prefix=/etc/nginx \
            --sbin-path=/usr/sbin/nginx \
            --modules-path=/usr/lib/nginx/modules \
            --conf-path=/etc/nginx/nginx.conf \
            --error-log-path=/var/log/nginx/error.log \
            --http-log-path=/var/log/nginx/access.log \
            --pid-path=/var/run/nginx.pid \
            --lock-path=/var/run/nginx.lock \
            --http-client-body-temp-path=/var/cache/nginx/client_temp \
            --http-proxy-temp-path=/var/cache/nginx/proxy_temp \
            --http-fastcgi-temp-path=/var/cache/nginx/fastcgi_temp \
            --http-uwsgi-temp-path=/var/cache/nginx/uwsgi_temp \
            --http-scgi-temp-path=/var/cache/nginx/scgi_temp \
            --user=nginx \
            --group=nginx \
            --with-pcre-jit \
            $OPENSSL_FLAGS \
            $NGINX_MODULES || { echo "configure failed. Sources kept in $SRC_DIR."; exit 1; }

        make -j "$(nproc)" || { echo "build failed. Sources kept in $SRC_DIR."; exit 1; }

        # Nginx's cache directory is not created by default
        mkdir -p /var/cache/nginx

        # Test the new binary against the live configuration before it
        # replaces anything. Skipped on a first install (no config yet).
        if [[ -e /etc/nginx/nginx.conf && -x /usr/sbin/nginx ]]; then
            if ! ./objs/nginx -t -c /etc/nginx/nginx.conf; then
                echo "New binary fails the config test. The running nginx was not replaced."
                echo "Sources kept in $SRC_DIR."
                exit 1
            fi
            cp -a /usr/sbin/nginx /usr/sbin/nginx.prev
        fi

        make install || { echo "make install failed. Sources kept in $SRC_DIR."; exit 1; }

        # remove debugging symbols
        strip -s /usr/sbin/nginx

        # systemd unit
        if [[ ! -s /lib/systemd/system/nginx.service ]]; then
            fetch "${REPO_RAW}/nginx.service" /lib/systemd/system/nginx.service \
                || { echo "nginx.service download failed"; exit 1; }
            systemctl daemon-reload
            systemctl enable nginx
        fi

        # sites-* and conf.d folders
        mkdir -p /etc/nginx/sites-available /etc/nginx/sites-enabled /etc/nginx/conf.d

        # Restart on the new binary. If it fails its test or does not
        # start, put the previous binary back and start that.
        systemctl unmask nginx
        if nginx -t && systemctl restart nginx && systemctl is-active --quiet nginx; then
            echo "nginx restarted on the new binary."
            MODSEC_SWAPPED=n
        else
            echo "New binary failed to start."
            restore_modsec
            if [[ -x /usr/sbin/nginx.prev ]]; then
                echo "Restoring the previous binary."
                cp -a /usr/sbin/nginx.prev /usr/sbin/nginx
                systemctl restart nginx
            fi
            echo "Sources kept in $SRC_DIR."
            exit 1
        fi

        # CRS update. Brings the checkout to CRS_VER and refreshes
        # crs-setup.conf from the matching example (local values live in
        # crs-overrides.conf). If the configuration test fails, the previous
        # CRS commit and crs-setup.conf are restored and nginx is reloaded.
        if [[ "$CRS_MANAGED" == 'y' && -d ${CRS_DIR}/.git ]]; then
            CRS_PREV=$(git -C ${CRS_DIR} rev-parse HEAD)
            SETUP_BAK=""
            if git -C ${CRS_DIR} fetch --quiet --depth 1 origin tag ${CRS_VER} \
               && git -C ${CRS_DIR} checkout --quiet ${CRS_VER}; then
                if ! cmp -s ${CRS_DIR}/crs-setup.conf.example ${MODSEC_DIR}/crs-setup.conf; then
                    SETUP_BAK=${MODSEC_DIR}/crs-setup.conf.bak-$(date +%F-%H%M%S)
                    cp -a ${MODSEC_DIR}/crs-setup.conf "$SETUP_BAK"
                    cp ${CRS_DIR}/crs-setup.conf.example ${MODSEC_DIR}/crs-setup.conf
                fi
                if nginx -t && systemctl reload nginx; then
                    echo "CRS is at ${CRS_VER}."
                else
                    echo "CRS ${CRS_VER} fails the configuration test. Restoring the previous CRS."
                    git -C ${CRS_DIR} checkout --quiet "$CRS_PREV"
                    [[ -n "$SETUP_BAK" ]] && cp -a "$SETUP_BAK" ${MODSEC_DIR}/crs-setup.conf
                    nginx -t && systemctl reload nginx
                    echo "Sources kept in $SRC_DIR."
                    exit 1
                fi
            else
                echo "Could not fetch or check out CRS ${CRS_VER} (local changes in ${CRS_DIR}?)."
                git -C ${CRS_DIR} checkout --quiet "$CRS_PREV" 2>/dev/null
                echo "Sources kept in $SRC_DIR."
                exit 1
            fi
        fi

        # modsecurity.conf update. New releases add rules to the recommended
        # file, so it becomes the base and the local settings are carried over.
        if [[ "$MODSEC" == 'y' && "$MODSEC_REFRESH" == 'y' ]]; then
            CONF=${MODSEC_DIR}/modsecurity.conf
            if ! merge_modsec_conf "$CONF" "${CONF}-recommended" "${CONF}.new"; then
                echo "$CONF has rules of its own, so it was left as found."
                echo "Compare it with ${CONF}-recommended"
            elif ! cmp -s "${CONF}.new" "$CONF"; then
                CONF_BAK=${CONF}.bak-$(date +%F-%H%M%S)
                cp -a "$CONF" "$CONF_BAK" || exit 1
                cat "${CONF}.new" > "$CONF"
                if nginx -t && systemctl reload nginx; then
                    echo "modsecurity.conf updated with your settings. Previous file: $CONF_BAK"
                else
                    echo "The new modsecurity.conf fails the configuration test. Restoring the previous one."
                    cp -a "$CONF_BAK" "$CONF"
                    nginx -t && systemctl reload nginx
                fi
            fi
            rm -f "${CONF}.new"
        fi

        # Block Nginx from being installed via APT
        if grep -qE '^ID="?(debian|ubuntu)"?$' /etc/os-release 2>/dev/null
        then
            cd /etc/apt/preferences.d/ || exit 1
            echo -e "Package: nginx*\\nPin: release *\\nPin-Priority: -1" > nginx-block
        fi

        # Build manifest: what went into this binary.
        {
            echo "built:      $(date '+%F %T %Z')"
            echo "nginx:      ${NGINX_VER}"
            if [[ "$SSL" = '2' ]]; then echo "openssl:    ${OPENSSL_VER} (source)"; else echo "openssl:    system $(openssl version | awk '{print $2}')"; fi
            [[ "$MODSEC" = 'y' ]] && echo "libmodsec:  ${MODSEC_VER}"
            [[ "$MODSEC" = 'y' ]] && echo "connector:  ${MODSEC_NGINX_VER}"
            if [[ "$MODSEC" = 'y' ]]; then
                if [[ "$CRS_MANAGED" = 'y' ]]; then
                    echo "crs:        $(git -C ${CRS_DIR} describe --tags 2>/dev/null || echo unknown)"
                else
                    echo "crs:        not managed by this script (${MODSEC_DIR}/rules left as found)"
                fi
            fi
            [[ "$BROTLI" = 'y' ]] && echo "brotli:     ${BROTLI_COMMIT}"
            [[ "$GEOIP" = 'y' ]] && echo "geoip2:     ${GEOIP2_COMMIT} (libmaxminddb ${LIBMAXMINDDB_VER})"
            [[ "$VTS" = 'y' ]] && echo "vts:        ${VTS_VER}"
        } > "$MANIFEST"

        # Removing temporary Nginx and modules files
        rm -rf "$SRC_DIR"

        if grep -rqs '/opt/geoip' /etc/nginx; then
            echo "NOTE: your nginx config still points at /opt/geoip, which is no longer"
            echo "      updated. geoipupdate writes to /var/lib/GeoIP."
        fi

        echo "Installation done. Build manifest: $MANIFEST"
        cat "$MANIFEST"
    exit
    ;;
    2) # Uninstall Nginx
        while [[ $RM_CONF !=  "y" && $RM_CONF != "n" ]]; do
            read -p "       Remove configuration files ? [y/n]: " -e RM_CONF
        done
        while [[ $RM_LOGS !=  "y" && $RM_LOGS != "n" ]]; do
            read -p "       Remove logs files ? [y/n]: " -e RM_LOGS
        done
        while [[ $RM_CRS !=  "y" && $RM_CRS != "n" ]]; do
            read -p "       Remove OWASP CRS from ${CRS_DIR} ? [y/n]: " -e RM_CRS
        done

        # Stop Nginx
        systemctl stop nginx

        # Removing Nginx files and modules files.
        # /usr/sbin/nginx is named exactly, not globbed.
        rm -rf "$SRC_DIR" \
        /usr/sbin/nginx \
        /usr/sbin/nginx.prev \
        /usr/local/modsecurity.prev \
        /usr/lib/nginx \
        /etc/logrotate.d/nginx \
        /var/cache/nginx \
        /lib/systemd/system/nginx.service \
        /etc/systemd/system/multi-user.target.wants/nginx.service

        systemctl daemon-reload

        # Remove conf files
        if [[ "$RM_CONF" = 'y' ]]; then
            rm -rf /etc/nginx/
            rm -f /etc/logrotate.d/modsecurity
        fi

        # Remove logs
        if [[ "$RM_LOGS" = 'y' ]]; then
            rm -rf /var/log/nginx
            rm -f /var/log/modsec_audit.log*
        fi

        # Remove CRS. Kept separate from RM_CONF because the rules live
        # outside /etc/nginx.
        if [[ "$RM_CRS" = 'y' ]]; then
            rm -rf ${CRS_DIR}
        fi

        # Remove Nginx APT block
        if grep -qE '^ID="?(debian|ubuntu)"?$' /etc/os-release 2>/dev/null
        then
            rm -f /etc/apt/preferences.d/nginx-block
        fi

        echo "Uninstallation done."

        exit
    ;;
    *) # Exit
        exit
    ;;

esac