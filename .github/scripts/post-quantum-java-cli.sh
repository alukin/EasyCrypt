#!/usr/bin/env bash
set -euo pipefail
umask 077

pilot_dir=${PILOT_DIR:?Set PILOT_DIR to the EasyCrypt peer workspace}
peer_public="$pilot_dir/peer-public"
private_files="$pilot_dir/private"
outgoing="$pilot_dir/outgoing"
incoming="$pilot_dir/incoming"
jar=easycrypt-util/target/easycrypt.jar

payload() {
    printf 'EasyCrypt hosted pilot %s %s\r\n\000\245\377' "$1" "$2"
}

encrypt_for() {
    local version=$1 crl=$2 output=$3
    local plaintext="$private_files/java-$version.bin"
    payload java "$version" > "$plaintext"
    java -jar "$jar" cms encrypt --in "$plaintext" --out "$output" \
        --recipient "$peer_public/recipient-$version.pem" \
        --recipient-uri https://pilot.example.test/recipients/openssl \
        --trust-anchor "$peer_public/issuer.pem" \
        --trust-anchor-sha256 "$(cat "$peer_public/issuer.sha256")" \
        --crl "$peer_public/$crl.crl.pem"
}

send() {
    mkdir -p "$outgoing"
    encrypt_for v1 current "$outgoing/v1.cms"
    if result=$(encrypt_for v1 rotation "$private_files/retired.cms" 2>&1); then
        printf 'Retired OpenSSL recipient unexpectedly passed CLI validation\n' >&2
        exit 1
    fi
    if [[ "$result" != *"has been revoked"* || -e "$private_files/retired.cms" ]]; then
        printf '%s\n' "$result" >&2
        exit 1
    fi
    encrypt_for v2 rotation "$outgoing/v2.cms"
}

receive() {
    for version in v1 v2; do
        local recovered="$private_files/recovered-$version.bin"
        java -jar "$jar" cms decrypt --in "$incoming/$version.cms" --out "$recovered" \
            --keystore "$private_files/recipient.p12" --password-file "$private_files/password"
        cmp <(payload openssl "$version") "$recovered"
        printf 'Verified OpenSSL envelope for EasyCrypt recipient %s using the packaged CLI\n' "$version"
    done
}

case "${1:-}" in
    send) send ;;
    receive) receive ;;
    *) printf 'Usage: %s {send|receive}\n' "$0" >&2; exit 2 ;;
esac
