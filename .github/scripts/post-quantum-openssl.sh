#!/usr/bin/env bash
set -euo pipefail
umask 077
export LC_ALL=C

pilot_dir=${PILOT_DIR:?Set PILOT_DIR to the OpenSSL peer workspace}
mkdir -p "$pilot_dir"
pilot_dir=$(cd "$pilot_dir" && pwd)
public_files="$pilot_dir/public"
private_files="$pilot_dir/private"
peer_public="$pilot_dir/peer-public"
outgoing="$pilot_dir/outgoing"
incoming="$pilot_dir/incoming"

fingerprint() {
    openssl x509 -in "$1" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f'
}

payload() {
    printf 'EasyCrypt hosted pilot %s %s\r\n\000\245\377' "$1" "$2"
}

prepare() {
    mkdir -p "$public_files" "$private_files"
    cd "$private_files"

    openssl req -new -x509 -newkey ML-DSA-65 -noenc -days 1 -subj '/CN=OpenSSL Pilot Issuer' \
        -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
        -addext 'subjectKeyIdentifier=hash' -keyout issuer.key -out "$public_files/issuer.pem"
    cp "$public_files/issuer.pem" issuer.pem
    fingerprint issuer.pem > "$public_files/issuer.sha256"

    cat > recipient.ext <<'EOF'
keyUsage=critical,keyEncipherment
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
subjectAltName=URI:https://pilot.example.test/recipients/openssl
EOF
    for version in 1 2; do
        openssl genpkey -algorithm ML-KEM-768 -out "recipient-v$version.key"
        openssl pkey -in "recipient-v$version.key" -pubout -out "recipient-v$version.pub"
        openssl x509 -new -force_pubkey "recipient-v$version.pub" -subj '/CN=OpenSSL Pilot Recipient' \
            -CA issuer.pem -CAkey issuer.key -set_serial "$version" -days 1 \
            -extfile recipient.ext -out "$public_files/recipient-v$version.pem"
    done

    : > index.txt
    printf '01\n' > crlnumber
    cat > ca.cnf <<'EOF'
[ca]
default_ca = issuer
[issuer]
database = index.txt
certificate = issuer.pem
private_key = issuer.key
default_md = default
default_crl_hours = 1
crlnumber = crlnumber
crl_extensions = crl_ext
[crl_ext]
authorityKeyIdentifier = keyid:always
EOF
    openssl ca -config ca.cnf -gencrl -out "$public_files/current.crl.pem"
    openssl ca -config ca.cnf -revoke "$public_files/recipient-v1.pem" -crl_reason superseded
    openssl ca -config ca.cnf -gencrl -out "$public_files/rotation.crl.pem"
}

verify_recipient() {
    openssl verify -x509_strict -check_ss_sig -trusted "$peer_public/issuer.pem" \
        -CRLfile "$peer_public/$1.crl.pem" -crl_check "$peer_public/recipient-$2.pem"
}

encrypt_for() {
    local version=$1
    local certificate="$peer_public/recipient-$version.pem"
    openssl x509 -in "$certificate" -noout -ext subjectAltName |
        sed '1d;s/^[[:space:]]*//' | grep -Fx 'URI:https://pilot.example.test/recipients/java'
    openssl x509 -in "$certificate" -noout -ext keyUsage |
        sed '1d;s/^[[:space:]]*//' | grep -Fx 'Key Encipherment'
    openssl x509 -in "$certificate" -noout -text |
        grep -Ei 'Public Key Algorithm: (ML-KEM-768|id-alg-ml-kem-768)$'
    payload openssl "$version" | openssl cms -encrypt -binary -aes-256-gcm -aes256-wrap \
        -outform DER -out "$outgoing/$version.cms" -recip "$certificate"
}

send() {
    mkdir -p "$outgoing"
    test "$(fingerprint "$peer_public/issuer.pem")" = "$(cat "$peer_public/issuer.sha256")"
    verify_recipient current v1
    encrypt_for v1
    if result=$(verify_recipient rotation v1 2>&1); then
        printf 'Retired Java recipient unexpectedly passed validation\n' >&2
        exit 1
    fi
    if [[ "$result" != *"certificate revoked"* ]]; then
        printf '%s\n' "$result" >&2
        exit 1
    fi
    verify_recipient rotation v2
    encrypt_for v2
}

receive() {
    for version in v1 v2; do
        openssl cms -decrypt -binary -inform DER -in "$incoming/$version.cms" \
            -recip "$public_files/recipient-$version.pem" -inkey "$private_files/recipient-$version.key" \
            -out "$private_files/recovered-$version.bin"
        cmp <(payload java "$version") "$private_files/recovered-$version.bin"
        printf 'Verified EasyCrypt envelope for OpenSSL recipient %s\n' "$version"
    done
}

case "${1:-}" in
    prepare) prepare ;;
    send) send ;;
    receive) receive ;;
    *) printf 'Usage: %s {prepare|send|receive}\n' "$0" >&2; exit 2 ;;
esac
