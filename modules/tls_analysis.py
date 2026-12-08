import socket
import ssl
from datetime import datetime, timezone
import fnmatch

from cryptography import x509
from cryptography.x509.oid import ExtensionOID


def check_hostname_match(hostname, san_names):
    """
    Check whether the hostname matches a DNS SAN entry.
    """
    hostname = hostname.lower()

    for name in san_names:
        name = name.lower()

        if fnmatch.fnmatchcase(hostname, name):
            return True

    return False


def analyze_tls(hostname, port=443):

    result = {
        "hostname": hostname,
        "port": port
    }

    # TLS context for certificate inspection only.
    # This does NOT verify certificate trust.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    try:
        with socket.create_connection(
            (hostname, port), timeout=10
        ) as sock:

            with context.wrap_socket(
                sock, server_hostname=hostname
            ) as tls:

                cert_der = tls.getpeercert(binary_form=True)

                result["tls_version"] = tls.version()
                result["cipher"] = tls.cipher()[0]

        if not cert_der:
            result["error"] = "No certificate received"
            return result

        # Parse the DER-encoded X.509 certificate
        cert = x509.load_der_x509_certificate(cert_der)

        # Extract certificate validity dates
        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc
        now = datetime.now(timezone.utc)

        # Check certificate date validity
        if now < not_before:
            validity_status = "NOT YET VALID"
        elif now > not_after:
            validity_status = "EXPIRED"
        else:
            validity_status = "Within validity period"

        # Store certificate details
        result["certificate"] = {
            "subject": cert.subject.rfc4514_string(),
            "issuer": cert.issuer.rfc4514_string(),
            "serial_number": hex(cert.serial_number),
            "valid_from": not_before.isoformat(),
            "valid_until": not_after.isoformat(),
            "days_until_expiry": (not_after - now).days,
            "validity_status": validity_status,
            "signature_algorithm": (
                cert.signature_hash_algorithm.name
                if cert.signature_hash_algorithm else "Unknown"
            )
        }

        # Extract Subject Alternative Names
        try:
            san = cert.extensions.get_extension_for_oid(
                ExtensionOID.SUBJECT_ALTERNATIVE_NAME
            ).value

            san_names = san.get_values_for_type(x509.DNSName)

        except x509.ExtensionNotFound:
            san_names = []

        result["certificate"]["subject_alt_names"] = san_names

        # Check hostname against certificate SAN
        result["certificate"]["hostname_match"] = (
            check_hostname_match(hostname, san_names)
        )

        # Extract public key information
        public_key = cert.public_key()

        result["certificate"]["public_key_type"] = (
            type(public_key).__name__
        )

        result["certificate"]["public_key_size"] = getattr(
            public_key, "key_size", "Not applicable"
        )

        # Trust is not verified in this inspection connection
        result["trust_status"] = (
            "NOT VERIFIED - certificate inspection only"
        )

    except (OSError, ssl.SSLError, ValueError) as error:
        result["error"] = str(error)

    return result
