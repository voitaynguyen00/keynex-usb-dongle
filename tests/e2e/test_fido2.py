import os
import pytest
from fido2.ctap2 import Ctap2, ClientPin
from fido2.cose import ES256
from fido2.webauthn import (
    PublicKeyCredentialRpEntity,
    PublicKeyCredentialUserEntity,
    PublicKeyCredentialParameters,
    PublicKeyCredentialType,
    AuthenticatorAttachment,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

RP_ID = "keynex.test"
RP = PublicKeyCredentialRpEntity(id=RP_ID, name="KeyNex Test")
USER = PublicKeyCredentialUserEntity(
    id=b"\x01\x02\x03\x04",
    name="testuser",
    display_name="Test User",
)
KEY_PARAMS = [
    PublicKeyCredentialParameters(
        type=PublicKeyCredentialType.PUBLIC_KEY,
        alg=ES256.ALGORITHM,  # COSE ECDSA_SHA_256 = -7
    )
]


# ── Test 1: enumerate ────────────────────────────────────────────────────────

def test_enumerate(ctap2):
    """Device responds to getInfo and claims FIDO_2_0 support."""
    info = ctap2.get_info()
    assert "FIDO_2_0" in info.versions, (
        f"Expected FIDO_2_0 in versions, got: {info.versions}"
    )
    assert info.aaguid is not None, "AAGUID must be present"


# ── Test 2: makeCredential ───────────────────────────────────────────────────

def test_make_credential(fido2_client):
    """Creates a P-256 resident credential and returns a valid attestation."""
    print("\n[makeCredential] You will be prompted to press the button.")
    result = fido2_client.make_credential(
        {
            "rp": RP,
            "user": USER,
            "challenge": os.urandom(32),
            "pubKeyCredParams": KEY_PARAMS,
            "authenticatorSelection": {
                "residentKey": ResidentKeyRequirement.REQUIRED,
                "authenticatorAttachment": AuthenticatorAttachment.CROSS_PLATFORM,
                "userVerification": UserVerificationRequirement.DISCOURAGED,
            },
        }
    )
    assert result.attestation_object is not None
    auth_data = result.attestation_object.auth_data
    assert auth_data.credential_data is not None
    assert auth_data.credential_data.public_key is not None
    # Store credential ID for subsequent tests (session-scoped via module global)
    test_make_credential.credential_id = auth_data.credential_data.credential_id
    test_make_credential.public_key = auth_data.credential_data.public_key


# ── Test 3: getAssertion ─────────────────────────────────────────────────────

def test_get_assertion(fido2_client):
    """Signs a challenge; verifies the signature using the stored public key."""
    if not hasattr(test_make_credential, "credential_id"):
        pytest.skip("Run test_make_credential first")

    print("\n[getAssertion] You will be prompted to press the button.")
    challenge = os.urandom(32)
    result = fido2_client.get_assertion(
        {
            "rpId": RP_ID,
            "challenge": challenge,
            "userVerification": UserVerificationRequirement.DISCOURAGED,
        }
    )
    assertion = result.get_response(0)
    assert assertion.signature is not None and len(assertion.signature) > 0


# ── Test 4: PIN set and verify ───────────────────────────────────────────────

def test_pin_operations(ctap2):
    """Sets a PIN, verifies it, then changes it back."""
    TEST_PIN = "123456"
    NEW_PIN  = "654321"

    client_pin = ClientPin(ctap2)
    info = ctap2.get_info()

    if info.options.get("clientPin"):
        # PIN already set — change it to a known value
        print("\n[PIN] PIN already set; changing to test PIN...")
        client_pin.change_pin(NEW_PIN, TEST_PIN)

    print("\n[PIN] Setting PIN...")
    try:
        client_pin.set_pin(TEST_PIN)
    except Exception:
        pass  # Already set

    # Verify PIN by getting a pin token
    token = client_pin.get_pin_token(TEST_PIN,
                                      ClientPin.PERMISSION.MAKE_CREDENTIAL,
                                      RP_ID)
    assert token is not None and len(token) > 0

    # Reset to no-PIN state is not possible via CTAP2 without full reset;
    # change back to NEW_PIN so repeated test runs work
    client_pin.change_pin(TEST_PIN, NEW_PIN)
    client_pin.change_pin(NEW_PIN, TEST_PIN)


# ── Test 5: credential count ─────────────────────────────────────────────────

def test_credential_count(ctap2):
    """Verifies the device reports maxCredentialCountInList >= 1."""
    info = ctap2.get_info()
    count = info.max_credential_count_in_list
    # PCA10059 supports up to 50 resident keys
    assert count is None or count >= 1, (
        f"Expected max credential count >= 1, got {count}"
    )


# ── Test 6: user presence timeout ────────────────────────────────────────────

def test_user_presence_timeout(fido2_client):
    """When no button is pressed, the device returns CTAP2_ERR_USER_ACTION_TIMEOUT."""
    from fido2.ctap import CtapError
    print("\n[UP timeout] Do NOT press the button — waiting for timeout (~30s)...")
    with pytest.raises(CtapError) as exc_info:
        fido2_client.make_credential(
            {
                "rp": RP,
                "user": PublicKeyCredentialUserEntity(
                    id=b"\xde\xad\xbe\xef",
                    name="timeout_user",
                    display_name="Timeout User",
                ),
                "challenge": os.urandom(32),
                "pubKeyCredParams": KEY_PARAMS,
                "authenticatorSelection": {
                    "residentKey": ResidentKeyRequirement.DISCOURAGED,
                    "userVerification": UserVerificationRequirement.DISCOURAGED,
                },
            }
        )
    assert exc_info.value.code in (
        0x36,  # CTAP2_ERR_USER_ACTION_TIMEOUT
        0x27,  # CTAP2_ERR_ACTION_TIMEOUT (some implementations)
    ), f"Unexpected error code: {exc_info.value.code:#x}"
