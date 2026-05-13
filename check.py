import os
from nfc_crypto import get_crypto_service

# Set your environment variables
os.environ["NFC_MASTER_ADMIN_KEY"] = "1e1341e78b5fb8421133aae9bac8c9fe"
os.environ["NFC_MASTER_SUN_KEY"] = "c737479fc93d9e68260496094c15e01d"
os.environ["NFC_MASTER_SUN_KEY_PREVIOUS"] = "00112233445566778899aabbccddeeff"

service = get_crypto_service()

# Test Case: Provisioning a chip with UID 04A1B2C3D4E5F6
test_uid = "04A1B2C3D4E5F6"
provision_data = service.generate_provisioning_key(test_uid)

print(f"UID: {provision_data['uid']}")
print(f"Admin Key (K0): {provision_data['key0_hex']}")
print(f"SUN Key (K1):   {provision_data['key1_hex']}")
print(f"Legacy Check:   {len(service._previous_sun_keys)} legacy key(s) loaded.")

