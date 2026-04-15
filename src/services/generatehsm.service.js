// src/services/generatehsm.service.js
// ─────────────────────────────────────────────────────────────────────────────
// HSM Service — PKCS#11 Key Generation via SoftHSM2 / Physical HSM
//
// Generates an RSA-2048 keypair inside the HSM. The private key never leaves
// the device (extractable: false). Returns handles for use in signing ops.
// ─────────────────────────────────────────────────────────────────────────────

const PKCS11 = require('pkcs11js');                        // ✅ CommonJS only — no 'import'
const { createHSMKeySchema } = require('../zod/zod');      // ✅ require() instead of import

/**
 * Generate an RSA-2048 keypair inside the HSM.
 *
 * @param {object} params
 * @param {string} params.HSM_LIB_PATH   - Path to the PKCS#11 .so / .dylib
 * @param {string} params.HSM_SLOT_ID    - Slot index (as string or number)
 * @param {string} params.HSM_PIN        - User PIN for the token
 * @param {string} params.HSM_KEY_LABEL  - CKA_LABEL for both keys
 * @param {string} params.HSM_KEY_ID     - CKA_ID (hex string) for both keys
 * @returns {Promise<{ publicKeyHandle, privateKeyHandle, label, id }>}
 */
async function CreateHsmKey(params) {
    // ── Validate input with Zod before touching the HSM ──────────────────────
    const parsed = createHSMKeySchema.safeParse(params);    // ✅ validate, don't use as param name
    if (!parsed.success) {
        throw new Error(
            `Invalid HSM config: ${parsed.error.errors.map(e => e.message).join(', ')}`
        );
    }

    const {
        HSM_LIB_PATH,
        HSM_SLOT_ID,
        HSM_PIN,
        HSM_KEY_LABEL,
        HSM_KEY_ID,
    } = parsed.data;

    const pkcs11 = new PKCS11.PKCS11();
    pkcs11.load(HSM_LIB_PATH);
    pkcs11.C_Initialize();

    try {
        // ── Slot discovery ──────────────────────────────────────────────────────
        const slots = pkcs11.C_GetSlotList(true);
        if (!slots.length) {
            throw new Error('No HSM slot with an initialised token found');
        }

        const slotIndex = Number(HSM_SLOT_ID);
        const slot = slots[slotIndex];
        if (slot === undefined) {
            throw new Error(
                `Slot index ${HSM_SLOT_ID} not found — available slots: ${slots.length}`
            );
        }

        // ── Open session & login ────────────────────────────────────────────────
        const session = pkcs11.C_OpenSession(
            slot,
            PKCS11.CKF_RW_SESSION | PKCS11.CKF_SERIAL_SESSION
        );

        pkcs11.C_Login(session, PKCS11.CKU_USER, HSM_PIN);

        // ── Generate RSA-2048 keypair ───────────────────────────────────────────
        const keyPair = pkcs11.C_GenerateKeyPair(
            session,
            { mechanism: PKCS11.CKM_RSA_PKCS_KEY_PAIR_GEN },
            // Public key template
            {
                keyType: PKCS11.CKK_RSA,
                token: true,
                label: HSM_KEY_LABEL,
                id: Buffer.from(HSM_KEY_ID),
                modulusBits: 2048,
                publicExponent: Buffer.from('010001', 'hex'),
                verify: true,
                encrypt: true,
            },
            // Private key template
            {
                keyType: PKCS11.CKK_RSA,
                token: true,
                label: HSM_KEY_LABEL,
                id: Buffer.from(HSM_KEY_ID),
                sign: true,
                decrypt: true,
                sensitive: true,
                extractable: false,   // private key never leaves the HSM
            }
        );

        console.log('✅ HSM keypair generated in SoftHSM2');
        console.log('Label:', HSM_KEY_LABEL, ' | ID:', HSM_KEY_ID);
        console.log('Public handle:', keyPair.publicKey);
        console.log('Private handle:', keyPair.privateKey);

        // ── Optional: read back modulus length to confirm generation ───────────
        const attrs = pkcs11.C_GetAttributeValue(session, keyPair.publicKey, [
            { type: PKCS11.CKA_MODULUS },
            { type: PKCS11.CKA_PUBLIC_EXPONENT },
        ]);
        console.log('Modulus length (bits):', attrs[0].value.length * 8);

        // ── Clean up session ────────────────────────────────────────────────────
        pkcs11.C_Logout(session);
        pkcs11.C_CloseSession(session);

        return {
            publicKeyHandle: keyPair.publicKey,   // handle to the public key in the HSM
            privateKeyHandle: keyPair.privateKey,  // handle to the private key in the HSM
            label: HSM_KEY_LABEL,
            id: HSM_KEY_ID,
        };

    } catch (error) {
        console.error('❌ Error generating HSM keypair:', error);
        throw error;
    } finally {
        pkcs11.C_Finalize();   // always release the library, even on error
    }
}

module.exports = { CreateHsmKey };   // ✅ CommonJS export — matches require() in controller