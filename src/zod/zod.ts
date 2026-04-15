import z from "zod";

const CreateHSMKeySchema = z.object({
    HSM_LIB_PATH: z.string(),
    HSM_SLOT_ID: z.number(),
    HSM_PIN: z.string(),
    HSM_KEY_LABEL: z.string(),
    HSM_KEY_ID: z.string(),

})

export default CreateHSMKeySchema;

