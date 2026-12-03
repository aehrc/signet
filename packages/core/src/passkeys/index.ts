/*
 * Copyright © 2026, Commonwealth Scientific and Industrial Research Organisation
 * (CSIRO) ABN 41 687 119 230. Licensed under the Apache License, Version 2.0.
 */

/**
 * Author: John Grimes
 */

export {
  counterAccepted,
  decidePasskeySignIn,
  MAX_PASSKEYS_PER_ACCOUNT,
  MAX_PASSKEY_NAME_LENGTH,
  passkeyCapReached,
  passkeyName,
  PASSKEY_CHALLENGE_TTL_SECONDS,
  type PasskeySignInDecision,
  type PasskeySignInFacts,
  type PasskeySignInRefusal,
} from "./policy.js";
export {
  CREDENTIAL_MANAGEMENT_REFUSAL_MESSAGES,
  credentialManagementRefusal,
  endpointOffersPasskeys,
  passwordChangeProof,
  type CredentialManagementFacts,
  type CredentialManagementRefusal,
  type PasswordChangeEvidence,
  type PasswordChangeProof,
} from "./selfService.js";
