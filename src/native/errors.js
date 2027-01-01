// Errors of the native backend, with the same reasons and messages as the Rust core
// (spec/conformance/vectors/core-operations-v1.json checks both).

import { REASON_MESSAGES } from "./reasons.js";

/** A refused request or a failed operation: `reason` is what applications match on. */
export class CoreError extends Error {
  constructor(reason, message) {
    super(message);
    this.name = "CoreError";
    this.reason = reason;
  }
}

/** A request the core refuses before any cryptography (`invalid_request`). */
export function requestError(message) {
  return new CoreError("invalid_request", message);
}

/** A cryptographic failure: the message only describes the reason, never a value. */
export function cryptoError(reason) {
  const message = REASON_MESSAGES[reason];
  if (message === undefined) throw new Error(`unknown reason ${reason}`);
  return new CoreError(reason, message);
}

/** The core's provider errors, as the core reports them (crypto_core.rs, From<ProviderError>). */
export const providerInvalid = () => cryptoError("invalid_input");
export const providerUnavailable = () => cryptoError("provider_unavailable");
export const providerFailure = () => cryptoError("provider_failure");
