// The error type, in its own module so the installer can use it before a library is installed.

/** A failed call: `reason` is a stable code (for example `key_not_found`, `invalid_request`). */
export class PqcaError extends Error {
  constructor(reason, message, correlationId = null) {
    super(`${reason}: ${message}`);
    this.name = "PqcaError";
    this.reason = reason;
    this.detail = message;
    this.correlationId = correlationId;
  }
}
