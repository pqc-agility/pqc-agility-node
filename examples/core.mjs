// Post-quantum algorithms without a database: ML-DSA-65 signatures and ML-KEM-768 key
// encapsulation, straight from the core.
//
// For applications that keep their own keys, or want one operation without the engine. The
// engine adds what this leaves to you: key versions, policy, the formats that record which
// algorithm protected each value, and rotation.
//
// Run: examples/run.sh core (no database needed).
import { Core } from "@pqc-agility/pqc-agility";

using core = new Core({ config_version: 1, profile: "development", io: "native" });

// ---- ML-DSA-65 (FIPS 204): sign and verify
const [privateKey, publicKey] = core.generateKey("ML-DSA-65");
const message = "Pay 10.00 EUR to account 12345";
const signature = core.sign("ML-DSA-65", privateKey, message);
console.log(`ML-DSA-65: public key ${publicKey.length} bytes, signature ${signature.length} bytes`);
console.log(`signature valid: ${core.verify("ML-DSA-65", publicKey, message, signature)}`);
const changed = "Pay 99.00 EUR to account 12345";
console.log(`signature valid for a changed message: ${core.verify("ML-DSA-65", publicKey, changed, signature)}`);

// ---- ML-KEM-768 (FIPS 203): agree on a shared secret
// The receiver publishes a public key; the sender encapsulates a fresh secret to it.
const [receiverPrivate, receiverPublic] = core.generateKey("ML-KEM-768");
const [ciphertext, senderSecret] = core.kemEncapsulate("ML-KEM-768", receiverPublic);
const receiverSecret = core.kemDecapsulate("ML-KEM-768", receiverPrivate, ciphertext);
console.log(`ML-KEM-768: public key ${receiverPublic.length} bytes, ciphertext ${ciphertext.length} bytes`);
console.log(`both sides hold the same ${senderSecret.length}-byte secret: ${senderSecret.equals(receiverSecret)}`);
if (!senderSecret.equals(receiverSecret)) process.exit(1);
