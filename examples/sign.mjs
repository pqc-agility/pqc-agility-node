import { Core } from "@pqc-agility/pqc-agility";

using core = new Core({ config_version: 1, profile: "development", io: "native" });
const [privateKey, publicKey] = core.generateKey("ML-DSA-65");
const signature = core.sign("ML-DSA-65", privateKey, "Hello");

console.log(core.verify("ML-DSA-65", publicKey, "Hello", signature));   // true
console.log(core.verify("ML-DSA-65", publicKey, "Changed", signature)); // false
