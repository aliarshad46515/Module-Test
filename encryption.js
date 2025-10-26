import crypto from "crypto";
import fs from "fs";

const ALGORITHM = "aes-256-gcm";
const CURVE = "secp256k1";

export function generateKeyPair() {
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", {
        namedCurve: CURVE,
    });

    return {
        publicKey: publicKey.export({ type: "spki", format: "pem" }),
        privateKey: privateKey.export({ type: "pkcs8", format: "pem" }),
    };
}

export function encryptFile(inputPath, outputPath, publicKeyPem) {
    const fileData = fs.readFileSync(inputPath);

    // Generate random AES key and IV
    const aesKey = crypto.randomBytes(32);
    const iv = crypto.randomBytes(12);

    // Encrypt the file data
    const cipher = crypto.createCipheriv(ALGORITHM, aesKey, iv);
    const encryptedData = Buffer.concat([cipher.update(fileData), cipher.final()]);
    const authTag = cipher.getAuthTag();

    // Encrypt AES key using ECC public key
    const publicKey = crypto.createPublicKey(publicKeyPem);
    const sharedSecret = crypto.diffieHellman({
        privateKey: crypto.createPrivateKey(
            crypto.generateKeyPairSync("ec", { namedCurve: CURVE }).privateKey.export({
                type: "pkcs8",
                format: "pem",
            })
        ),
        publicKey,
    });

    // Derive encryption key for AES key
    const derivedKey = crypto.createHash("sha256").update(sharedSecret).digest();
    const keyCipher = crypto.createCipheriv(ALGORITHM, derivedKey, iv);
    const encryptedAesKey = Buffer.concat([keyCipher.update(aesKey), keyCipher.final()]);

    // Save to output file
    const output = Buffer.concat([iv, authTag, encryptedAesKey, encryptedData]);
    fs.writeFileSync(outputPath, output);

    console.log(`✅ File encrypted: ${outputPath}`);
}

export function decryptFile(inputPath, outputPath, privateKeyPem) {
    const inputData = fs.readFileSync(inputPath);

    const iv = inputData.slice(0, 12);
    const authTag = inputData.slice(12, 28);
    const encryptedAesKey = inputData.slice(28, 28 + 48);
    const encryptedData = inputData.slice(28 + 48);

    // Derive shared secret again
    const privateKey = crypto.createPrivateKey(privateKeyPem);
    const publicKey = crypto.createPublicKey(privateKey);
    const sharedSecret = crypto.diffieHellman({ privateKey, publicKey });
    const derivedKey = crypto.createHash("sha256").update(sharedSecret).digest();

    // Decrypt AES key
    const keyDecipher = crypto.createDecipheriv(ALGORITHM, derivedKey, iv);
    const aesKey = Buffer.concat([
        keyDecipher.update(encryptedAesKey),
        console.log(keyDecipher.update(encryptedAesKey)),
        keyDecipher.final(),
    ]);

    // Decrypt file
    const decipher = crypto.createDecipheriv(ALGORITHM, aesKey, iv);
    decipher.setAuthTag(authTag);
    const decryptedData = Buffer.concat([
        decipher.update(encryptedData),
        decipher.final(),
    ]);

    fs.writeFileSync(outputPath, decryptedData);
    console.log(`✅ File decrypted: ${outputPath}`);
}
