import crypto from "crypto";
import fs from "fs";

const AES_ALGO = "aes-256-gcm";
const CURVE = "secp256k1";

function u32(num) {
    const buf = Buffer.alloc(4);
    buf.writeUInt32LE(num);
    return buf;
}

export function generateKeyPair() {
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", {
        namedCurve: CURVE,
    });

    return {
        publicKey: publicKey.export({ type: "spki", format: "pem" }),
        privateKey: privateKey.export({ type: "pkcs8", format: "pem" }),
    };
}

export function encryptFile(inputPath, outputPath, senderPrivateKeyPem, receiverPublicKeyPem) {
    const fileData = fs.readFileSync(inputPath);

    // Generate AES key and IV
    const aesKey = crypto.randomBytes(32);
    const iv = crypto.randomBytes(12);

    // Encrypt file data
    const cipher = crypto.createCipheriv(AES_ALGO, aesKey, iv);
    const encryptedData = Buffer.concat([cipher.update(fileData), cipher.final()]);
    const authTag = cipher.getAuthTag();

    // Derive shared secret via ECDH
    const senderPriv = crypto.createPrivateKey(senderPrivateKeyPem);
    const receiverPub = crypto.createPublicKey(receiverPublicKeyPem);
    const sharedSecret = crypto.diffieHellman({ privateKey: senderPriv, publicKey: receiverPub });
    const derivedKey = crypto.createHash("sha256").update(sharedSecret).digest();

    // Encrypt AES key with derived key (different IV)
    const keyIv = crypto.randomBytes(12);
    const keyCipher = crypto.createCipheriv(AES_ALGO, derivedKey, keyIv);
    const encryptedAesKey = Buffer.concat([keyCipher.update(aesKey), keyCipher.final()]);
    const keyAuthTag = keyCipher.getAuthTag();

    // Save all combined
    // const output = Buffer.concat([iv, authTag, keyIv, keyAuthTag, encryptedAesKey, encryptedData]);
    const output = Buffer.concat([
        u32(iv.length), iv,
        u32(authTag.length), authTag,
        u32(keyIv.length), keyIv,
        u32(keyAuthTag.length), keyAuthTag,
        u32(encryptedAesKey.length), encryptedAesKey,
        u32(encryptedData.length), encryptedData,
    ]);

    fs.writeFileSync(outputPath, output);
}

export function decryptFile(inputPath, outputPath, receiverPrivateKeyPem, senderPublicKeyPem) {
    const input = fs.readFileSync(inputPath);
    let offset = 0;

    const readBlock = () => {
        const len = input.readUInt32LE(offset);
        offset += 4;
        const block = input.slice(offset, offset + len);
        offset += len;
        return block;
    };

    const iv = readBlock();
    const authTag = readBlock();
    const keyIv = readBlock();
    const keyAuthTag = readBlock();
    const encryptedAesKey = readBlock();
    const encryptedData = readBlock();

    const receiverPriv = crypto.createPrivateKey(receiverPrivateKeyPem);
    const senderPub = crypto.createPublicKey(senderPublicKeyPem);
    const sharedSecret = crypto.diffieHellman({ privateKey: receiverPriv, publicKey: senderPub });
    const derivedKey = crypto.createHash("sha256").update(sharedSecret).digest();

    const keyDecipher = crypto.createDecipheriv(AES_ALGO, derivedKey, keyIv);
    keyDecipher.setAuthTag(keyAuthTag);
    const aesKey = Buffer.concat([keyDecipher.update(encryptedAesKey), keyDecipher.final()]);

    const decipher = crypto.createDecipheriv(AES_ALGO, aesKey, iv);
    decipher.setAuthTag(authTag);
    const decryptedData = Buffer.concat([decipher.update(encryptedData), decipher.final()]);

    fs.writeFileSync(outputPath, decryptedData);
}
