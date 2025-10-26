import { generateKeyPair, encryptFile, decryptFile } from './encryption.js';
import { writeFileSync, readFileSync } from 'fs'
import path from 'path'

const { publicKey, privateKey } = generateKeyPair()

writeFileSync('testPublic.pem', publicKey)
writeFileSync('testPrivate.pem', privateKey)
console.log(path.resolve('/testPublic.pem'))

encryptFile('secret.txt', 'secret.enc', publicKey)

decryptFile('secret.enc', 'decipherText.txt', privateKey)