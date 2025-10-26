import { generateKeyPair, encryptFile, decryptFile } from './encryption.js';
import { writeFileSync, readFileSync } from 'fs'

const senderPrivate = readFileSync('./keys/sender_private.pem', 'utf-8')
const receiverPublic = readFileSync('./keys/receiver_public.pem', 'utf-8')
const senderPublic = readFileSync('./keys/sender_public.pem', 'utf-8')
const receiverPrivate = readFileSync('./keys/receiver_private.pem', 'utf-8')

// encryptFile('secret.txt', 'secret.enc', senderPrivate, receiverPublic)

decryptFile('secret.enc', 'decipherText.txt', receiverPrivate, senderPublic)