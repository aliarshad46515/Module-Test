import { writeFileSync, mkdirSync } from 'fs'
import { generateKeyPair } from './encryption.js'

const sender = generateKeyPair()
const receiver = generateKeyPair()

mkdirSync('./keys', { recursive: true })

writeFileSync('./keys/sender_private.pem', sender.privateKey)
writeFileSync('./keys/sender_public.pem', sender.publicKey)
writeFileSync('./keys/receiver_private.pem', receiver.privateKey)
writeFileSync('./keys/receiver_public.pem', receiver.privateKey)


console.log('Keys Generated Successfully')