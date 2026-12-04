import {Buffer} from 'buffer'
import {
  DataDescriptor, encryptDescriptor, newChannel, openChannelFromKeys,
  withChannel, zGetEncryptionAddress,
} from './dist/index.es.js'

// 1. One-time channel: what VerusSky's login dialog would do
const channel = await newChannel()
const {descriptor} = await encryptDescriptor({   // stands in for the wallet's reply
  descriptor: new DataDescriptor({objectdata: Buffer.from('my vsky keys')}),
  address: channel.address,
})
const opened = await channel.decryptDescriptor(descriptor)
console.log('1 opened:', opened.objectdata.toString())
await channel.decryptDescriptor(descriptor).catch(e => console.log('1 after use:', e.message))

// 2. Keys the app already holds, closed automatically
const keys = await zGetEncryptionAddress({seed: new Uint8Array(32).fill(7)})
const sealed = await encryptDescriptor({
  descriptor: new DataDescriptor({objectdata: Buffer.from('chat message')}),
  address: keys.address,
})
const text = await withChannel(openChannelFromKeys(keys), chat =>
  chat.decryptDescriptor(sealed.descriptor),
)
console.log('2 opened:', text.objectdata.toString())

// 3. Wrong pair is refused
const other = await zGetEncryptionAddress({seed: new Uint8Array(32).fill(8)})
await openChannelFromKeys({ivk: keys.ivk, address: other.address})
  .catch(e => console.log('3 refused:', e.kind, e.message))