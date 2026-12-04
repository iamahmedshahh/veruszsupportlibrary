/*
 * App encryption keys: the keys a wallet derives for an app and sends back,
 * encrypted, as its answer to an AppEncryptionRequest.
 */
import {
  AppEncryptionResponseDetails,
  type DataDescriptor,
} from 'verus-typescript-primitives'

import {type Decrypt, withOpenedDescriptor} from './descriptor'
import {cryptoError} from './errors'
import {type ChannelKeyPair} from './types'

/**
 * Decrypts a wallet's app encryption answer and hands its ivk and address to
 * `use`. Everything read from the answer points into the decrypted bytes, so
 * the one wipe when `use` finishes clears the ivk, the extended viewing key
 * and any spending key the wallet sent with them.
 */
export function withAppEncryptionKeys<T>(
  descriptor: DataDescriptor,
  decrypt: Decrypt,
  use: (keys: ChannelKeyPair) => T | Promise<T>,
): Promise<T> {
  return withOpenedDescriptor(descriptor, decrypt, inner => {
    const details = new AppEncryptionResponseDetails()
    try {
      details.fromBuffer(inner.objectdata)
    } catch {
      throw cryptoError('decrypted data is not app encryption keys')
    }
    return use({
      ivk: details.incomingViewingKey,
      address: details.address.toBuffer(),
    })
  })
}
