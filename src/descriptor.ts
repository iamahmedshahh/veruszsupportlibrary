import {Buffer} from 'buffer'
import {
  DataDescriptor,
  DataDescriptorKey,
  VdxfUniValue,
} from 'verus-typescript-primitives'

import {decryptData, encryptData, limits} from './api'
import {engine} from './engine'
import {cryptoError, invalidInput} from './errors'
import {
  type DecryptDescriptorParams,
  type EncryptDescriptorParams,
  type EncryptDescriptorResult,
} from './types'

/**
 * Encrypts a DataDescriptor to a Sapling address the way the daemon does, so
 * the daemon's decryptdata opens the result.
 */
export async function encryptDescriptor(
  params: EncryptDescriptorParams,
): Promise<EncryptDescriptorResult> {
  const {descriptor} = params
  if (!descriptor?.objectdata?.length) {
    throw invalidInput('descriptor has no objectdata')
  }

  // A salt the caller set is used as it is, so it must be the daemon's size.
  // Without one, Rust makes a fresh one

  const {saltBytes} = limits()
  const salt = descriptor.salt?.length
    ? descriptor.salt
    : Buffer.from(engine.freshSalt())
  if (salt.length !== saltBytes) {
    throw invalidInput(`salt must be exactly ${saltBytes} bytes`)
  }

  // The daemon wraps the descriptor in a VDXF value keyed by DataDescriptorKey
  // before it encrypts
  const plaintext = new VdxfUniValue({
    values: [
      {
        [DataDescriptorKey.vdxfid]: new DataDescriptor({
          objectdata: descriptor.objectdata,
          salt,
          label: descriptor.label,
          mimeType: descriptor.mimeType,
        }),
      },
    ],
  }).toBuffer()

  try {
    const payload = await encryptData({
      address: params.address,
      data: plaintext,
      returnSsk: params.returnSsk,
    })
    return {
      descriptor: new DataDescriptor({
        flags: DataDescriptor.FLAG_ENCRYPTED_DATA,
        objectdata: Buffer.from(payload.encryptedData),
        epk: Buffer.from(payload.epk),
      }),
      ssk: payload.ssk,
    }
  } finally {
    plaintext.fill(0)
  }
}

/** Decrypts an encrypted DataDescriptor and returns the descriptor inside. */
export async function decryptDescriptor(
  params: DecryptDescriptorParams,
): Promise<DataDescriptor> {
  const {descriptor, ivk, ssk} = params
  return openDescriptor(descriptor, encrypted =>
    decryptData({...encrypted, ivk, ssk}),
  )
}

/** A descriptor's encrypted objectdata, and the epk it came with. */
export interface EncryptedMessage {
  encryptedData: Uint8Array
  epk: Uint8Array | undefined
}

/** Decrypts a descriptor's objectdata: with the app's key, or a channel's. */
export type Decrypt = (encrypted: EncryptedMessage) => Promise<Uint8Array>

/** The encrypted part of a descriptor, for decrypting it or its ssk. */
export function encryptedMessage(descriptor: DataDescriptor): EncryptedMessage {
  if (!descriptor?.objectdata?.length) {
    throw invalidInput('descriptor has no objectdata')
  }
  return {encryptedData: descriptor.objectdata, epk: descriptor.epk}
}

/**
 * Decrypts an encrypted DataDescriptor with `decrypt` and returns the
 * descriptor inside. decryptDescriptor passes the app's key; a Channel passes
 * its own. The descriptor points into the decrypted bytes, so they are left
 * for the caller and not wiped.
 */
export async function openDescriptor(
  descriptor: DataDescriptor,
  decrypt: Decrypt,
): Promise<DataDescriptor> {
  return (await readDescriptor(descriptor, decrypt)).inner
}

/**
 * Like openDescriptor, but hands the descriptor to `use` and wipes the
 * decrypted bytes when `use` finishes, whether it returns or throws. For
 * secrets the app must not keep: nothing read from them outlives the call.
 */
export async function withOpenedDescriptor<T>(
  descriptor: DataDescriptor,
  decrypt: Decrypt,
  use: (inner: DataDescriptor) => T | Promise<T>,
): Promise<T> {
  const {inner, bytes} = await readDescriptor(descriptor, decrypt)
  try {
    return await use(inner)
  } finally {
    bytes.fill(0)
  }
}

/**
 * Decrypts and parses. Returns the descriptor and the one copy of the
 * plaintext it points into. Anyone can encrypt to an address, so the
 * plaintext is untrusted until it parses, and wiped if it doesn't.
 */
async function readDescriptor(
  descriptor: DataDescriptor,
  decrypt: Decrypt,
): Promise<{inner: DataDescriptor; bytes: Buffer}> {
  const plaintext = await decrypt(encryptedMessage(descriptor))
  const bytes = Buffer.from(plaintext)
  plaintext.fill(0)

  try {
    return {inner: unwrapDescriptor(bytes), bytes}
  } catch (error) {
    bytes.fill(0)
    throw error
  }
}

/**
 * The descriptor in the daemon's wrapper: the entry under DataDescriptorKey,
 * where the daemon puts it.
 */
function unwrapDescriptor(bytes: Buffer): DataDescriptor {
  const wrapper = new VdxfUniValue()
  try {
    wrapper.fromBuffer(bytes, 0)
  } catch {
    throw cryptoError('decrypted data is malformed')
  }

  const found = wrapper.values
    .map(value => value[DataDescriptorKey.vdxfid])
    .find((value): value is DataDescriptor => value instanceof DataDescriptor)
  if (!found) {
    throw cryptoError('decrypted data has no DataDescriptor')
  }
  return found
}
