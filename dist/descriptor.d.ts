import { DataDescriptor } from 'verus-typescript-primitives';
import { type DecryptDescriptorParams, type EncryptDescriptorParams, type EncryptDescriptorResult } from './types';
/**
 * Encrypts a DataDescriptor to a Sapling address the way the daemon does, so
 * the daemon's decryptdata opens the result.
 */
export declare function encryptDescriptor(params: EncryptDescriptorParams): Promise<EncryptDescriptorResult>;
/** Decrypts an encrypted DataDescriptor and returns the descriptor inside. */
export declare function decryptDescriptor(params: DecryptDescriptorParams): Promise<DataDescriptor>;
/** A descriptor's encrypted objectdata, and the epk it came with. */
export interface EncryptedMessage {
    encryptedData: Uint8Array;
    epk: Uint8Array | undefined;
}
/** Decrypts a descriptor's objectdata: with the app's key, or a channel's. */
export type Decrypt = (encrypted: EncryptedMessage) => Promise<Uint8Array>;
/** The encrypted part of a descriptor, for decrypting it or its ssk. */
export declare function encryptedMessage(descriptor: DataDescriptor): EncryptedMessage;
/**
 * Decrypts an encrypted DataDescriptor with `decrypt` and returns the
 * descriptor inside. decryptDescriptor passes the app's key; a Channel passes
 * its own. The descriptor points into the decrypted bytes, so they are left
 * for the caller and not wiped.
 */
export declare function openDescriptor(descriptor: DataDescriptor, decrypt: Decrypt): Promise<DataDescriptor>;
/**
 * Like openDescriptor, but hands the descriptor to `use` and wipes the
 * decrypted bytes when `use` finishes, whether it returns or throws. For
 * secrets the app must not keep: nothing read from them outlives the call.
 */
export declare function withOpenedDescriptor<T>(descriptor: DataDescriptor, decrypt: Decrypt, use: (inner: DataDescriptor) => T | Promise<T>): Promise<T>;
