import { type DataDescriptor } from 'verus-typescript-primitives';
import { type Decrypt } from './descriptor';
import { type ChannelKeyPair } from './types';
/**
 * Decrypts a wallet's app encryption answer and hands its ivk and address to
 * `use`. Everything read from the answer points into the decrypted bytes, so
 * the one wipe when `use` finishes clears the ivk, the extended viewing key
 * and any spending key the wallet sent with them.
 */
export declare function withAppEncryptionKeys<T>(descriptor: DataDescriptor, decrypt: Decrypt, use: (keys: ChannelKeyPair) => T | Promise<T>): Promise<T>;
