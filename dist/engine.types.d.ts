import { type ChannelKeys, type EncryptedPayload, type Limits } from './types';
/**
 * What each platform's engine runs in Rust: engine.ts on the web, and
 * engine.native.ts on React Native.
 *
 * The arguments are already type checked. Bytes are Uint8Arrays, a value not
 * given is undefined, and a failure is a VerusZSupportError. Both engines
 * answer at once, on the calling thread.
 */
export interface Engine {
    limits(): Limits;
    freshSalt(): Uint8Array;
    zGetEncryptionAddress(args: DerivationArgs): ChannelKeys;
    encryptData(args: EncryptArgs): EncryptedPayload;
    decryptData(args: DecryptArgs): Uint8Array;
    openChannel(args: ChannelArgs): EngineChannel;
    openChannelFromKeys(args: ChannelFromKeysArgs): EngineChannel;
    newChannel(): EngineChannel;
}
/**
 * A channel held in Rust. Its ivk stays there, unless exportIvk is allowed.
 */
export interface EngineChannel {
    address(): Uint8Array;
    decryptData(args: ChannelDecryptArgs): Uint8Array;
    /** Refused unless the channel was opened as extractable. */
    exportIvk(): Uint8Array;
    /** The ssk of one message the channel opens. */
    exportSsk(args: ChannelDecryptArgs): Uint8Array;
    close(): void;
}
export interface DerivationArgs {
    seed: Uint8Array | undefined;
    spendingKey: Uint8Array | undefined;
    hdIndex: number | undefined;
    encryptionIndex: number | undefined;
    fromId: Uint8Array | undefined;
    toId: Uint8Array | undefined;
    returnSecret: boolean;
}
/** What a channel is derived from: the same as keys, minus returnSecret. */
export type ChannelArgs = Omit<DerivationArgs, 'returnSecret'>;
export interface ChannelFromKeysArgs {
    ivk: Uint8Array;
    address: Uint8Array;
    extractable: boolean;
}
export interface ChannelDecryptArgs {
    encryptedData: Uint8Array;
    epk: Uint8Array;
}
export interface EncryptArgs {
    address: Uint8Array;
    data: Uint8Array;
    returnSsk: boolean;
}
export interface DecryptArgs {
    encryptedData: Uint8Array;
    epk: Uint8Array | undefined;
    ivk: Uint8Array | undefined;
    ssk: Uint8Array | undefined;
}
