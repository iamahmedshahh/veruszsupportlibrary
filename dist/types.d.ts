import { type DataDescriptor } from 'verus-typescript-primitives';
/** "name@" (with `system`), an "i…" i-address, or the 20 bytes of a VerusID. */
export type IdentityInput = string | Uint8Array;
/** The sizes and ranges the library checks, from veruszsupportcore's limits. */
export interface Limits {
    /** The largest hdIndex or encryptionIndex. */
    maxIndex: number;
    seedLengths: number[];
    spendingKeyBytes: number;
    paymentAddressBytes: number;
    identityIdBytes: number;
    ivkBytes: number;
    epkBytes: number;
    sskBytes: number;
    tagBytes: number;
    maxPayloadBytes: number;
    saltBytes: number;
}
export interface DerivationParams {
    /** 32 or 64 bytes. Give either seed or spendingKey. */
    seed?: Uint8Array | null;
    spendingKey?: Uint8Array | null;
    /** The account under a seed. Only with seed. */
    hdIndex?: number | null;
    encryptionIndex?: number | null;
    fromId?: IdentityInput | null;
    toId?: IdentityInput | null;
    /** The system a name@ in fromId or toId is on: 'VRSC' or 'VRSCTEST', in any case. */
    system?: string | null;
    returnSecret?: boolean | null;
}
export interface ChannelKeys {
    address: Uint8Array;
    ivk: Uint8Array;
    extfvk: Uint8Array;
    /** Set only when returnSecret was true. */
    spendingKey: Uint8Array | undefined;
}
export interface EncryptParams {
    address: Uint8Array;
    data: Uint8Array;
    returnSsk?: boolean | null;
}
export interface EncryptedPayload {
    encryptedData: Uint8Array;
    epk: Uint8Array;
    /** Set only when returnSsk was true. */
    ssk: Uint8Array | undefined;
}
/** Exactly one key: ivk (with epk) or ssk. epk is ignored with ssk. */
export interface DecryptParams {
    encryptedData: Uint8Array;
    epk?: Uint8Array | null;
    ivk?: Uint8Array | null;
    ssk?: Uint8Array | null;
}
export interface EncryptDescriptorParams {
    /** The data, with an optional mimeType, label and salt. */
    descriptor: DataDescriptor;
    address: Uint8Array;
    returnSsk?: boolean | null;
}
export interface EncryptDescriptorResult {
    descriptor: DataDescriptor;
    /** Set only when returnSsk was true. */
    ssk: Uint8Array | undefined;
}
/** Exactly one key: ivk or ssk. */
export interface DecryptDescriptorParams {
    descriptor: DataDescriptor;
    ivk?: Uint8Array | null;
    ssk?: Uint8Array | null;
}
/** What openChannel derives from: the same as keys, minus returnSecret. */
export type ChannelParams = Omit<DerivationParams, 'returnSecret'>;
/** An ivk and the address it belongs to. */
export interface ChannelKeyPair {
    ivk: Uint8Array;
    address: Uint8Array;
}
export interface ChannelOptions {
    /**
     * Let exportKeys() give the ivk back, for an app that must store it.
     * Default false: the ivk never leaves the library. Fixed when the channel
     * opens.
     */
    extractable?: boolean | null;
}
/**
 * A pair whose address doesn't belong to the ivk is refused. The ivk is wiped
 * once read, so pass a copy if the app still needs it.
 */
export type ChannelFromKeysParams = ChannelKeyPair & ChannelOptions;
export interface NewChannelParams {
    /**
     * Close after the first use that succeeds: a decryption or an exported ssk.
     * Default true; set false when one reply needs more than one, and close it
     * yourself.
     */
    oneShot?: boolean | null;
}
export interface ChannelDecryptParams {
    encryptedData: Uint8Array;
    epk: Uint8Array;
}
/**
 * A channel whose keys stay in Rust: the app gets the address to share and
 * the data it decrypts, never the ivk.
 */
export interface Channel {
    /** 43 bytes, safe to share: what others encrypt to. */
    readonly address: Uint8Array;
    /** Decrypts data sent to the address, with the epk it came with. */
    decryptData(params: ChannelDecryptParams): Promise<Uint8Array>;
    /** Decrypts an encrypted DataDescriptor sent to the address. */
    decryptDescriptor(descriptor: DataDescriptor): Promise<DataDescriptor>;
    /**
     * Opens the app encryption keys a wallet sent to this channel (its answer
     * to an AppEncryptionRequest) as a channel of their own. The keys never
     * reach the app: every decrypted byte is wiped before this returns.
     */
    openAppEncryptionKeys(descriptor: DataDescriptor, options?: ChannelOptions | null): Promise<Channel>;
    /**
     * The ssk of one message sent to this channel: the key that opens that
     * message and no other. Share it with the message and the other side reads
     * just that message, with decryptData({encryptedData, ssk}), without the
     * ivk. Only made for a message this channel opens. Not limited by
     * extractable: it opens nothing decryptData doesn't already give the app.
     */
    exportSsk(params: ChannelDecryptParams): Promise<Uint8Array>;
    /**
     * exportSsk for an encrypted DataDescriptor. The other side opens it with
     * decryptDescriptor({descriptor, ssk}).
     */
    exportDescriptorSsk(descriptor: DataDescriptor): Promise<Uint8Array>;
    /**
     * The ivk and address, for an app that must store them. Only a channel
     * opened with extractable: true gives them; the app must wipe the ivk.
     */
    exportKeys(): Promise<ChannelKeyPair>;
    /** Wipes the ivk. Every later call fails with InvalidInput. */
    close(): void;
}
