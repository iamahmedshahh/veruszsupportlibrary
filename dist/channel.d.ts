import { type Channel, type ChannelFromKeysParams, type ChannelParams, type NewChannelParams } from './types';
/**
 * Opens a channel derived the way zGetEncryptionAddress derives keys, from
 * the same inputs. Only the address comes back.
 */
export declare function openChannel(params: ChannelParams): Promise<Channel>;
/**
 * Opens a channel from an ivk the app already holds, and the address it
 * belongs to. A pair that doesn't belong together is refused. The ivk passed
 * in is wiped once the channel has its own copy, or if opening fails.
 */
export declare function openChannelFromKeys(params: ChannelFromKeysParams): Promise<Channel>;
/**
 * Opens a one-time channel from a random seed made in Rust, for a reply only
 * this app should read. Unless oneShot is false, it closes itself after its
 * first use that succeeds: a decryption or an exported ssk.
 */
export declare function newChannel(params?: NewChannelParams | null): Promise<Channel>;
/**
 * Runs `use` with a channel and closes the channel when it ends, whether it
 * returns or throws, so the ivk can't outlive the work.
 */
export declare function withChannel<T>(channel: Channel | Promise<Channel>, use: (channel: Channel) => T | Promise<T>): Promise<T>;
