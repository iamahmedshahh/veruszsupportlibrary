/*
 * Channels: the keys stay in Rust. The app gets the address to share and the
 * data it decrypts, never the ivk.
 */
import {derivationArgs} from './api'
import {withAppEncryptionKeys} from './appEncryption'
import {
  type Decrypt,
  type EncryptedMessage,
  encryptedMessage,
  openDescriptor,
} from './descriptor'
import {engine} from './engine'
import {type ChannelDecryptArgs, type EngineChannel} from './engine.types'
import {
  type Channel,
  type ChannelFromKeysParams,
  type ChannelKeyPair,
  type ChannelOptions,
  type ChannelParams,
  type NewChannelParams,
} from './types'
import {checkBytes, checkFlag} from './validate'

/**
 * Opens a channel derived the way zGetEncryptionAddress derives keys, from
 * the same inputs. Only the address comes back.
 */
export async function openChannel(params: ChannelParams): Promise<Channel> {
  return toChannel(engine.openChannel(derivationArgs(params)), false)
}

/**
 * Opens a channel from an ivk the app already holds, and the address it
 * belongs to. A pair that doesn't belong together is refused. The ivk passed
 * in is wiped once the channel has its own copy, or if opening fails.
 */
export async function openChannelFromKeys(
  params: ChannelFromKeysParams,
): Promise<Channel> {
  return openFromKeys(params, isExtractable(params))
}

/**
 * Opens a one-time channel from a random seed made in Rust, for a reply only
 * this app should read. Unless oneShot is false, it closes itself after its
 * first use that succeeds: a decryption or an exported ssk.
 */
export async function newChannel(
  params?: NewChannelParams | null,
): Promise<Channel> {
  const oneShot =
    params?.oneShot == null ? true : checkFlag(params.oneShot, 'oneShot')
  return toChannel(engine.newChannel(), oneShot)
}

/**
 * Runs `use` with a channel and closes the channel when it ends, whether it
 * returns or throws, so the ivk can't outlive the work.
 */
export async function withChannel<T>(
  channel: Channel | Promise<Channel>,
  use: (channel: Channel) => T | Promise<T>,
): Promise<T> {
  const opened = await channel
  try {
    return await use(opened)
  } finally {
    opened.close()
  }
}

// Reads ChannelOptions.extractable: false unless it is true.
function isExtractable(options: ChannelOptions | null | undefined): boolean {
  return checkFlag(options?.extractable, 'extractable')
}

// Opens a channel from keys: the app's own, or a wallet's answer. Wipes the
// caller's ivk whether or not the channel opens.
function openFromKeys(keys: ChannelKeyPair, extractable: boolean): Channel {
  const ivk = checkBytes(keys.ivk, 'ivk')
  try {
    return toChannel(
      engine.openChannelFromKeys({
        ivk,
        address: checkBytes(keys.address, 'address'),
        extractable,
      }),
      false,
    )
  } finally {
    ivk.fill(0)
  }
}

// `oneShot`: close the channel after its first use that succeeds.
function toChannel(channel: EngineChannel, oneShot: boolean): Channel {
  // Ends a use that succeeded; a failed one throws before it gets here.
  const spend = <T>(result: T): T => {
    if (oneShot) {
      channel.close()
    }
    return result
  }
  const decrypt: Decrypt = async message =>
    spend(channel.decryptData(checkMessage(message)))
  const exportSsk = async (message: EncryptedMessage) =>
    spend(channel.exportSsk(checkMessage(message)))

  return {
    address: channel.address(),
    decryptData: async params => decrypt(params),
    decryptDescriptor: descriptor => openDescriptor(descriptor, decrypt),
    openAppEncryptionKeys: async (descriptor, options) => {
      // Before decrypting, so a bad option can't use up a one-shot channel.
      const extractable = isExtractable(options)
      return withAppEncryptionKeys(descriptor, decrypt, keys =>
        openFromKeys(keys, extractable),
      )
    },
    exportSsk: async params => exportSsk(params),
    exportDescriptorSsk: async descriptor =>
      exportSsk(encryptedMessage(descriptor)),
    exportKeys: async () => ({
      ivk: channel.exportIvk(),
      address: channel.address(),
    }),
    close: () => channel.close(),
  }
}

// Type checks a message's ciphertext and the epk it came with.
function checkMessage({
  encryptedData,
  epk,
}: EncryptedMessage): ChannelDecryptArgs {
  return {
    encryptedData: checkBytes(encryptedData, 'encryptedData'),
    epk: checkBytes(epk, 'epk'),
  }
}
