/*
 * The web engine: the Rust code compiled to WebAssembly (veruszsupportweb).
 * Bundlers and Node pick this file; React Native picks engine.native.ts.
 */
import {
  type Channel as WasmChannel,
  decrypt_data,
  encrypt_data,
  fresh_salt,
  initSync,
  limits as wasmLimits,
  new_channel,
  open_channel,
  open_channel_from_keys,
  z_get_encryption_address,
} from 'veruszsupportweb'
import wasmUrl from 'veruszsupportweb/veruszsupportweb_bg.wasm?url'

import {type Engine, type EngineChannel} from './engine.types'
import {isVerusZSupportErrorKind, VerusZSupportError} from './errors'
import {type Limits} from './types'

let compiled = false

/**
 * Compiles the WebAssembly the first time it is needed. The build inlines it
 * as a data URL, so loading the library costs nothing and needs no fetch and
 * no top-level await.
 */
function load() {
  if (!compiled) {
    initSync({module: decodeDataUrl(wasmUrl)})
    compiled = true
  }
}

function decodeDataUrl(url: string): Uint8Array {
  const binary = atob(url.slice(url.indexOf(',') + 1))
  return Uint8Array.from(binary, char => char.charCodeAt(0))
}

/**
 * Runs a call into the WebAssembly. Rust throws an Error named after the kind
 * (to_js_error in veruszsupportweb), which becomes a VerusZSupportError.
 * Anything else, such as the trap a Rust panic causes, is thrown as it is.
 */
function call<T>(run: () => T): T {
  load()
  try {
    return run()
  } catch (error) {
    if (error instanceof Error && isVerusZSupportErrorKind(error.name)) {
      throw new VerusZSupportError(error.name, error.message)
    }
    throw error
  }
}

/**
 * Gives a channel from the WebAssembly the engine's shape. close() wipes the
 * ivk at once, and the rest of the Rust object is freed when JavaScript
 * collects it (wasm-bindgen registers it for that). Calling free() here
 * instead would make any later call fail with a null-pointer error rather
 * than "channel is closed".
 */
function wrapChannel(channel: WasmChannel): EngineChannel {
  return {
    address: () => call(() => channel.address()),
    decryptData: args =>
      call(() => channel.decrypt_data(args.epk, args.encryptedData)),
    exportIvk: () => call(() => channel.export_ivk()),
    exportSsk: args =>
      call(() => channel.export_ssk(args.epk, args.encryptedData)),
    close: () => call(() => channel.close()),
  }
}

export const engine: Engine = {
  limits: () => call(() => wasmLimits() as Limits),

  freshSalt: () => call(() => fresh_salt()),

  zGetEncryptionAddress: args =>
    call(() => {
      const keys = z_get_encryption_address(
        args.seed,
        args.spendingKey,
        args.hdIndex,
        args.encryptionIndex,
        args.fromId,
        args.toId,
        args.returnSecret,
      )
      return {
        address: keys.address,
        ivk: keys.ivk,
        extfvk: keys.extfvk,
        spendingKey: keys.spendingKey,
      }
    }),

  encryptData: args =>
    call(() => {
      const payload = encrypt_data(args.address, args.data, args.returnSsk)
      return {
        encryptedData: payload.encryptedData,
        epk: payload.ephemeralPublicKey,
        ssk: payload.symmetricKey,
      }
    }),

  decryptData: args =>
    call(() => decrypt_data(args.ivk, args.epk, args.encryptedData, args.ssk)),

  openChannel: args =>
    wrapChannel(
      call(() =>
        open_channel(
          args.seed,
          args.spendingKey,
          args.hdIndex,
          args.encryptionIndex,
          args.fromId,
          args.toId,
        ),
      ),
    ),

  openChannelFromKeys: args =>
    wrapChannel(
      call(() =>
        open_channel_from_keys(args.ivk, args.address, args.extractable),
      ),
    ),

  newChannel: () => wrapChannel(call(() => new_channel())),
}
